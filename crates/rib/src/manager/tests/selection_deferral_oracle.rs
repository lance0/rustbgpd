//! Model-checked GR selection hold.
//!
//! Random operation sequences drive a real `RibManager` through the matrix
//! of a selection hold, exempt local RTBH and host routes, Add-Path ranks,
//! backpressure, refused recovery proof, an Address Prefix ORF and the
//! receiver's session flaps (a new channel and session id, with RFC 4724
//! stale retention at a GR-capable peer), and a grouped receiver's moves
//! to the per-peer path through slow-peer isolation, a peer-context export
//! policy or a conditional-advertisement attachment. A tiny reference model
//! keeps the local and received intent; the receiver's wire is rebuilt from
//! the updates it actually got. Every route carries a unique identity
//! community, so a wire row names the exact injection it came from.
//!
//! Invariants:
//! - I1, never unblackhole: after every UPDATE, in the hold or outside it, a
//!   prefix whose fresh export carries an exempt path and that had an exempt
//!   row on the wire keeps one; after a drain in the hold with a free writer,
//!   admitted proof and no ORF gate, every such prefix carries a live exempt
//!   row.
//! - I2, exact convergence: after release and drain, the wire equals a fresh
//!   session's full dump, computed from the final intent alone. Add-Path
//!   path IDs are opaque, so each prefix's paths are compared, not its keys.
//! - I3: `actual_unicast_advertised_count` equals the wire key count.
//! - I4, no resurrection: a deleted or replaced exempt path is never
//!   announced again.
//! - I5, prompt removal: after a drain with a free writer in the hold, an
//!   exempt row the operator deleted has left the wire, unless it is the
//!   prefix's last exempt row while an exempt export is still intended.
//! - I6, send limit: after every UPDATE, no prefix carries more paths from
//!   the current session than the receiver's Add-Path `send_max`, or more
//!   than one without Add-Path.
//! - I7, a deadline waits for its own backlog: when the source restarts
//!   under GR and its refresh (every path again, then End-of-RIB) is queued
//!   before its stale deadline, that deadline never expires
//!   (`bgp_gr_timer_expired_total`), however long an earlier deadline's
//!   drain runs past it.
//!   Conversely, a refresh queued after the actor first saw both deadlines
//!   due cannot save the later one, even while its backlog is draining.
//! - I8, an honest receipt: after every operation, in the hold or outside
//!   it, a valid admitted receipt in the session's record counts the
//!   current session's unicast and host rows exactly, even while the
//!   manager does not offer it. An undercount could prove a row the
//!   receiver holds absent, and a later hold can offer a stored receipt.
//! - I9, received Add-Path identity: a surviving path of the same blackhole
//!   class keeps its key across each envelope. After the receiver catches
//!   up, its current rows match the source path IDs in Adj-RIB-Out.
//!
//! Before the hold, a timer race restarts the source and a GR peer that
//! never returns, then runs a segment through the real actor loop on a
//! paused clock: queued input it does not drain (a bulk UPDATE of
//! withdrawals, the source's refresh) and advances to or past GR deadlines,
//! each followed by one actor turn. The segment settles when its queue
//! closes and the actor hands the manager back.
//!
//! Each case fixes one receiver configuration (private or grouped,
//! single-best or Add-Path, per-client-best, ORF, prefix limit, and whether
//! its first session arrives inside the hold), builds a pre-hold table,
//! starts the hold, runs the operations, then releases and drains. The
//! receiver's session may flap before and during the hold. The source peer
//! sends several Add-Path paths per prefix, on prefixes that also carry
//! local paths. The separate `deadlines` races use the same paused actor
//! with two LLGR, ORF or RT-Constrain owners and check wire order. They do
//! not run inside the random unicast hold: its receiver, lease-free routes
//! and selection timer stay independent of these longer advances.
//! Not modelled: IPv6, leases, export policy edits or a second hold.
//! Inputs use bare updates, not the transport's metered `SessionRoutes` wrapper.
//! The one waiter always releases by
//! End-of-RIB, which retires the receipt, so no case reaches a receipt that
//! outlives a release; a direct test covers that and the second hold
//! (`a_second_hold_never_reads_a_receipt_the_first_release_outran`).
//!
//! Known open defects are allowed only by their exact signature, each
//! naming its ticket (`allowed`). `ORACLE_STRICT=1` disables every
//! allowance and `ORACLE_STRICT=LAN-2727,...` only the listed ones, which
//! reproduces them. `PROPTEST_CASES` scales the case count for a deep run;
//! `ORACLE_TRACE` prints each operation and wire update. A failure prints a
//! sequence minimized by one-op deletion.
//!
//! This model doesn't move a shared policy while its old-route sweep
//! retains the sent keys. Only the missing-record exception applies here.
//! One refusal is accepted behavior, not an open defect, so no `allowed`
//! tag or `ORACLE_STRICT` setting changes it: the held RTBH remainder
//! (`accepted_held_rtbh_refusal`). A new exempt row the RIB cannot prove
//! absent from the old wire fails closed and reaches the receiver at hold
//! release. The contract is not a blanket refusal exemption. It covers only
//! the two signatures the admitted-key receipt cannot prove from the
//! receiver's observable state: a non-host exempt row keyed by a BLACKHOLE
//! community, and a host row while a nonlocal host row from the current
//! session is on the wire in the same family. Both require the receiver's
//! refusal fallback and selection hold, grouped or after a move to its
//! private path. Unrelated received aggregates, a leaver without a received
//! host, and Add-Path receivers stay outside it: the host-key counters prove
//! the first two, and Add-Path key handover covers removed RTBH replacements.
//! A prefix that continuously carries a locally admitted exempt row on the
//! current writer session is a known-key replacement, not this new-key
//! remainder, and must not be masked. A received BLACKHOLE row keeps the
//! prefix blackholed but proves nothing about a local candidate's
//! admission, so it neither starts nor preserves that history. A legitimate
//! withdrawal or a new session retires it, so a later injection is the
//! new-key remainder again. GR-stale helper rows remain LAN-2727's.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

use super::selection_deferral_dirty_rtbh::{
    connect, connect_session, inject_host, manager_with_dormant_waiter, private_policy,
};
use super::*;
use crate::update::OutboundRouteUpdate;

#[path = "selection_deferral_oracle/deadlines.rs"]
mod deadlines;

#[path = "selection_deferral_oracle/fresh_writer.rs"]
mod fresh_writer;

#[path = "selection_deferral_oracle/lag.rs"]
mod lag;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 81);
const OBSERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 82);
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);
const OBSERVER_SESSION: u64 = 82;
const SOURCE_SESSION: u64 = 81;
const WAITER_SESSION: u64 = 83;
/// A GR-capable peer that restarts and never returns: the other owner of a
/// GR deadline in a timer race.
const ABSENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
const ABSENT_SESSION: u64 = 84;
/// Withdrawals in one bulk UPDATE: three route chunks, so draining it takes
/// several actor turns.
const BULK_WITHDRAWALS: usize = 3 * ROUTES_RECEIVED_CHUNK_SIZE;
/// Two host routes and one aggregate carry local intent; two aggregates
/// carry received routes.
const PREFIXES: usize = 5;
const LOCAL_PREFIXES: usize = 3;
const PATH_IDS: [u32; 3] = [17, 23, 29];
const ADD_PATH_MAX: usize = 2;
/// `65000:n` names injection `n`.
const IDENTITY_ASN: u32 = 65000;
const DRAIN_ROUNDS: usize = 16;

/// The current writer's receipt if it is valid, even while nothing retains
/// it: a later hold can expose it again.
fn stored_receipt(manager: &RibManager, peer: PeerId) -> Option<[usize; 8]> {
    let record = manager.live_sessions.get(&peer)?.last()?;
    record
        .selection_initial_admitted_valid
        .then_some(record.selection_initial_admitted)
}

const fn prefix_afi(prefix: &Prefix) -> Afi {
    match prefix {
        Prefix::V4(_) => Afi::Ipv4,
        Prefix::V6(_) => Afi::Ipv6,
    }
}

fn prefix(index: usize) -> Prefix {
    let (octets, len) = [
        ([198, 51, 100, 1], 32),
        ([198, 51, 100, 2], 32),
        ([203, 0, 113, 0], 24),
        ([100, 64, 1, 0], 24),
        ([100, 64, 2, 0], 24),
    ][index];
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(octets), len))
}

/// `prefix#path_id=injection`, sorted.
fn show<'a>(wire: impl IntoIterator<Item = (&'a (Prefix, u32), &'a usize)>) -> String {
    let mut rows: Vec<_> = wire
        .into_iter()
        .map(|((prefix, path_id), injection)| format!("{prefix}#{path_id}={injection}"))
        .collect();
    rows.sort();
    format!("[{}]", rows.join(", "))
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent axis of the receiver matrix"
)]
#[derive(Clone, Copy, Debug)]
struct Config {
    /// Grouped receivers share an update group; Add-Path is always private.
    grouped: bool,
    add_path: bool,
    per_client_best: bool,
    /// The receiver negotiates Address Prefix ORF receive.
    orf: bool,
    /// A configured prefix limit makes recovery depend on exact proof.
    limit: bool,
    /// The receiver's first session establishes inside the hold.
    late: bool,
}

/// A real admission-proof refusal. Random traces draw every cause, so the
/// peer and daemon byte limits and their restore are generated too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefusalCause {
    Allocation,
    PeerLimit,
    DaemonLimit,
}

impl RefusalCause {
    const fn metric_label(self) -> &'static str {
        match self {
            Self::Allocation => "allocation_failure",
            Self::PeerLimit => "peer_limit",
            Self::DaemonLimit => "daemon_limit",
        }
    }
}

#[derive(Clone, Debug)]
enum Op {
    /// Inject or replace a local path; preference picks its rank.
    Inject {
        prefix: usize,
        path: usize,
        preference: u32,
        blackhole: bool,
    },
    Delete {
        prefix: usize,
        path: usize,
    },
    /// Receive or replace one of the source peer's Add-Path paths on any
    /// prefix, beside local paths; preference picks its rank, and
    /// `blackhole` tags it with BLACKHOLE.
    Receive {
        prefix: usize,
        path: usize,
        preference: u32,
        blackhole: bool,
    },
    ReceiveWithdraw {
        prefix: usize,
        path: usize,
    },
    /// Replace the receiver's ORF with one denying the masked prefixes.
    Orf {
        deny: u8,
    },
    /// The peer manager's forced outbound refresh of the receiver
    /// (`RefreshPeerOutbound`, as a `GShut` toggle sends). Dedicated cases
    /// only; no strategy generates it.
    RefreshOutbound,
    /// Toggle an export-policy BLACKHOLE tag on the current local (or
    /// received) path at `(prefix, path)`, matched by prefix and
    /// `LOCAL_PREF`; `exclusive` instead makes it the prefix's only tagged
    /// path, in one policy replacement. Private receivers only.
    Tag {
        prefix: usize,
        path: usize,
        received: bool,
        exclusive: bool,
    },
    /// Free the writer and run the resync timer to retry changes held
    /// behind backpressure.
    Resync,
    Backpressure(bool),
    /// Stop reading until a drain, resume, or disconnect. A session with a
    /// pending outbound step stops polling its channel (`session/mod.rs`,
    /// `receive_outbound`); `SessionDown` retires it unread (`session/fsm.rs`).
    Lag(bool),
    /// Free the writer and require dirty recovery with a refused admission
    /// proof. Random traces may refuse nothing when there is no proof to
    /// capture; dedicated refusal cases require one to fail. `cause` chooses
    /// which real ledger budget refuses: the injected allocation failure, or
    /// the peer or daemon byte limit. The limit causes leave the pressure on
    /// until [`Op::RestoreAdmissionLimits`], so a case proves the held row
    /// can move without a fresh full proof while the pressure is still on.
    RefuseProof {
        required: bool,
        cause: RefusalCause,
    },
    /// Restore the admission-proof ledger's default peer and daemon budgets
    /// after a limit refusal. Harmless when no pressure was raised.
    RestoreAdmissionLimits,
    Drain,
    /// The receiver's session ends and re-establishes on a new channel and
    /// session id, as the transport does. The dying session decides what
    /// happens to it: a clean end (`notification` false) toward a peer whose
    /// OPEN listed GR families reaches the RIB as `PeerGracefulRestart`,
    /// otherwise as `PeerDown`; and a peer whose OPEN carried any GR
    /// capability keeps our routes as stale after a clean end (RFC 4724
    /// 4.2), until our End-of-RIB on the new session. `helper` and
    /// `gr_families` describe the new session's OPEN; `writer_full` fills
    /// the new channel before its initial table.
    Reconnect {
        notification: bool,
        helper: bool,
        gr_families: bool,
        writer_full: bool,
    },
    /// Move a grouped receiver onto the per-peer path (`on`) or back,
    /// through a production trigger. Exports are unchanged.
    Regroup {
        kind: RegroupKind,
        on: bool,
    },
    /// A GR-capable session ends cleanly, which the transport reports as
    /// `PeerGracefulRestart` with a `restart` s Restart Time. The source
    /// re-establishes at once (`PeerUp` with the restart flag), which
    /// rearms its window to `stale` s (RFC 4724 4.2); the absent peer never
    /// returns. A peer whose window is still open does not restart again.
    RestartPeer {
        source: bool,
        restart: u8,
        stale: u8,
    },
    /// Queue, without draining it, one extended UPDATE from the source
    /// withdrawing [`BULK_WITHDRAWALS`] prefixes it never announced: a
    /// backlog that takes several actor turns and changes no route.
    QueueBulk,
    /// Queue, without draining it, the restarted source's refresh: every
    /// live received path again, then its End-of-RIB, before its deadline.
    QueueRefresh,
    /// Start a fresh drain, advance past both deadlines before the first
    /// poll, then queue the source refresh behind the captured backlog.
    /// The transport's `session/inbound.rs` sends `RoutesReceived` and `EndOfRib`
    /// on the primary queue; neither knows about the RIB's timer cutoff.
    AdvancePastDeadlinesAndRefresh,
    /// Move the paused clock to the earliest GR deadline still ahead, then
    /// give the actor one turn.
    AdvanceToDeadline,
}

impl Op {
    /// Runs inside an open actor segment rather than settling it first.
    fn in_segment(&self) -> bool {
        matches!(
            self,
            Self::QueueBulk | Self::QueueRefresh | Self::AdvanceToDeadline
        )
    }
}

#[derive(Clone, Copy, Debug)]
enum RegroupKind {
    /// The transport's slow-peer isolation flag (`PeerSlowState`).
    Slow,
    /// An export policy with peer context (`ReplacePeerExportPolicy`).
    PeerPolicy,
    /// A conditional advertisement attached to the receiver, controlling
    /// only a prefix outside the model.
    Conditional,
}

/// A conditional advertisement that controls and observes only prefixes
/// outside the model, attached to `attached` when given.
fn unrelated_conditional(attached: Option<PeerId>) -> crate::ConditionalAdvertisementSet {
    let policy = rustbgpd_policy::rpol::RpolFile::parse(
        "policy unrelated { term t { if route.prefix == 192.0.2.250/32 { accept } } \
         term rest { reject } }",
    )
    .expect("clean rpol")
    .compile_policy(
        "unrelated",
        &[],
        &mut rustbgpd_policy::sets::SetStore::new(),
    )
    .expect("policy exists");
    let name: std::sync::Arc<str> = std::sync::Arc::from("unrelated");
    crate::ConditionalAdvertisementSet {
        definitions: vec![crate::ConditionalAdvertisement {
            name: name.clone(),
            advertise_policy: rustbgpd_policy::PolicyChain::from_named(vec![
                rustbgpd_policy::NamedPolicy::from_rpol(
                    "unrelated".to_string(),
                    std::sync::Arc::new(policy),
                ),
            ]),
            advertise_if: crate::ConditionalAdvertiseIf::Present,
            condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(Prefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 251), 32),
            ))],
            condition_policy: None,
            settle_time: Duration::ZERO,
            retiring: false,
        }],
        attachments: attached
            .into_iter()
            .map(|peer| (peer.addr().into(), vec![name.clone()]))
            .collect(),
    }
}

fn config_strategy() -> impl Strategy<Value = Config> {
    (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(grouped, add_path, per_client_best, orf, limit, late)| Config {
                // Add-Path and ORF receivers are always private.
                grouped: grouped && !add_path && !orf,
                add_path,
                per_client_best,
                orf,
                limit,
                late,
            },
        )
}

fn intent_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..LOCAL_PREFIXES, 0..PATH_IDS.len(), 0u32..3, any::<bool>()).prop_map(
            |(prefix, path, preference, blackhole)| Op::Inject {
                prefix,
                path,
                preference,
                blackhole,
            }
        ),
        2 => (0..LOCAL_PREFIXES, 0..PATH_IDS.len())
            .prop_map(|(prefix, path)| Op::Delete { prefix, path }),
        2 => (0..PREFIXES, 0..PATH_IDS.len(), 0u32..3, any::<bool>()).prop_map(
            |(prefix, path, preference, blackhole)| Op::Receive {
                prefix,
                path,
                preference,
                blackhole,
            }
        ),
        1 => (0..PREFIXES, 0..PATH_IDS.len())
            .prop_map(|(prefix, path)| Op::ReceiveWithdraw { prefix, path }),
        1 => (0u8..1 << PREFIXES).prop_map(|deny| Op::Orf { deny }),
        1 => (0..PREFIXES, 0..PATH_IDS.len(), any::<bool>(), any::<bool>()).prop_map(
            |(prefix, path, received, exclusive)| Op::Tag {
                prefix,
                path,
                received,
                exclusive,
            }
        ),
    ]
}

fn reconnect_strategy() -> impl Strategy<Value = Op> {
    (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()).prop_map(
        |(notification, helper, gr_families, writer_full)| Op::Reconnect {
            notification,
            // Families come only inside a GR capability.
            helper: helper || gr_families,
            gr_families,
            writer_full,
        },
    )
}

/// Before the hold: intent, backpressure that coalesces several changes
/// into one pass, and session flaps whose GR helper keeps our rows as stale
/// across the reconnect.
fn setup_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => intent_strategy(),
        1 => any::<bool>().prop_map(Op::Backpressure),
        1 => Just(Op::Resync),
        1 => reconnect_strategy(),
    ]
}

/// A timer race: both GR peers restart, in either order, and then a
/// segment of blocks, each queueing input without draining it and then
/// advancing to the next deadline, with input left queued at its end. The
/// absent peer's deadline is usually the earlier one.
fn timer_race_strategy() -> impl Strategy<Value = Vec<Op>> {
    let queued = || {
        proptest::collection::vec(
            prop_oneof![Just(Op::QueueBulk), Just(Op::QueueRefresh)],
            0..3,
        )
    };
    let block = queued().prop_map(|mut ops| {
        ops.push(Op::AdvanceToDeadline);
        ops
    });
    (
        1u8..=2,
        2u8..=4,
        any::<bool>(),
        proptest::collection::vec(block, 1..4),
        queued(),
    )
        .prop_map(
            |(absent_restart, source_stale, absent_first, blocks, tail)| {
                let segment = blocks.into_iter().flatten().chain(tail);
                let absent = Op::RestartPeer {
                    source: false,
                    restart: absent_restart,
                    stale: 0,
                };
                let source = Op::RestartPeer {
                    source: true,
                    restart: 1,
                    stale: source_stale,
                };
                let mut ops = if absent_first {
                    vec![absent, source]
                } else {
                    vec![source, absent]
                };
                ops.extend(segment);
                ops
            },
        )
}

/// Draw the late race separately so it never replaces setup or an early
/// race. Give the source a path whose expiry can be seen on the wire.
fn pre_hold_strategy() -> impl Strategy<Value = Vec<Op>> {
    let setup = proptest::collection::vec(
        prop_oneof![
            3 => setup_strategy().prop_map(|op| vec![op]),
            1 => timer_race_strategy(),
        ],
        0..10,
    );
    let late = prop::option::of((1u8..=2, 1u8..=3, 0..PREFIXES, any::<bool>()));
    (setup, late, any::<bool>()).prop_map(|(mut parts, late, first)| {
        if let Some((restart, gap, prefix, blackhole)) = late {
            let race = vec![
                Op::Receive {
                    prefix,
                    path: 0,
                    preference: 0,
                    blackhole,
                },
                Op::RestartPeer {
                    source: false,
                    restart,
                    stale: 0,
                },
                Op::RestartPeer {
                    source: true,
                    restart: 1,
                    stale: restart + gap,
                },
                Op::AdvancePastDeadlinesAndRefresh,
            ];
            parts.insert(if first { 0 } else { parts.len() }, race);
        }
        parts.into_iter().flatten().collect()
    })
}

fn hold_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        8 => intent_strategy(),
        2 => any::<bool>().prop_map(Op::Backpressure),
        2 => prop_oneof![
            Just(RefusalCause::Allocation),
            Just(RefusalCause::PeerLimit),
            Just(RefusalCause::DaemonLimit),
        ]
        .prop_map(|cause| Op::RefuseProof {
            required: false,
            cause,
        }),
        1 => Just(Op::RestoreAdmissionLimits),
        2 => any::<bool>().prop_map(Op::Lag),
        2 => Just(Op::Drain),
        1 => Just(Op::Resync),
        2 => (
            prop_oneof![
                Just(RegroupKind::Slow),
                Just(RegroupKind::PeerPolicy),
                Just(RegroupKind::Conditional),
            ],
            any::<bool>()
        )
            .prop_map(|(kind, on)| Op::Regroup { kind, on }),
        2 => reconnect_strategy(),
    ]
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent property of the modelled path"
)]
struct Injection {
    prefix: usize,
    preference: u32,
    exempt: bool,
    /// Injected or received carrying BLACKHOLE, before export policy.
    community: bool,
    live: bool,
    /// The operator deleted it (a replacement only retires it).
    deleted: bool,
    /// Originated on this receiver's peer rather than a local injection.
    /// Stable after a local withdrawal, unlike a lookup in `received`.
    local: bool,
    /// Inbound path ID for received paths (`0` for local injections).
    source_path_id: u32,
}

/// The real run loop while a timer segment is open.
struct Actor {
    tx: mpsc::Sender<RibUpdate>,
    run: Pin<Box<dyn Future<Output = RibManager>>>,
}

/// The GR peer that restarted and never returns.
struct Absent {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    deadline: tokio::time::Instant,
}

#[derive(Clone, Copy)]
enum Refresh {
    BeforeDeadline,
    AfterCapture,
}

/// The source's open GR window.
struct SourceGr {
    deadline: tokio::time::Instant,
    /// Received paths still stale: held at the restart, not received again.
    stale: BTreeSet<(usize, usize)>,
    refresh: Option<Refresh>,
    /// The source's `bgp_gr_timer_expired_total` at the restart.
    expired: f64,
}

/// A source connection: GR families in its OPEN, the restart flag on a
/// re-establishment.
fn connect_source(
    manager: &mut RibManager,
    session_id: u64,
    restarting: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    connect_session(manager, SOURCE, session_id, 64, true, restarting, false)
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "the model tracks independent per-case history, gate and session flags"
)]
struct Harness {
    config: Config,
    manager: RibManager,
    tx: mpsc::Sender<OutboundRouteUpdate>,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    source: mpsc::Receiver<OutboundRouteUpdate>,
    waiter: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    occupied: Vec<mpsc::OwnedPermit<OutboundRouteUpdate>>,
    lagging: bool,
    unread: std::collections::VecDeque<lag::Batch>,
    /// Receiver wire: key to the injection it carries.
    wire: HashMap<(Prefix, u32), usize>,
    /// Outgoing envelopes carrying at least one unicast body (announce or
    /// withdrawal) rather than an End-of-RIB or refresh marker alone.
    observed_body_envelopes: usize,
    injections: Vec<Injection>,
    local: BTreeMap<(usize, usize), usize>,
    received: BTreeMap<(usize, usize), usize>,
    deny: u8,
    orf_gated: bool,
    held: bool,
    /// Prefix to the exempt injections on its wire rows at the last check.
    blackholed: BTreeMap<usize, BTreeSet<usize>>,
    /// Exempt rows of an expired source that the late refresh sends again.
    /// Each may leave the wire once, also when a local path replaces it.
    expired_blackholes: BTreeMap<usize, BTreeSet<usize>>,
    /// Current writer's known locally admitted exempt prefixes. A legitimate
    /// local withdrawal retires the entry once no local exempt export still
    /// wants the prefix; a received row never enters it. Reconnect retires
    /// them all, including routes a helper kept stale.
    continuous_blackhole: BTreeSet<usize>,
    /// The receiver's current transport session.
    session: u64,
    /// Keys a GR helper retains as stale from a previous session until our
    /// End-of-RIB on the current one.
    stale: HashSet<(Prefix, u32)>,
    /// The current session's peer OPEN carried a GR capability: it keeps
    /// our routes as stale when the session ends cleanly.
    helper: bool,
    /// The current session's peer OPEN listed GR families.
    gr_families: bool,
    /// The receiver has an established session.
    registered: bool,
    /// I1 per UPDATE; the checker's own tests clear it for a control that
    /// checks only after the channel.
    per_update_i1: bool,
    /// The receiver's configured export policy has peer context; a new
    /// session registers with it.
    peer_policy: bool,
    /// Export-policy BLACKHOLE tags, by prefix and `LOCAL_PREF`.
    tags: BTreeSet<(usize, u32)>,
    /// Whether each key's row, as last announced, carried BLACKHOLE.
    wire_tag: HashMap<(Prefix, u32), bool>,
    /// The paused clock and timer driver timer segments run on.
    rt: Rc<tokio::runtime::Runtime>,
    /// The run loop while a segment is open; `manager` is then a stand-in.
    actor: Option<Actor>,
    /// The source's current transport session.
    source_session: u64,
    /// The absent peer's next transport session.
    absent_session: u64,
    absent: Option<Absent>,
    source_gr: Option<SourceGr>,
    /// An I7 violation a settled segment found, reported by `observe`.
    timer_failure: Option<String>,
    late_races: usize,
    /// Keys that must leave before the fresh source can refill their prefix.
    late_withdrawals: HashSet<(Prefix, u32)>,
    late_announcements: HashSet<Prefix>,
}

type Checked = Result<(), TestCaseError>;

impl Harness {
    fn new(config: Config) -> Self {
        let rt = Rc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .expect("a paused runtime"),
        );
        let _clock = rt.enter();
        let mut manager = manager_with_dormant_waiter();
        let source = connect_source(&mut manager, SOURCE_SESSION, false);
        let observer = peer_v4(OBSERVER);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: observer,
            session_id: OBSERVER_SESSION,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: vec![],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (tx, rx) = mpsc::channel(4);
        let mut harness = Self {
            config,
            manager,
            tx,
            rx,
            source,
            waiter: None,
            occupied: Vec::new(),
            lagging: false,
            unread: std::collections::VecDeque::new(),
            wire: HashMap::new(),
            observed_body_envelopes: 0,
            injections: Vec::new(),
            local: BTreeMap::new(),
            received: BTreeMap::new(),
            deny: 0,
            orf_gated: config.orf,
            held: false,
            blackholed: BTreeMap::new(),
            expired_blackholes: BTreeMap::new(),
            continuous_blackhole: BTreeSet::new(),
            session: OBSERVER_SESSION,
            stale: HashSet::new(),
            helper: true,
            gr_families: true,
            registered: false,
            per_update_i1: true,
            peer_policy: false,
            tags: BTreeSet::new(),
            wire_tag: HashMap::new(),
            rt: Rc::clone(&rt),
            actor: None,
            source_session: SOURCE_SESSION,
            absent_session: ABSENT_SESSION,
            absent: None,
            source_gr: None,
            timer_failure: None,
            late_races: 0,
            late_withdrawals: HashSet::new(),
            late_announcements: HashSet::new(),
        };
        if !config.late {
            harness.establish();
        }
        harness
    }

    /// The transport's Established sequence on the current channel and
    /// session: staged context, `PeerUp`, then the configured limit and the
    /// peer's first ORF.
    fn establish(&mut self) {
        self.registered = true;
        let observer = peer_v4(OBSERVER);
        let session_id = self.session;
        self.manager.handle_update(RibUpdate::SetPeerExportContext {
            peer: observer,
            session_id,
            local_role: None,
        });
        self.manager.handle_update(RibUpdate::SetPeerRsControl {
            peer: observer,
            session_id,
            rs_control_asn: None,
        });
        self.manager
            .handle_update(RibUpdate::SetPeerExportPolicyCounters {
                peer: observer,
                session_id,
                counters: crate::update::ExportPolicyCounters::default(),
            });
        self.manager
            .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer: observer,
                session_id,
                peer_restart_state: false,
                peer_gr_helper: self.helper,
                peer_restart_time: 120,
                peer_gr_families: if self.gr_families {
                    preserved([FAMILY])
                } else {
                    vec![]
                },
                peer_enhanced_refresh: true,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
        self.manager.handle_update(RibUpdate::SetPeerPolicyContext {
            peer: observer,
            session_id,
            peer_group: None,
        });
        self.register();
        let config = self.config;
        let harness = self;
        if config.limit {
            super::outbound_prefix_limits::prepare(
                &mut harness.manager,
                1,
                super::outbound_prefix_limits::limit_config(&[(observer, Some(64), None)], &[]),
            )
            .unwrap();
            super::outbound_prefix_limits::apply(&mut harness.manager, 1, true).unwrap();
        }
        if config.orf {
            harness.push_orf(0);
        }
    }

    /// A production session flap: the old channel and its queued updates
    /// die, a new channel and session id register.
    fn reconnect(&mut self, flap: &Op) {
        let &Op::Reconnect {
            notification,
            helper,
            gr_families,
            writer_full,
        } = flap
        else {
            unreachable!("only a Reconnect flaps the session")
        };
        let observer = peer_v4(OBSERVER);
        // `fsm.rs`: GR retention of the peer's routes needs its GR families
        // and an end that is not a NOTIFICATION teardown.
        if self.gr_families && !notification {
            self.manager.handle_update(RibUpdate::PeerGracefulRestart {
                peer: observer,
                session_id: self.session,
                restart_time: 120,
                stale_routes_time: 360,
                gr_families: vec![FAMILY],
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            });
        } else {
            self.manager.handle_update(RibUpdate::PeerDown {
                peer: observer,
                session_id: self.session,
            });
        }
        drain_source_departure(&mut self.manager);
        // The transport discards the dying session's queued updates.
        self.lagging = false;
        self.unread.clear();
        self.occupied.clear();
        while self.rx.try_recv().is_ok() {}
        if self.helper && !notification {
            // RFC 4724 4.2: a peer that advertised the GR capability keeps
            // our routes as stale after the session ends, and deletes them
            // at our End-of-RIB on the new session. "To deal with possible
            // consecutive restarts, a route (from the peer) previously
            // marked as stale MUST be deleted."
            for key in std::mem::take(&mut self.stale) {
                self.wire.remove(&key);
            }
            self.stale = self.wire.keys().copied().collect();
            self.blackholed = self.exempt_rows();
        } else {
            // A NOTIFICATION, or a peer without GR, drops our routes: no
            // blackhole survives the reset.
            self.wire.clear();
            self.stale.clear();
            self.blackholed.clear();
        }
        self.helper = helper;
        self.gr_families = gr_families;
        let (tx, rx) = mpsc::channel(4);
        self.tx = tx;
        self.rx = rx;
        self.session += 1000;
        // The prior writer's admitted rows are not evidence about this
        // session, not even when a GR helper keeps them stale.
        self.continuous_blackhole.clear();
        if writer_full {
            let writer = self.tx.clone();
            self.occupied =
                std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
        }
        self.establish();
    }

    fn register(&mut self) {
        let mut up =
            super::lifecycle::test_peer_up(peer_v4(OBSERVER), self.session, self.tx.clone());
        if let RibUpdate::PeerUp {
            export_policy,
            per_client_best,
            add_path_send_families,
            sendable_families,
            negotiated_orf_recv,
            ..
        } = &mut up
        {
            *sendable_families = vec![FAMILY];
            *per_client_best = self.config.per_client_best;
            *export_policy = self.export_policy();
            if self.config.add_path {
                *add_path_send_families =
                    add_path_limits([FAMILY], u32::try_from(ADD_PATH_MAX).unwrap());
            }
            if self.config.orf {
                *negotiated_orf_recv = vec![FAMILY];
            }
        }
        self.manager.handle_update(up);
        if self.config.orf {
            // Re-registration clears the session's filter and re-arms the
            // initial-advertisement gate until the peer refreshes.
            self.deny = 0;
            self.orf_gated = true;
        }
    }

    fn push_orf(&mut self, deny: u8) {
        let mut entries = vec![AddressPrefixOrf {
            action: OrfAction::RemoveAll,
            match_: OrfMatch::Permit,
            sequence: 0,
            min_len: 0,
            max_len: 0,
            prefix: None,
        }];
        for index in (0..PREFIXES).filter(|index| deny & (1 << index) != 0) {
            entries.push(AddressPrefixOrf {
                action: OrfAction::Add,
                match_: OrfMatch::Deny,
                sequence: u32::try_from(index).unwrap() + 1,
                min_len: 0,
                max_len: 0,
                prefix: Some(prefix(index)),
            });
        }
        entries.push(AddressPrefixOrf {
            action: OrfAction::Add,
            match_: OrfMatch::Permit,
            sequence: 100,
            min_len: 0,
            max_len: 32,
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
        });
        let (reply, mut response) = oneshot::channel();
        self.manager.handle_update(RibUpdate::PeerOrfUpdate {
            peer: peer_v4(OBSERVER),
            session_id: self.session,
            afi: FAMILY.0,
            safi: FAMILY.1,
            when: WhenToRefresh::Immediate,
            groups: vec![entries],
            reply,
        });
        response.try_recv().unwrap().unwrap();
        self.deny = deny;
        self.orf_gated = false;
    }

    fn identity(route: &Route) -> usize {
        route
            .communities()
            .iter()
            .find(|community| *community >> 16 == IDENTITY_ASN)
            .map(|community| (community & 0xffff) as usize)
            .expect("every modelled route carries its identity")
    }

    fn new_injection(
        &mut self,
        prefix: usize,
        preference: u32,
        exempt: bool,
        community: bool,
    ) -> usize {
        self.injections.push(Injection {
            prefix,
            preference,
            exempt,
            community,
            live: true,
            deleted: false,
            local: false,
            source_path_id: 0,
        });
        self.injections.len() - 1
    }

    fn retire(&mut self, injection: Option<usize>) {
        if let Some(injection) = injection {
            self.injections[injection].live = false;
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one match keeps every operation's daemon call beside its model update"
    )]
    fn apply(&mut self, op: &Op) {
        if !op.in_segment() {
            self.settle();
        }
        match *op {
            Op::Inject {
                prefix: index,
                path,
                preference,
                blackhole,
            } => {
                // Unique per path and variant, and even, so ranks never tie
                // with each other or with a received path.
                let preference = 100 + 2 * (u32::try_from(path).unwrap() + 3 * preference);
                let exempt = index < 2 || blackhole;
                let injection = self.new_injection(index, preference, exempt, blackhole);
                self.injections[injection].local = true;
                let Prefix::V4(v4) = prefix(index) else {
                    unreachable!()
                };
                let mut route = make_route_with_lp(v4, SOURCE, preference);
                set_peer(&mut route, crate::PeerId::LOCAL);
                route.origin_type = crate::route::RouteOrigin::Local;
                route.path_id = PATH_IDS[path];
                let mut communities =
                    vec![(IDENTITY_ASN << 16) | u32::try_from(injection).unwrap()];
                if blackhole {
                    communities.push(rustbgpd_wire::COMMUNITY_BLACKHOLE);
                }
                route.attributes = AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath { segments: vec![] }),
                    PathAttribute::LocalPref(preference),
                    PathAttribute::Communities(communities),
                ]);
                let (reply, mut result) = oneshot::channel();
                self.manager
                    .handle_update(RibUpdate::InjectRoute { route, reply });
                result.try_recv().unwrap().unwrap();
                let old = self.local.insert((index, path), injection);
                self.retire(old);
            }
            Op::Delete {
                prefix: index,
                path,
            } => {
                let (reply, mut result) = oneshot::channel();
                self.manager.handle_update(RibUpdate::WithdrawInjected {
                    prefix: prefix(index),
                    path_id: PATH_IDS[path],
                    allow_missing: true,
                    owner: String::new(),
                    override_owner: false,
                    reply,
                });
                result.try_recv().unwrap().unwrap();
                let old = self.local.remove(&(index, path));
                if let Some(old) = old {
                    self.injections[old].deleted = true;
                }
                self.retire(old);
            }
            Op::Receive {
                prefix: index,
                path,
                preference,
                blackhole,
            } => {
                // Odd, so a received path never ties a local one.
                let preference = 101 + 2 * (u32::try_from(path).unwrap() + 3 * preference);
                let injection = self.new_injection(index, preference, false, blackhole);
                self.injections[injection].source_path_id = PATH_IDS[path];
                let route = Self::received_route(index, path, preference, blackhole, injection);
                self.receive(vec![route], vec![]);
                let old = self.received.insert((index, path), injection);
                self.retire(old);
                if let Some(gr) = &mut self.source_gr {
                    gr.stale.remove(&(index, path));
                }
            }
            Op::ReceiveWithdraw {
                prefix: index,
                path,
            } => {
                self.receive(vec![], vec![(prefix(index), PATH_IDS[path])]);
                let old = self.received.remove(&(index, path));
                self.retire(old);
                if let Some(gr) = &mut self.source_gr {
                    gr.stale.remove(&(index, path));
                }
            }
            Op::Orf { deny } => {
                // A receiver with no session yet sends no ORF.
                if self.config.orf && self.registered {
                    self.push_orf(deny);
                }
            }
            Op::RefreshOutbound => {
                if self.registered {
                    let (reply, mut result) = oneshot::channel();
                    self.manager.handle_update(RibUpdate::RefreshPeerOutbound {
                        peer: peer_v4(OBSERVER),
                        reply,
                        done: None,
                    });
                    result.try_recv().unwrap().unwrap();
                }
            }
            Op::Backpressure(true) => {
                if self.occupied.is_empty() {
                    let writer = self.tx.clone();
                    self.occupied =
                        std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
                }
            }
            Op::Backpressure(false) => self.occupied.clear(),
            Op::Lag(on) => self.lagging = on,
            Op::RefuseProof { required, cause } => {
                self.occupied.clear();
                let refusals = |manager: &RibManager| {
                    counter_metric_value(
                        &manager.metrics,
                        "bgp_update_group_recovery_fallback_total",
                        &[("cause", cause.metric_label())],
                    )
                };
                let before = refusals(&self.manager);
                // Dirty marking can itself capture grouped OLD, so arm
                // the refusal before entering the dirty recovery path.
                match cause {
                    RefusalCause::Allocation => self
                        .manager
                        .pending_group_admitted
                        .fail_next_allocation_for_test(),
                    RefusalCause::PeerLimit => {
                        self.manager.pending_group_admitted.set_test_peer_limit(0);
                    }
                    RefusalCause::DaemonLimit => {
                        self.manager.pending_group_admitted.set_test_daemon_limit(0);
                    }
                }
                self.manager.mark_outbound_dirty(peer_v4(OBSERVER));
                self.manager
                    .distribute_scoped_resync([peer_v4(OBSERVER)], HashMap::new(), false);
                let refused = refusals(&self.manager) > before;
                if cause == RefusalCause::Allocation {
                    self.manager
                        .pending_group_admitted
                        .disarm_allocation_failure_for_test();
                }
                if required {
                    assert!(
                        refused,
                        "the transcript must refuse admission proof with {cause:?}"
                    );
                } else if !refused {
                    eprintln!(
                        "RefuseProof: no {cause:?} proof allocation was refused; {}",
                        match cause {
                            RefusalCause::Allocation => "disarmed the optional injection",
                            RefusalCause::PeerLimit | RefusalCause::DaemonLimit =>
                                "the persistent ledger limit stays armed",
                        }
                    );
                }
            }
            Op::RestoreAdmissionLimits => {
                use crate::manager::update_groups::admitted_recovery::{
                    DAEMON_LIMIT_BYTES, PEER_LIMIT_BYTES,
                };
                self.manager
                    .pending_group_admitted
                    .set_test_peer_limit(PEER_LIMIT_BYTES);
                self.manager
                    .pending_group_admitted
                    .set_test_daemon_limit(DAEMON_LIMIT_BYTES);
            }
            Op::Tag {
                prefix: index,
                path,
                received,
                exclusive,
            } => self.tag(index, path, received, exclusive),
            Op::Resync => {
                self.occupied.clear();
                if self.manager.resync_tick_pending() {
                    self.manager.resync_dirty_peers_bounded();
                }
            }
            Op::Reconnect { .. } if self.registered => self.reconnect(op),
            // A receiver whose first session is still to come has none to
            // flap.
            Op::Drain | Op::Reconnect { .. } => {}
            Op::Regroup { kind, on } => self.regroup(kind, on),
            Op::RestartPeer {
                source: true,
                restart,
                stale,
            } => self.restart_source(restart, stale),
            Op::RestartPeer {
                source: false,
                restart,
                ..
            } => self.restart_absent(restart),
            Op::QueueBulk => self.queue_bulk(),
            Op::QueueRefresh => self.queue_refresh(Refresh::BeforeDeadline),
            Op::AdvancePastDeadlinesAndRefresh => self.late_refresh(),
            Op::AdvanceToDeadline => self.advance_to_deadline(),
        }
    }

    /// Ordinary GR keeps the same preference. This model has no LLGR.
    fn rank(&self, injection: usize) -> std::cmp::Reverse<u32> {
        std::cmp::Reverse(self.injections[injection].preference)
    }

    /// The source's route for injection `injection` at `(index, path)`.
    fn received_route(
        index: usize,
        path: usize,
        preference: u32,
        blackhole: bool,
        injection: usize,
    ) -> Route {
        let Prefix::V4(v4) = prefix(index) else {
            unreachable!()
        };
        let mut route = make_route_with_lp(v4, SOURCE, preference);
        route.path_id = PATH_IDS[path];
        let mut communities = vec![(IDENTITY_ASN << 16) | u32::try_from(injection).unwrap()];
        if blackhole {
            communities.push(rustbgpd_wire::COMMUNITY_BLACKHOLE);
        }
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(communities));
        });
        route
    }

    fn source_expirations(&self) -> f64 {
        let peer = SOURCE.to_string();
        counter_metric_value(
            &self.manager.metrics,
            "bgp_gr_timer_expired_total",
            &[("peer", peer.as_str())],
        )
    }

    /// The source's clean end under GR, then its re-establishment with the
    /// restart flag, as the transport reports them.
    fn restart_source(&mut self, restart: u8, stale: u8) {
        if self.source_gr.is_some() {
            return;
        }
        let rt = Rc::clone(&self.rt);
        let _clock = rt.enter();
        self.manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer: peer_v4(SOURCE),
            session_id: self.source_session,
            restart_time: u16::from(restart),
            stale_routes_time: u64::from(stale),
            gr_families: vec![FAMILY],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        drain_source_departure(&mut self.manager);
        self.source_session += 1000;
        self.source = connect_source(&mut self.manager, self.source_session, true);
        self.source_gr = Some(SourceGr {
            deadline: self.manager.gr_stale_deadlines[&peer_v4(SOURCE)],
            stale: self.received.keys().copied().collect(),
            refresh: None,
            expired: self.source_expirations(),
        });
    }

    /// The absent peer's session comes up and ends cleanly under GR; it
    /// never returns, so its deadline sweeps it.
    fn restart_absent(&mut self, restart: u8) {
        if self.absent.is_some() {
            return;
        }
        let rt = Rc::clone(&self.rt);
        let _clock = rt.enter();
        // Each restart comes up on a session of its own, as the transport's
        // would.
        let session_id = self.absent_session;
        self.absent_session += 1000;
        let rx = connect_session(&mut self.manager, ABSENT, session_id, 64, true, false, true);
        self.manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer: peer_v4(ABSENT),
            session_id,
            restart_time: u16::from(restart),
            stale_routes_time: 360,
            gr_families: vec![FAMILY],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        drain_source_departure(&mut self.manager);
        self.absent = Some(Absent {
            rx,
            deadline: self.manager.gr_stale_deadlines[&peer_v4(ABSENT)],
        });
    }

    /// Open a segment: the real run loop takes the manager, reading a fresh
    /// primary queue.
    fn start_actor(&mut self) {
        if self.actor.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel(64);
        let stand_in = RibManager::new(
            mpsc::channel(1).1,
            dummy_query_rx(),
            None,
            None,
            BgpMetrics::new(),
        );
        let mut manager = std::mem::replace(&mut self.manager, stand_in);
        manager.rx = rx;
        // As `run()` does, so suspension and the primary run budget behave
        // as in production.
        let recorder = manager.metrics.rib_actor_slice_recorder();
        let suspended = std::sync::Arc::clone(&manager.actor_suspended);
        self.actor = Some(Actor {
            tx,
            run: Box::pin(super::super::slice_timing::TimedActor::new(
                manager.run_actor(),
                recorder,
                suspended,
            )),
        });
    }

    fn queue(&mut self, update: RibUpdate) {
        self.start_actor();
        self.actor
            .as_ref()
            .expect("an open segment")
            .tx
            .try_send(update)
            .expect("the primary queue has room");
    }

    fn queue_bulk(&mut self) {
        let withdrawn = (0..BULK_WITHDRAWALS)
            .map(|i| {
                let host = Ipv4Addr::from(0x0a80_0000 + u32::try_from(i).unwrap());
                (Prefix::V4(Ipv4Prefix::new(host, 32)), 0)
            })
            .collect();
        self.queue(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: self.source_session,
            announced: vec![],
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
    }

    fn late_refresh(&mut self) {
        // No earlier cutoff can be draining: this op starts its own segment.
        let (Some(absent), Some(gr)) = (&self.absent, &self.source_gr) else {
            return;
        };
        // A preceding race may have kept one window open. Only a source
        // strictly later than the absent peer exercises the capture bound.
        if gr.deadline <= absent.deadline {
            return;
        }
        self.late_races += 1;
        let past = gr.deadline + Duration::from_millis(1);
        // Backpressure can coalesce the sweep with the refresh, and so can
        // rows still owed after it ends: both wait for the same retry. With
        // a ready writer a stale-only prefix must disappear first. A local
        // or already refreshed alternate can instead replace it in place.
        let observer = peer_v4(OBSERVER);
        if self.occupied.is_empty()
            && !self.manager.dirty_peers.contains(&observer)
            && self.manager.owing(observer).is_none()
        {
            for (&key, &id) in &self.wire {
                let index = self.injections[id].prefix;
                if self.stale.contains(&key)
                    || self
                        .local
                        .range((index, 0)..(index + 1, 0))
                        .next()
                        .is_some()
                    || !gr
                        .stale
                        .iter()
                        .any(|path| self.received.get(path) == Some(&id))
                    || self
                        .received
                        .range((index, 0)..(index + 1, 0))
                        .any(|(path, _)| !gr.stale.contains(path))
                {
                    continue;
                }
                self.late_withdrawals.insert(key);
                self.late_announcements.insert(key.0);
            }
        }
        self.queue_bulk();
        self.advance_and_poll(past);
        self.queue_refresh(Refresh::AfterCapture);
    }

    /// Every live received path again as a fresh injection, then End-of-RIB.
    fn queue_refresh(&mut self, timing: Refresh) {
        let now = {
            let _clock = self.rt.enter();
            tokio::time::Instant::now()
        };
        if self.source_gr.as_ref().is_none_or(|gr| {
            gr.refresh.is_some()
                || (matches!(timing, Refresh::BeforeDeadline) && now >= gr.deadline)
        }) {
            return;
        }
        let paths: Vec<_> = self
            .received
            .iter()
            .map(|(&key, &old)| (key, old))
            .collect();
        if matches!(timing, Refresh::AfterCapture) {
            // The sweep precedes these announcements. Recompute intent in
            // that gap: a stale received BLACKHOLE can legitimately leave
            // the wire, but I1 still protects any surviving blackhole.
            let gr = self.source_gr.as_ref().expect("open window");
            self.received.retain(|key, _| !gr.stale.contains(key));
            let continuous = self.wanted_blackholes();
            (self.blackholed, self.expired_blackholes) = std::mem::take(&mut self.blackholed)
                .into_iter()
                .partition(|(index, _)| continuous.contains(index));
        }
        let mut announced = Vec::new();
        for ((index, path), old) in paths {
            let preference = self.injections[old].preference;
            let blackhole = self.injections[old].community;
            let injection = self.new_injection(index, preference, false, blackhole);
            self.injections[injection].source_path_id = PATH_IDS[path];
            announced.push(Self::received_route(
                index, path, preference, blackhole, injection,
            ));
            self.received.insert((index, path), injection);
            self.retire(Some(old));
        }
        if !announced.is_empty() {
            self.queue(RibUpdate::RoutesReceived {
                peer: peer_v4(SOURCE),
                session_id: self.source_session,
                announced,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
        }
        self.queue(RibUpdate::EndOfRib {
            peer: peer_v4(SOURCE),
            session_id: self.source_session,
            afi: FAMILY.0,
            safi: FAMILY.1,
        });
        let gr = self.source_gr.as_mut().expect("checked above");
        gr.refresh = Some(timing);
        gr.stale.clear();
    }

    /// The earliest GR deadline still ahead, then one actor turn.
    fn advance_to_deadline(&mut self) {
        let now = {
            let _clock = self.rt.enter();
            tokio::time::Instant::now()
        };
        let next = [
            self.absent.as_ref().map(|absent| absent.deadline),
            self.source_gr.as_ref().map(|gr| gr.deadline),
        ]
        .into_iter()
        .flatten()
        .filter(|&deadline| deadline > now)
        .min();
        self.advance_and_poll(next.unwrap_or(now));
    }

    fn advance_and_poll(&mut self, deadline: tokio::time::Instant) {
        let rt = Rc::clone(&self.rt);
        let _clock = rt.enter();
        let now = tokio::time::Instant::now();
        if deadline > now {
            rt.block_on(tokio::time::advance(deadline - now));
        }
        self.start_actor();
        let actor = self.actor.as_mut().expect("just started");
        assert!(
            actor
                .run
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "the run loop ends only when its queue closes"
        );
    }

    /// Close the segment's queue, let the run loop drain it and fire every
    /// due deadline, take the manager back, and apply the GR outcome.
    fn settle(&mut self) {
        let Some(Actor { tx, mut run }) = self.actor.take() else {
            return;
        };
        drop(tx);
        let rt = Rc::clone(&self.rt);
        let _clock = rt.enter();
        let mut context = Context::from_waker(Waker::noop());
        self.manager = (0..100_000)
            .find_map(|_| match run.as_mut().poll(&mut context) {
                Poll::Ready(manager) => Some(manager),
                Poll::Pending => None,
            })
            .expect("the run loop drains its closed queue");
        let now = tokio::time::Instant::now();
        // The absent peer's deadline fired and swept it: a later race may
        // restart it on a new session.
        if self
            .absent
            .as_ref()
            .is_some_and(|absent| now >= absent.deadline)
        {
            self.absent = None;
        }
        let Some(gr) = &self.source_gr else {
            return;
        };
        if let Some(timing) = gr.refresh {
            let expired = self.source_expirations();
            let expected = match timing {
                Refresh::BeforeDeadline => 0.0,
                Refresh::AfterCapture => 1.0,
            };
            if (expired - gr.expired - expected).abs() > f64::EPSILON {
                self.timer_failure = Some(format!(
                    "I7: expected {expected} GR expirations for the source; saw {} -> {expired}",
                    gr.expired
                ));
            }
            self.source_gr = None;
        } else if now >= gr.deadline {
            // The deadline swept every path still stale.
            for key in gr.stale.clone() {
                let old = self.received.remove(&key);
                self.retire(old);
            }
            self.source_gr = None;
        }
    }

    /// Tag the current path at `(index, path)` with BLACKHOLE through the
    /// receiver's export policy; a grouped receiver keeps its group policy.
    fn tag(&mut self, index: usize, path: usize, received: bool, exclusive: bool) {
        if self.config.grouped || !self.registered {
            return;
        }
        let paths = if received {
            &self.received
        } else {
            &self.local
        };
        let Some(&injection) = paths.get(&(index, path)) else {
            return;
        };
        let tag = (index, self.injections[injection].preference);
        if exclusive {
            self.tags.retain(|&(tagged, _)| tagged != index);
            self.tags.insert(tag);
        } else if !self.tags.remove(&tag) {
            self.tags.insert(tag);
        }
        let export_policy = self.export_policy();
        let (reply, mut response) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: peer_v4(OBSERVER),
                export_policy,
                reply,
            });
        response.try_recv().unwrap().unwrap();
    }

    /// The receiver's export policy: peer context keeps a private receiver
    /// out of update groups, and each tag adds BLACKHOLE to its path.
    fn export_policy(&self) -> Option<rustbgpd_policy::PolicyChain> {
        if self.config.grouped && !self.peer_policy {
            return None;
        }
        let mut chain =
            deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
        let template = chain.policies[0].policy.entries[0].clone();
        let mut private = template.clone();
        private.prefix = None;
        private.match_neighbor_set = Some(
            rustbgpd_policy::NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![u32::MAX],
                peer_groups: vec![],
            }
            .into(),
        );
        let mut entries = vec![private];
        for &(index, local_pref) in &self.tags {
            let mut tag = template.clone();
            tag.prefix = Some(prefix(index));
            tag.match_local_pref_ge = Some(local_pref);
            tag.match_local_pref_le = Some(local_pref);
            tag.action = rustbgpd_policy::PolicyAction::Permit;
            tag.modifications.communities_add = vec![rustbgpd_wire::COMMUNITY_BLACKHOLE];
            entries.push(tag);
        }
        chain.policies[0].policy.entries = entries;
        Some(rustbgpd_policy::PolicyChain::from_named(chain.policies))
    }

    /// Only a grouped receiver has a group to leave; a private one already
    /// takes the per-peer path.
    fn regroup(&mut self, kind: RegroupKind, on: bool) {
        if !self.config.grouped || !self.registered {
            return;
        }
        let observer = peer_v4(OBSERVER);
        match kind {
            RegroupKind::Slow => {
                self.manager.handle_update(RibUpdate::PeerSlowState {
                    peer: observer,
                    session_id: self.session,
                    slow: on,
                });
            }
            RegroupKind::PeerPolicy => {
                self.peer_policy = on;
                let (reply, mut response) = oneshot::channel();
                self.manager
                    .handle_update(RibUpdate::ReplacePeerExportPolicy {
                        expected_registration: None,
                        peer: observer,
                        export_policy: self.export_policy(),
                        reply,
                    });
                response.try_recv().unwrap().unwrap();
            }
            RegroupKind::Conditional => {
                let (reply, mut capture) = oneshot::channel();
                self.manager
                    .handle_update(RibUpdate::InstallConditionalAdvertisements {
                        set: unrelated_conditional(on.then_some(observer)),
                        prior_gates: std::collections::BTreeMap::new(),
                        swapping_datasets: vec![],
                        reply,
                    });
                capture.try_recv().unwrap();
            }
        }
    }

    fn receive(&mut self, announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>) {
        self.manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: self.source_session,
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut self.manager);
    }

    /// Apply what the receiver got; I4 holds for every announcement.
    fn observe(&mut self) -> Result<usize, TestCaseError> {
        if let Some(reason) = self.timer_failure.take() {
            return Err(TestCaseError::fail(reason));
        }
        // An open segment's updates are read once it settles, after its GR
        // outcome reaches the model.
        if self.actor.is_some() {
            return Ok(0);
        }
        // The source and waiter never backpressure: only the receiver
        // retries.
        while self.source.try_recv().is_ok() {}
        while self
            .absent
            .as_mut()
            .is_some_and(|absent| absent.rx.try_recv().is_ok())
        {}
        while self
            .waiter
            .as_mut()
            .is_some_and(|waiter| waiter.try_recv().is_ok())
        {}
        if self.lagging {
            self.record_unread()?;
            return Ok(0);
        }
        let mut updates = 0;
        while let Ok(update) = self.rx.try_recv() {
            updates += 1;
            if !update.announce.is_empty() || update.unicast_withdrawals().next().is_some() {
                self.observed_body_envelopes += 1;
            }
            if std::env::var("ORACLE_TRACE").is_ok() {
                eprintln!(
                    "  wire: announce {:?} withdraw {:?} eor {:?} markers {:?}",
                    update
                        .announce
                        .iter()
                        .map(|route| (route.prefix, route.path_id, Self::identity(route)))
                        .collect::<Vec<_>>(),
                    update.unicast_withdrawals().copied().collect::<Vec<_>>(),
                    update.end_of_rib,
                    update.refresh_markers
                );
            }
            // I6: a GR helper rightly keeps the ended session's stale
            // ordinary row until our End-of-RIB; inside the hold only a key
            // whose prefix a fresh session would not advertise at all may
            // leave.
            if (self.held || !self.unread.is_empty())
                && update.unicast_withdrawals().any(|key| {
                    self.stale.contains(key)
                        && self
                            .wire
                            .get(key)
                            .is_some_and(|&injection| !self.injections[injection].exempt)
                })
            {
                let current;
                let expected = if let Some(batch) = self.unread.front() {
                    &batch.expected
                } else {
                    current = self.expected().into_keys().map(|key| key.0).collect();
                    &current
                };
                for key in update.unicast_withdrawals() {
                    let retained = self.stale.contains(key)
                        && self
                            .wire
                            .get(key)
                            .is_some_and(|&injection| !self.injections[injection].exempt);
                    prop_assert!(
                        !retained || !expected.contains(&key.0),
                        "I6: withdrew the stale ordinary row {}#{} a GR helper keeps inside the hold; wire {}",
                        key.0,
                        key.1,
                        show(&self.wire)
                    );
                }
            }
            let pre_received_keys = self.snapshot_received_add_path_keys();
            for key in update.unicast_withdrawals() {
                self.late_withdrawals.remove(key);
                self.wire.remove(key);
                self.stale.remove(key);
            }
            // The transport sends an envelope's withdrawals as their own
            // UPDATEs before its announcements, then the leading blackholing
            // rows (`exempt_announce`) in slices of their own, then the rest.
            // Within each part it groups rows by attributes, slices them by
            // an adaptive budget, and sends body NLRI before MP_REACH, so any
            // order is possible: apply each part's ordinary rows before its
            // blackholing ones, the worst order, and check the peer's state
            // after the withdrawals and after every announcement.
            self.apply_announcements(&update)?;
            self.check_received_add_path_stability(&pre_received_keys, &update)?;
            // Our End-of-RIB ends a GR helper's retention: it purges every
            // stale row this session did not re-announce.
            if update.end_of_rib.contains(&FAMILY) && !self.stale.is_empty() {
                for key in std::mem::take(&mut self.stale) {
                    self.wire.remove(&key);
                }
                if self.per_update_i1 {
                    self.check_blackholed()?;
                }
            }
            if let Some(batch) = self.unread.pop_front_if(|batch| batch.end == updates) {
                self.check_receipt(batch.receipt)?;
            }
        }
        prop_assert!(
            self.late_withdrawals.is_empty() && self.late_announcements.is_empty(),
            "I7: late refresh missing withdrawals {:?} or announcements {:?}",
            self.late_withdrawals,
            self.late_announcements
        );
        self.check_receipt(stored_receipt(&self.manager, peer_v4(OBSERVER)))?;
        self.check_received_add_path_provenance()?;
        Ok(updates)
    }

    fn snapshot_received_add_path_keys(&self) -> HashMap<(Prefix, u32, bool), u32> {
        if !self.config.add_path {
            return HashMap::new();
        }
        self.wire
            .iter()
            .filter(|&(key, &inj)| !self.stale.contains(key) && !self.injections[inj].local)
            .map(|(&(pfx, out_key), &inj)| {
                let bh = self.wire_tag.get(&(pfx, out_key)).copied().unwrap_or(false);
                ((pfx, self.injections[inj].source_path_id, bh), out_key)
            })
            .collect()
    }

    fn check_received_add_path_stability(
        &self,
        pre_received_keys: &HashMap<(Prefix, u32, bool), u32>,
        update: &OutboundRouteUpdate,
    ) -> Checked {
        if !self.config.add_path {
            return Ok(());
        }
        for route in update.announce.iter() {
            let inj = Self::identity(route);
            if self.injections[inj].local {
                continue;
            }
            let bh = route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE);
            if let Some(&old_key) =
                pre_received_keys.get(&(route.prefix, self.injections[inj].source_path_id, bh))
            {
                prop_assert_eq!(
                    route.path_id,
                    old_key,
                    "I9: received Add-Path {} (source path_id {}) changed outbound key {} -> {} without leaving or changing class; wire {}",
                    route.prefix,
                    self.injections[inj].source_path_id,
                    old_key,
                    route.path_id,
                    show(&self.wire)
                );
            }
        }
        Ok(())
    }

    fn check_received_add_path_provenance(&self) -> Checked {
        if self.config.add_path
            && self.registered
            && !self.config.grouped
            && let Some(rib_out) = self.manager.adj_ribs_out.get(&peer_v4(OBSERVER))
        {
            for (&(pfx, out_key), &inj) in &self.wire {
                if self.stale.contains(&(pfx, out_key)) || self.injections[inj].local {
                    continue;
                }
                prop_assert_eq!(
                    rib_out.received_export_source(&pfx, out_key),
                    self.injections[inj].source_path_id,
                    "I9: Adj-RIB-Out provenance mismatch for {}#{}; wire {}",
                    pfx,
                    out_key,
                    show(&self.wire)
                );
            }
        }
        Ok(())
    }

    /// I4 for every announcement; I1 and I6 after the withdrawals and after
    /// each announcement, in the worst order the transport may send them.
    fn apply_announcements(&mut self, update: &OutboundRouteUpdate) -> Checked {
        /// One part's rows, ordinary before blackholing.
        fn worst(part: &[Route]) -> Vec<&Route> {
            let (exempt, ordinary): (Vec<&Route>, Vec<&Route>) = part.iter().partition(|route| {
                route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
                    || crate::manager::helpers::unicast_deferral_exempt(route)
            });
            ordinary.into_iter().chain(exempt).collect()
        }
        self.check_send_limit()?;
        if self.per_update_i1 {
            self.check_blackholed()?;
        }
        let (lead, rest) = update
            .announce
            .split_at(update.exempt_announce.min(update.announce.len()));
        for route in worst(lead).into_iter().chain(worst(rest)) {
            let injection = Self::identity(route);
            if self.late_announcements.contains(&route.prefix)
                && self.received.values().any(|&id| id == injection)
            {
                prop_assert!(
                    !self
                        .late_withdrawals
                        .iter()
                        .any(|key| key.0 == route.prefix),
                    "I7: refreshed {} before withdrawing its expired paths",
                    route.prefix
                );
                self.late_announcements.remove(&route.prefix);
            }
            let live = self.unread.front().map_or_else(
                || self.injections[injection].live,
                |batch| batch.live.contains(&injection),
            );
            let resurrected = self.injections[injection].exempt && !live;
            prop_assert!(
                !resurrected,
                "I4: removed exempt injection {injection} re-announced at {:?}",
                (route.prefix, route.path_id)
            );
            let key = (route.prefix, route.path_id);
            self.wire.insert(key, injection);
            self.wire_tag.insert(
                key,
                route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE),
            );
            self.stale.remove(&key);
            self.check_send_limit()?;
            if self.per_update_i1 {
                self.check_blackholed()?;
            }
        }
        Ok(())
    }

    /// I6: no prefix carries more of this session's paths than the
    /// receiver may be sent. A GR helper's stale rows from an earlier
    /// session are not this session's.
    fn check_send_limit(&self) -> Checked {
        let limit = if self.config.add_path {
            ADD_PATH_MAX
        } else {
            1
        };
        let mut paths = BTreeMap::<Prefix, usize>::new();
        for key in self.wire.keys().filter(|key| !self.stale.contains(*key)) {
            *paths.entry(key.0).or_default() += 1;
        }
        for (prefix, count) in paths {
            prop_assert!(
                count <= limit,
                "I6: {prefix} carries {count} paths, over the send limit {limit}; wire {}",
                show(&self.wire)
            );
        }
        Ok(())
    }

    fn drain(&mut self) -> Checked {
        let lagging = std::mem::take(&mut self.lagging);
        for _ in 0..DRAIN_ROUNDS {
            self.observe()?;
            if !self.manager.resync_tick_pending() {
                break;
            }
            // An empty dirty replay can make carried helper withdrawals
            // runnable only on the next tick. The actor re-arms for that
            // work even when this tick emitted no envelope.
            self.manager.resync_dirty_peers_bounded();
        }
        self.observe()?;
        self.lagging = lagging;
        Ok(())
    }

    /// A fresh session's full dump of the current intent.
    fn expected(&self) -> BTreeMap<(Prefix, u32), usize> {
        let mut expected = BTreeMap::new();
        for index in 0..PREFIXES {
            if self.config.orf && self.deny & (1 << index) != 0 {
                continue;
            }
            let mut paths: Vec<usize> = self
                .local
                .range((index, 0)..(index + 1, 0))
                .map(|(_, &injection)| injection)
                .chain(
                    self.received
                        .range((index, 0)..(index + 1, 0))
                        .map(|(_, &injection)| injection),
                )
                .collect();
            paths.sort_by_key(|&injection| self.rank(injection));
            if self.config.add_path {
                for (rank, &injection) in paths.iter().take(ADD_PATH_MAX).enumerate() {
                    expected.insert((prefix(index), u32::try_from(rank).unwrap() + 1), injection);
                }
            } else if let Some(&injection) = paths.first() {
                expected.insert((prefix(index), 0), injection);
            }
        }
        expected
    }

    /// Prefix to the injections its blackholing wire rows carry: exempt,
    /// or carrying BLACKHOLE as sent, after export policy.
    fn exempt_rows(&self) -> BTreeMap<usize, BTreeSet<usize>> {
        let mut rows = BTreeMap::<_, BTreeSet<_>>::new();
        for (key, &injection) in &self.wire {
            let row = &self.injections[injection];
            if row.exempt || self.wire_tag.get(key).copied().unwrap_or(false) {
                rows.entry(row.prefix).or_default().insert(injection);
            }
        }
        rows
    }

    /// Prefixes whose export carries an exempt path: during the hold, which
    /// exports exempt local paths alone, every prefix with a live one
    /// however received paths rank; otherwise a fresh dump's.
    fn wanted_blackholes(&self) -> BTreeSet<usize> {
        if self.held {
            return self
                .local
                .iter()
                .filter(|&(&(index, _), &injection)| {
                    self.injections[injection].exempt
                        && !(self.config.orf && self.deny & (1 << index) != 0)
                })
                .map(|(&(index, _), _)| index)
                .collect();
        }
        self.expected()
            .values()
            .map(|&injection| &self.injections[injection])
            .filter(|injection| {
                injection.exempt
                    || injection.community
                    || self
                        .tags
                        .contains(&(injection.prefix, injection.preference))
            })
            .map(|injection| injection.prefix)
            .collect()
    }

    /// I1's safety half, after every UPDATE: a prefix that should be
    /// blackholed keeps an exempt row once it had one.
    fn check_blackholed(&mut self) -> Checked {
        let current;
        let wanted = if let Some(batch) = self.unread.front() {
            &batch.wanted
        } else {
            current = self.wanted_blackholes();
            &current
        };
        let blackholed = self.exempt_rows();
        for &index in self
            .blackholed
            .keys()
            .filter(|index| wanted.contains(index) && !self.expired_blackholes.contains_key(index))
        {
            prop_assert!(
                blackholed.contains_key(&index),
                "I1: {} lost its exempt row {}; wire {}",
                prefix(index),
                if self.held {
                    "during the hold"
                } else {
                    "outside the hold"
                },
                show(&self.wire)
            );
        }
        self.track_continuous_blackhole();
        self.expired_blackholes
            .retain(|index, rows| blackholed.get(index) == Some(rows));
        self.blackholed = blackholed;
        Ok(())
    }

    /// Track which prefixes continuously carry a locally admitted exempt
    /// row on the current writer session. A prefix enters when its local row
    /// reaches the wire and is retired once no local exempt export still
    /// wants it: then the withdrawal was legitimate and a later injection is
    /// the held RTBH remainder's new key. A row that is absent while its local
    /// export is still wanted keeps the entry, so a refused known-key
    /// replacement is never excused. A received BLACKHOLE row keeps I1 safe
    /// but never enters or preserves the history: it does not prove a local
    /// candidate was admitted. GR-stale rows belong to the ended session and
    /// never enter; a session flap clears the set.
    fn track_continuous_blackhole(&mut self) {
        let mut continuous = std::mem::take(&mut self.continuous_blackhole);
        continuous.retain(|&index| {
            self.unread.front().map_or_else(
                || self.wants_local(index),
                |batch| batch.local_exempt.contains(&index),
            )
        });
        self.continuous_blackhole = continuous;
        self.continuous_blackhole
            .extend(self.wire.iter().filter_map(|(key, &injection)| {
                let row = &self.injections[injection];
                (row.local
                    && !self.stale.contains(key)
                    && (row.exempt || self.wire_tag.get(key).copied().unwrap_or(false)))
                .then_some(row.prefix)
            }));
    }

    /// `index` continuously carried a locally admitted exempt row on the
    /// current writer session: a known key, never the held RTBH remainder.
    fn blackhole_admission_is_continuous(&self, index: usize) -> bool {
        self.continuous_blackhole.contains(&index)
    }

    /// A known open defect that explains a deleted exempt row still on the
    /// wire after a drain in the hold, or `None`.
    fn known_stale_blackhole(&self, key: (Prefix, u32)) -> Option<&'static str> {
        // LAN-2727: a GR helper keeps the ended session's deleted RTBH
        // stale until release while its prefix still has another route:
        // the helper may hold that route at the key instead, and keeping a
        // route it rightly holds comes first.
        let candidate = (0..PREFIXES)
            .find(|&index| prefix(index) == key.0)
            .is_some_and(|index| {
                self.local
                    .range((index, 0)..(index + 1, 0))
                    .next()
                    .is_some()
                    || self
                        .received
                        .range((index, 0)..(index + 1, 0))
                        .next()
                        .is_some()
            });
        if self.stale.contains(&key) && candidate {
            return allowed("LAN-2727");
        }
        None
    }

    /// I5 after a drain with a free writer in the hold: an exempt row the
    /// operator deleted has left the wire, unless it is the prefix's last
    /// exempt row while an exempt export is still intended (never
    /// unblackhole: single-best and Add-Path keep it until its replacement is
    /// admitted).
    fn check_deleted_blackholes(&self) -> Checked {
        let wanted = self.wanted_blackholes();
        for (&(prefix_key, path_id), &injection) in &self.wire {
            let row = &self.injections[injection];
            if !row.exempt || !row.deleted {
                continue;
            }
            let exempt_rows = self
                .wire
                .values()
                .filter(|&&other| {
                    let other = &self.injections[other];
                    other.prefix == row.prefix && other.exempt
                })
                .count();
            let last_blackhole = wanted.contains(&row.prefix) && exempt_rows == 1;
            prop_assert!(
                last_blackhole || self.known_stale_blackhole((prefix_key, path_id)).is_some(),
                "I5: deleted exempt injection {injection} still on the wire at {prefix_key}#{path_id} \
                 after a drain in the hold; wire {}",
                show(&self.wire)
            );
        }
        Ok(())
    }

    /// The accepted held RTBH remainder: under a refused admission proof in
    /// the selection hold, the RIB refuses `index`'s new exempt row until
    /// release because it cannot prove the row absent from the receiver's
    /// old wire. This is fail-closed and accepted; any other missing row is
    /// an I1 failure.
    ///
    /// The refusal fallback and selection hold say a proof was refused, not
    /// that this row is unprovable. The admitted-key receipt proves a
    /// single-best host key absent while every admitted host key has local
    /// provenance, so the two accepted shapes are:
    ///
    /// - a non-host exempt row, keyed by its BLACKHOLE community, which the
    ///   receipt's unicast key counts do not cover, while a current-session
    ///   nonlocal row in the same family makes the totals unequal;
    /// - a host row while a nonlocal host row from the current session is on
    ///   the wire in the same family, so the local provenance total need
    ///   not match.
    ///
    /// A current writer's admitted local key remains known even when other
    /// rows make the receipt ambiguous: only a prefix whose local exempt row
    /// history a legitimate withdrawal or a new session retired can be this
    /// new-key remainder. A received BLACKHOLE row on the wire is I1 safety
    /// evidence, not that history. Never excuse losing a continuously
    /// admitted local replacement. Add-Path receivers are outside it.
    ///
    /// This classifies the row's shape and state, not whether it is on the
    /// wire. A delivered row joins the continuous history, so the contract
    /// is pinned before the host's injection in
    /// `held_non_host_remainder_does_not_excuse_a_provable_host`.
    fn accepted_held_rtbh_refusal(&self, index: usize) -> bool {
        use crate::manager::update_groups::RecoveryFallbackCause as Cause;
        let observer = peer_v4(OBSERVER);
        let refused = matches!(
            self.manager.group_recovery_fallback(observer),
            Some(Cause::PeerLimit | Cause::DaemonLimit | Cause::AllocationFailure)
        );
        if !refused
            || !self.manager.selection_resync_held(observer)
            || self.config.add_path
            || self.blackhole_admission_is_continuous(index)
        {
            return false;
        }
        let key = (prefix(index), 0);
        let host = crate::adj_rib_out::is_unicast_host(&key.0);
        let tagged = self.local.iter().any(|(&(i, _), &id)| {
            i == index && self.injections[id].live && self.injections[id].community
        });
        // The model sees the received row, but a refused capture retained
        // only counts and local provenance. It cannot identify that row,
        // even when its prefix is the exact target.
        (host || tagged)
            && self.wire.iter().any(|(old, &id)| {
                !self.stale.contains(old)
                    && !self.injections[id].local
                    && prefix_afi(&old.0) == prefix_afi(&key.0)
                    && (!host || crate::adj_rib_out::is_unicast_host(&old.0))
            })
    }

    /// `index`'s current-session local row is on the wire.
    fn local_row_on_wire(&self, index: usize) -> bool {
        let key = (prefix(index), 0);
        !self.stale.contains(&key)
            && self
                .wire
                .get(&key)
                .is_some_and(|&id| self.injections[id].local)
    }

    /// I8: a stored admitted receipt counts this session's rows exactly,
    /// whether or not the manager offers it now. An unknown host slot is
    /// `usize::MAX`.
    fn check_receipt(&self, receipt: Option<[usize; 8]>) -> Checked {
        let Some(receipt) = receipt else {
            return Ok(());
        };
        let (rows, hosts) = self.current_rows();
        prop_assert!(
            receipt[0] == rows && (receipt[6] == hosts || receipt[6] == usize::MAX),
            "I8: receipt {receipt:?} does not count {rows} rows, {hosts} hosts; wire {}",
            show(&self.wire)
        );
        Ok(())
    }

    /// This session's wire rows, and those that are host routes. GR-stale
    /// rows belong to the ended session.
    fn current_rows(&self) -> (usize, usize) {
        let current = || self.wire.keys().filter(|key| !self.stale.contains(*key));
        let host = |key: &&(Prefix, u32)| crate::adj_rib_out::is_unicast_host(&key.0);
        (current().count(), current().filter(host).count())
    }

    /// I1's liveness half after a clean drain in the hold, and I5.
    fn check_hold(&mut self, drained: bool) -> Checked {
        if drained && self.occupied.is_empty() {
            self.check_deleted_blackholes()?;
        }
        let wanted = self.wanted_blackholes();
        let settled = drained && self.occupied.is_empty() && !self.orf_gated;
        if settled {
            for index in &wanted {
                let live = self.blackholed.get(index).is_some_and(|rows| {
                    rows.iter()
                        .any(|&injection| self.injections[injection].live)
                });
                prop_assert!(
                    live || (!self.local_row_on_wire(*index)
                        && self.accepted_held_rtbh_refusal(*index)),
                    "I1: settled hold does not carry {}'s live exempt row; wire {}",
                    prefix(*index),
                    show(&self.wire)
                );
            }
        }
        Ok(())
    }

    fn release(&mut self) -> Checked {
        if std::env::var("ORACLE_TRACE").is_ok() {
            eprintln!("Release");
        }
        self.occupied.clear();
        self.manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: WAITER_SESSION,
            afi: FAMILY.0,
            safi: FAMILY.1,
        });
        self.held = false;
        self.lagging = false;
        self.observe()?;
        self.drain()?;
        self.resync_ticks()?;
        if self.orf_gated {
            // The peer's refresh opens the re-armed gate.
            self.push_orf(self.deny);
            self.observe()?;
            self.drain()?;
            self.resync_ticks()?;
        }
        // Production re-arms the timer while work stays runnable, so work
        // the ticks never clear would spin it forever.
        prop_assert!(
            !self.manager.resync_tick_pending(),
            "resync work still runnable after {DRAIN_ROUNDS} release ticks"
        );
        Ok(())
    }

    /// The actor arms its resync timer while `resync_tick_pending` reports
    /// runnable work, such as an End-of-RIB held back at release, so that
    /// work lands within a tick of the release.
    fn resync_ticks(&mut self) -> Checked {
        for _ in 0..DRAIN_ROUNDS {
            if !self.manager.resync_tick_pending() {
                break;
            }
            self.manager.resync_dirty_peers_bounded();
            self.observe()?;
            self.drain()?;
        }
        Ok(())
    }

    /// `rows` with each prefix's Add-Path keys renumbered 1.. in a fixed
    /// path order, repeated paths last. RFC 7911 path IDs are opaque and the
    /// daemon keeps a path's key for as long as it is sent, so a long-lived
    /// session's keys need not match a fresh dump's.
    fn renumbered(
        &self,
        rows: impl IntoIterator<Item = ((Prefix, u32), usize)>,
    ) -> BTreeMap<(Prefix, u32), usize> {
        if !self.config.add_path {
            return rows.into_iter().collect();
        }
        let mut paths = BTreeMap::<Prefix, Vec<usize>>::new();
        for ((prefix, _), injection) in rows {
            paths.entry(prefix).or_default().push(injection);
        }
        let mut renumbered = BTreeMap::new();
        for (prefix, mut injections) in paths {
            injections.sort_unstable();
            let mut repeated = Vec::new();
            injections.dedup_by(|next, kept| {
                let same = next == kept;
                if same {
                    repeated.push(*next);
                }
                same
            });
            injections.sort_by_key(|&injection| (self.rank(injection), injection));
            for (key, injection) in (1..).zip(injections.into_iter().chain(repeated)) {
                renumbered.insert((prefix, key), injection);
            }
        }
        renumbered
    }

    fn check_converged(&mut self) -> Checked {
        let expected = self.renumbered(self.expected());
        let wire = self.renumbered(self.wire.iter().map(|(&key, &value)| (key, value)));
        prop_assert!(
            wire == expected,
            "I2: released wire {} differs from a fresh dump {}",
            show(&wire),
            show(&expected)
        );
        // The paths match; each must also carry BLACKHOLE exactly as its
        // current export intends, so a policy retag that announced nothing
        // cannot pass on the old rows.
        for (key, &injection) in &self.wire {
            let row = &self.injections[injection];
            let intended = row.community || self.tags.contains(&(row.prefix, row.preference));
            let sent = self.wire_tag.get(key).copied().unwrap_or(false);
            prop_assert!(
                sent == intended,
                "I2: {}#{} carries BLACKHOLE {sent}, but its export intends {intended}; wire {}",
                key.0,
                key.1,
                show(&self.wire)
            );
        }
        let actual = self
            .manager
            .actual_unicast_advertised_count(peer_v4(OBSERVER));
        prop_assert!(
            actual == wire.len(),
            "I3: actual advertised count {actual} differs from {} wire keys",
            wire.len()
        );
        Ok(())
    }
}

/// Drain-boundary assertions a fixed case requires, independent of any
/// open-defect allowance. `run` executes them once, at the hold's first
/// settled drain or (with [`Require::at_last_drain`]) its last, before the
/// release.
#[derive(Clone, Copy, Default)]
struct Require {
    /// A prefix index whose live current-session exempt row must be on the
    /// wire, optionally at a specific `LOCAL_PREF` (a replacement).
    exempt: Option<(usize, Option<u32>)>,
    /// A prefix index whose exempt row must be absent: the fail-closed
    /// remainder.
    absent: Option<usize>,
    /// A refusal cause whose real metric series must advance during the hold.
    cause: Option<RefusalCause>,
    /// The receiver's distribution mode at the drain.
    grouped: Option<bool>,
    /// A key that must genuinely enter the GR helper's stale set.
    stale: Option<(Prefix, u32)>,
    /// The new session must not carry the refused proof's fallback.
    no_fallback: bool,
    /// A prefix index whose current-session exempt row must not be stale at
    /// the check: a live row is allowed and must clear the helper carry.
    not_stale: Option<usize>,
    /// Check at the hold's last drain rather than the first settled one.
    last_drain: bool,
}

impl Require {
    fn exempt_row(index: usize) -> Self {
        Self {
            exempt: Some((index, None)),
            ..Self::default()
        }
    }

    fn replacement_row(index: usize, preference: u32) -> Self {
        Self {
            exempt: Some((index, Some(preference))),
            ..Self::default()
        }
    }

    fn absent_row(index: usize) -> Self {
        Self {
            absent: Some(index),
            ..Self::default()
        }
    }

    fn with_cause(mut self, cause: RefusalCause) -> Self {
        self.cause = Some(cause);
        self
    }

    fn with_grouped(mut self, grouped: bool) -> Self {
        self.grouped = Some(grouped);
        self
    }

    fn with_stale(mut self, key: (Prefix, u32)) -> Self {
        self.stale = Some(key);
        self
    }

    fn without_fallback(mut self) -> Self {
        self.no_fallback = true;
        self
    }

    fn live_not_stale(mut self, index: usize) -> Self {
        self.not_stale = Some(index);
        self
    }

    fn at_last_drain(mut self) -> Self {
        self.last_drain = true;
        self
    }
}

/// The current session's exempt wire rows with their `LOCAL_PREF`.
fn current_exempt(harness: &Harness) -> impl Iterator<Item = ((Prefix, u32), u32)> + '_ {
    harness
        .wire
        .iter()
        .filter(|(key, _)| !harness.stale.contains(*key))
        .filter_map(|(key, &injection)| {
            let row = &harness.injections[injection];
            (row.exempt && row.live).then_some((*key, row.preference))
        })
}

fn check_required(
    harness: &Harness,
    require: Require,
    cause_before: Option<f64>,
    stale_seen: bool,
) -> Checked {
    let observer = peer_v4(OBSERVER);
    if let Some(cause) = require.cause {
        let now = counter_metric_value(
            &harness.manager.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", cause.metric_label())],
        );
        prop_assert!(
            now > cause_before.unwrap_or(0.0),
            "the hold must record the {cause:?} refusal; metric {} -> {}, wire {}",
            cause_before.unwrap_or(0.0),
            now,
            show(&harness.wire)
        );
        prop_assert!(
            harness.manager.selection_deferred(FAMILY),
            "the refusal drain must stay inside the selection hold; wire {}",
            show(&harness.wire)
        );
    }
    if let Some(grouped) = require.grouped {
        prop_assert!(
            harness.manager.grouped_member_of(observer).is_some() == grouped,
            "the receiver's membership at the drain; wire {}",
            show(&harness.wire)
        );
    }
    if let Some((index, preference)) = require.exempt {
        let row = current_exempt(harness).find(|(key, pref)| {
            key.0 == prefix(index) && preference.is_none_or(|wanted| *pref == wanted)
        });
        prop_assert!(
            row.is_some(),
            "LAN-3692: {}'s live exempt row is not on the wire at the drain{}; wire {}",
            prefix(index),
            preference
                .map(|wanted| format!(" at LOCAL_PREF {wanted}"))
                .unwrap_or_default(),
            show(&harness.wire)
        );
    }
    if let Some(index) = require.absent {
        let row = current_exempt(harness).find(|(key, _)| key.0 == prefix(index));
        prop_assert!(
            row.is_none(),
            "held RTBH remainder: {} must fail closed at the drain; wire {}",
            prefix(index),
            show(&harness.wire)
        );
        // A received host row alone satisfies the host shape, so the case
        // must also want a local RTBH there that is not on the wire.
        prop_assert!(
            harness.wanted_blackholes().contains(&index)
                && !harness.local_row_on_wire(index)
                && harness.accepted_held_rtbh_refusal(index),
            "{}'s fail-closed row is outside the accepted held RTBH remainder; wire {}",
            prefix(index),
            show(&harness.wire)
        );
    }
    if let Some(key) = require.stale {
        prop_assert!(
            stale_seen,
            "the GR helper never carried {key:?} stale during the hold; wire {}",
            show(&harness.wire)
        );
    }
    if require.no_fallback {
        prop_assert!(
            harness.manager.group_recovery_fallback(observer).is_none(),
            "the new session inherited the refused proof's fallback; wire {}",
            show(&harness.wire)
        );
    }
    if let Some(index) = require.not_stale {
        prop_assert!(
            !harness.stale.contains(&(prefix(index), 0)),
            "{} stayed stale although its live row is allowed; wire {}",
            prefix(index),
            show(&harness.wire)
        );
    }
    Ok(())
}

fn run(config: Config, setup: &[Op], hold: &[Op]) -> Checked {
    run_required(config, setup, hold, Require::default())
}

/// Build the pre-hold table from `setup`, then start the selection hold
/// (and, for a late receiver, its first session). The caller holds the
/// harness clock.
fn start_hold(harness: &mut Harness, setup: &[Op]) -> Checked {
    harness.observe()?;
    for op in setup {
        if !op.in_segment() {
            // A settled segment's updates reach the wire checks before the
            // next op changes the intent they are checked against.
            harness.settle();
            harness.observe()?;
        }
        harness.apply(op);
        harness.observe()?;
    }
    harness.settle();
    harness.observe()?;
    harness.drain()?;
    prop_assert!(
        harness.config.late
            || harness
                .manager
                .grouped_member_of(peer_v4(OBSERVER))
                .is_some()
                == harness.config.grouped,
        "the configuration names the receiver's real distribution mode"
    );
    harness.blackholed = harness.exempt_rows();
    harness.track_continuous_blackhole();
    harness.waiter = Some(connect(&mut harness.manager, WAITER, 64, true, false));
    harness.held = true;
    prop_assert!(harness.manager.selection_deferred(FAMILY));
    harness.observe()?;
    if harness.config.late {
        // The receiver's first session establishes inside the hold.
        harness.establish();
        harness.observe()?;
    }
    Ok(())
}

/// [`run`] plus the fixed case's drain-boundary assertions. The setup, hold,
/// allowances, release and convergence are the same phase driver.
fn run_required(config: Config, setup: &[Op], hold: &[Op], require: Require) -> Checked {
    run_counted(config, setup, hold, require).map(|_| ())
}

fn run_counted(
    config: Config,
    setup: &[Op],
    hold: &[Op],
    require: Require,
) -> Result<usize, TestCaseError> {
    let mut harness = Harness::new(config);
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    start_hold(&mut harness, setup)?;
    let cause_before = require.cause.map(|cause| {
        counter_metric_value(
            &harness.manager.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", cause.metric_label())],
        )
    });
    let mut stale_seen = false;
    let mut checked = false;
    let last_drain = hold.iter().rposition(|op| matches!(op, Op::Drain));
    for (position, op) in hold.iter().enumerate() {
        if std::env::var("ORACLE_TRACE").is_ok() {
            eprintln!(
                "{op:?}: dirty={} fallback={:?} orf_pending={:?}",
                harness.manager.dirty_peers.contains(&peer_v4(OBSERVER)),
                harness.manager.group_recovery_fallback(peer_v4(OBSERVER)),
                harness.manager.peer_orf_pending.get(&peer_v4(OBSERVER))
            );
        }
        harness.apply(op);
        harness.observe()?;
        if let Some(key) = require.stale
            && harness.stale.contains(&key)
        {
            stale_seen = true;
        }
        let drained = matches!(op, Op::Drain);
        if drained {
            harness.drain()?;
        }
        let settled = drained && harness.occupied.is_empty() && !harness.orf_gated;
        if settled && !checked && (!require.last_drain || last_drain == Some(position)) {
            checked = true;
            check_required(&harness, require, cause_before, stale_seen)?;
        }
        harness.check_hold(drained)?;
    }
    // End-of-RIB purges the helper's stale rows. Check the last recovery
    // with a free writer before that purge can hide a missed withdrawal.
    harness.occupied.clear();
    harness.drain()?;
    harness.check_hold(true)?;
    harness.release()?;
    harness.check_converged()?;
    Ok(harness.late_races)
}

fn failure_required(config: Config, setup: &[Op], hold: &[Op], require: Require) -> Option<String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_required(config, setup, hold, require)
    })) {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error.to_string()),
        Err(panic) => Some(panic_message(&*panic)),
    }
}

/// `Some(tag)` unless `ORACLE_STRICT` disables this allowance: `1`
/// disables every allowance, a comma-separated list only those tags.
fn allowed(tag: &'static str) -> Option<&'static str> {
    match std::env::var("ORACLE_STRICT") {
        Err(_) => Some(tag),
        Ok(strict) => {
            (strict != "1" && !strict.split(',').any(|disabled| disabled == tag)).then_some(tag)
        }
    }
}

/// The panic's message.
fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string))
        .unwrap_or_default()
}

/// The failing invariant's message, or a panic's.
fn failure(config: Config, setup: &[Op], hold: &[Op]) -> Option<String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(config, setup, hold))) {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error.to_string()),
        Err(panic) => Some(panic_message(&*panic)),
    }
}

/// The failed invariant's label (`I1`..`I4`), or a panic's first clause.
fn invariant(reason: &str) -> &str {
    let reason = reason.strip_prefix("Case failed: ").unwrap_or(reason);
    reason.split(':').next().unwrap_or_default()
}

/// Greedy one-op deletion to a fixpoint, keeping the same failing
/// invariant: proptest's shrinker stops at the first deletion that passes.
fn minimize(
    config: Config,
    mut setup: Vec<Op>,
    mut hold: Vec<Op>,
    label: &str,
) -> (Vec<Op>, Vec<Op>) {
    let same = |setup: &[Op], hold: &[Op]| {
        failure(config, setup, hold).is_some_and(|message| invariant(&message) == label)
    };
    loop {
        let before = setup.len() + hold.len();
        let mut index = 0;
        while index < hold.len() {
            let mut fewer = hold.clone();
            fewer.remove(index);
            if same(&setup, &fewer) {
                hold = fewer;
            } else {
                index += 1;
            }
        }
        let mut index = 0;
        while index < setup.len() {
            let mut fewer = setup.clone();
            fewer.remove(index);
            if same(&fewer, &hold) {
                setup = fewer;
            } else {
                index += 1;
            }
        }
        if setup.len() + hold.len() == before {
            return (setup, hold);
        }
    }
}

fn oracle_config() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|cases| cases.parse().ok())
            .unwrap_or(128),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn gr_hold_matches_a_fresh_session_model() {
    let mut runner = proptest::test_runner::TestRunner::new(oracle_config());
    let strategy = (config_strategy(), pre_hold_strategy(), lag::hold_sequence());
    let late_races = std::cell::Cell::new(0);
    let Err(error) = runner.run(&strategy, |(config, setup, hold)| {
        let count = run_counted(config, &setup, &hold, Require::default())?;
        late_races.set(late_races.get() + count);
        Ok(())
    }) else {
        eprintln!("staggered late GR races: {}", late_races.get());
        if runner.config().cases >= 128 {
            assert!(late_races.get() > 0, "never raced a later GR deadline");
        }
        return;
    };
    let proptest::test_runner::TestError::Fail(reason, (config, setup, hold)) = error else {
        panic!("{error}");
    };
    let reason = reason.to_string();
    let label = invariant(&reason).to_string();
    let (setup, hold) = minimize(config, setup, hold, &label);
    let reason = failure(config, &setup, &hold).unwrap_or(reason);
    panic!("{reason}\nminimized: {config:#?}\nsetup: {setup:#?}\nhold: {hold:#?}");
}

/// I1 must see a withdraw and re-announce split across two UPDATEs: the
/// peer is unblackholed between them, though the channel's end state
/// matches its start.
#[test]
fn i1_catches_a_transient_unblackhole_between_updates() {
    let config = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let transient = |per_update: bool| {
        let mut harness = Harness::new(config);
        harness.apply(&Op::Inject {
            prefix: 0,
            path: 0,
            preference: 0,
            blackhole: false,
        });
        harness.drain().unwrap();
        let host = prefix(0);
        assert_eq!(harness.wire.get(&(host, 0)), Some(&0));
        harness.blackholed = harness.exempt_rows();
        let Prefix::V4(v4) = host else { unreachable!() };
        let mut route = make_route_with_lp(v4, SOURCE, 100);
        route.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![IDENTITY_ASN << 16])]);
        // A seeded transient: the live RTBH row leaves and comes back.
        harness
            .tx
            .try_send(OutboundRouteUpdate {
                withdraw: vec![(host, 0)],
                ..OutboundRouteUpdate::default()
            })
            .unwrap();
        harness
            .tx
            .try_send(OutboundRouteUpdate {
                announce: Arc::new(vec![route]),
                ..OutboundRouteUpdate::default()
            })
            .unwrap();
        harness.held = true;
        harness.per_update_i1 = per_update;
        let observed = harness.observe().map(|_| ());
        if observed.is_ok() {
            assert_eq!(
                harness.wire.get(&(host, 0)),
                Some(&0),
                "the end state matches"
            );
        }
        observed.and_then(|()| harness.check_blackholed())
    };
    let error = transient(true).expect_err("per-update I1 sees the gap");
    assert!(
        error
            .to_string()
            .contains("I1: 198.51.100.1/32 lost its exempt row")
    );
    assert!(
        transient(false).is_ok(),
        "a check after the whole channel cannot see it"
    );
}

/// One envelope that withdraws the live RTBH key and announces its
/// exempt replacement reaches the peer as two UPDATEs, withdrawals first:
/// I1 must see the gap between the phases.
#[test]
fn i1_catches_an_unblackhole_between_an_envelopes_phases() {
    let config = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let replaced = |between_phases: bool| {
        let mut harness = Harness::new(config);
        harness.apply(&Op::Inject {
            prefix: 0,
            path: 0,
            preference: 0,
            blackhole: false,
        });
        harness.apply(&Op::Inject {
            prefix: 0,
            path: 1,
            preference: 1,
            blackhole: false,
        });
        harness.drain().unwrap();
        let host = prefix(0);
        assert_eq!(harness.wire.get(&(host, 0)), Some(&1));
        harness.blackholed = harness.exempt_rows();
        let Prefix::V4(v4) = host else { unreachable!() };
        let mut route = make_route_with_lp(v4, SOURCE, 100);
        route.path_id = 7;
        route.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![IDENTITY_ASN << 16])]);
        // A seeded envelope: drop the live row's key, announce injection
        // 0 (still live and exempt) under another key.
        harness
            .tx
            .try_send(OutboundRouteUpdate {
                withdraw: vec![(host, 0)],
                announce: Arc::new(vec![route]),
                ..OutboundRouteUpdate::default()
            })
            .unwrap();
        harness.held = true;
        harness.per_update_i1 = between_phases;
        let observed = harness.observe().map(|_| ());
        observed.and_then(|()| harness.check_blackholed())
    };
    let error = replaced(true).expect_err("the phase gap unblackholes the peer");
    assert!(
        error
            .to_string()
            .contains("I1: 198.51.100.1/32 lost its exempt row")
    );
    assert!(
        replaced(false).is_ok(),
        "a check after the whole envelope cannot see it"
    );
}

/// One envelope that announces an ordinary row over the last exempt row's
/// Add-Path key, then a live exempt row at the next key, reaches the peer
/// as two UPDATEs (their attributes differ): I1 must see the gap.
#[test]
fn i1_catches_an_unblackhole_between_an_envelopes_announcements() {
    let config = Config {
        grouped: false,
        add_path: true,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let swapped = |per_announcement: bool| {
        let mut harness = Harness::new(config);
        harness.apply(&Op::Inject {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: true,
        });
        harness.drain().unwrap();
        let aggregate = prefix(2);
        assert_eq!(harness.wire.get(&(aggregate, 1)), Some(&0));
        harness.blackholed = harness.exempt_rows();
        // A live ordinary row the seeded envelope moves onto key 1.
        let ordinary = harness.new_injection(2, 120, false, false);
        let Prefix::V4(v4) = aggregate else {
            unreachable!()
        };
        let row = |injection: usize, path_id| {
            let mut route = make_route_with_lp(v4, SOURCE, 100);
            route.path_id = path_id;
            route.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![
                (IDENTITY_ASN << 16) | u32::try_from(injection).unwrap(),
            ])]);
            route
        };
        harness
            .tx
            .try_send(OutboundRouteUpdate {
                announce: Arc::new(vec![row(ordinary, 1), row(0, 2)]),
                ..OutboundRouteUpdate::default()
            })
            .unwrap();
        harness.held = true;
        harness.per_update_i1 = per_announcement;
        let observed = harness.observe().map(|_| ());
        observed.and_then(|()| harness.check_blackholed())
    };
    let error = swapped(true).expect_err("the gap between announcements unblackholes the peer");
    assert!(
        error
            .to_string()
            .contains("I1: 203.0.113.0/24 lost its exempt row")
    );
    assert!(
        swapped(false).is_ok(),
        "a check after all announcements cannot see it"
    );
}

/// I5: an RTBH the operator deletes during the hold leaves the wire inside
/// the hold, for private and grouped receivers, before and after the
/// receiver's session flaps onto a new channel, and under a refused proof.
#[test]
fn deleted_rtbh_leaves_the_wire_inside_the_hold() {
    let config = |grouped| Config {
        grouped,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let setup = vec![
        Op::Inject {
            prefix: 0,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Receive {
            prefix: 3,
            path: 0,
            preference: 0,
            blackhole: false,
        },
    ];
    let delete = Op::Delete { prefix: 0, path: 0 };
    let plain = vec![
        Op::Backpressure(true),
        delete.clone(),
        Op::Backpressure(false),
        Op::Drain,
    ];
    let reconnected = |notification| {
        vec![
            Op::Reconnect {
                notification,
                helper: true,
                gr_families: true,
                writer_full: false,
            },
            Op::Drain,
            delete.clone(),
            Op::Drain,
        ]
    };
    // The RTBH predates the dirty retry, so a refused proof does not keep it.
    let refused = vec![
        Op::Backpressure(true),
        Op::Inject {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::RefuseProof {
            required: true,
            cause: RefusalCause::Allocation,
        },
        delete.clone(),
        Op::Drain,
    ];
    let cases = [
        ("private", config(false), plain.clone()),
        ("private, proof refused", config(false), refused.clone()),
        ("grouped, proof refused", config(true), refused),
        ("grouped", config(true), plain),
        ("private, reset", config(false), reconnected(true)),
        ("grouped, reset", config(true), reconnected(true)),
        (
            "private, flapped toward a GR helper",
            config(false),
            reconnected(false),
        ),
        (
            "grouped, flapped toward a GR helper",
            config(true),
            reconnected(false),
        ),
    ];
    let failed: Vec<_> = cases
        .into_iter()
        .filter_map(|(name, config, hold)| {
            failure(config, &setup, &hold).map(|reason| format!("{name}: {reason}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The wire model drops a row a GR helper already held as stale when the
/// session flaps again before our End-of-RIB (RFC 4724 4.2).
#[test]
fn consecutive_flaps_drop_rows_already_stale() {
    let mut harness = Harness::new(Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    });
    harness.apply(&Op::Inject {
        prefix: 0,
        path: 0,
        preference: 0,
        blackhole: false,
    });
    harness.drain().unwrap();
    let key = (prefix(0), 0);
    let flap = Op::Reconnect {
        notification: false,
        helper: true,
        gr_families: true,
        writer_full: true,
    };
    harness.apply(&flap);
    harness.observe().unwrap();
    assert!(
        harness.stale.contains(&key),
        "the first flap retains the row"
    );
    harness.apply(&flap);
    harness.observe().unwrap();
    assert!(
        !harness.wire.contains_key(&key) && harness.blackholed.is_empty(),
        "the second flap deletes the row the first left stale"
    );
}

/// I5's last-row exception covers only a prefix's single exempt row: with
/// two obsolete RTBH rows and the replacement still pending, it flags both.
#[test]
fn i5_flags_obsolete_rtbh_rows_beyond_the_last() {
    let mut harness = Harness::new(Config {
        grouped: false,
        add_path: true,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    });
    for path in [1, 2] {
        let obsolete = harness.new_injection(0, 0, true, false);
        harness.injections[obsolete].live = false;
        harness.injections[obsolete].deleted = true;
        harness.wire.insert((prefix(0), path), obsolete);
    }
    let pending = harness.new_injection(0, 1, true, false);
    harness.local.insert((0, 2), pending);
    assert!(harness.check_deleted_blackholes().is_err());
    harness.wire.remove(&(prefix(0), 2));
    assert!(harness.check_deleted_blackholes().is_ok());
}

/// I5 across a clean flap toward a GR helper: the peer keeps the ended
/// session's rows stale until our End-of-RIB, which the hold defers, so an
/// RTBH deleted before the new session re-sends it must be withdrawn on the
/// new session inside the hold. The two minimized flap orders, for host and
/// BLACKHOLE-aggregate RTBHs, private and grouped. Red proof: without the
/// carried stale exempt keys every case keeps the deleted RTBH.
#[test]
fn stale_rtbh_at_a_gr_helper_leaves_the_wire_inside_the_hold() {
    let flap = |writer_full| Op::Reconnect {
        notification: false,
        helper: true,
        gr_families: true,
        writer_full,
    };
    let mut failed = Vec::new();
    for grouped in [false, true] {
        let config = Config {
            grouped,
            add_path: false,
            per_client_best: false,
            orf: false,
            limit: false,
            late: false,
        };
        for (prefix, blackhole) in [(1, false), (2, true)] {
            let inject = Op::Inject {
                prefix,
                path: 1,
                preference: 0,
                blackhole,
            };
            let delete = Op::Delete { prefix, path: 1 };
            let orders = [
                (
                    "delete behind the new writer",
                    vec![
                        inject.clone(),
                        flap(true),
                        delete.clone(),
                        Op::Backpressure(false),
                        Op::Drain,
                    ],
                ),
                (
                    "delete stuck before the flap",
                    vec![
                        inject.clone(),
                        Op::Backpressure(true),
                        delete.clone(),
                        flap(false),
                        Op::Drain,
                    ],
                ),
            ];
            for (order, hold) in orders {
                if let Some(reason) = failure(config, &[], &hold) {
                    failed.push(format!(
                        "grouped={grouped} prefix {prefix} {order}: {reason}"
                    ));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A grouped receiver's session ends cleanly toward a GR helper while an
/// RTBH host is on the wire; the new session registers behind a full
/// writer, the writer frees, and the host is deleted before the new table
/// is admitted. Its resync then leaves it dirty but partially caught up,
/// with the received ordinary row still held, and that must not hold back
/// the stale RTBH's withdrawal.
#[test]
fn partially_caught_up_reconnect_withdraws_a_stale_rtbh() {
    let config = Config {
        grouped: true,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let setup = [Op::Receive {
        prefix: 3,
        path: 0,
        preference: 0,
        blackhole: false,
    }];
    let hold = [
        Op::Inject {
            prefix: 0,
            path: 2,
            preference: 0,
            blackhole: false,
        },
        Op::Reconnect {
            notification: false,
            helper: false,
            gr_families: false,
            writer_full: true,
        },
        Op::Backpressure(false),
        Op::Delete { prefix: 0, path: 2 },
        Op::Drain,
    ];
    if let Some(reason) = failure(config, &setup, &hold) {
        panic!("{reason}");
    }
}

/// I6 against the over-carry: a grouped receiver holds an ordinary aggregate,
/// misses an RTBH that replaces it behind a full writer, and flaps toward a
/// GR helper; the RTBH is deleted before the new session's table is
/// admitted, and the aggregate is desired again but held. The helper keeps
/// its stale aggregate until release. Red proof:
/// without the desired-row check the flush withdraws it.
#[test]
fn stale_ordinary_row_survives_an_over_carried_rtbh_key() {
    let setup = [Op::Inject {
        prefix: 2,
        path: 0,
        preference: 0,
        blackhole: false,
    }];
    let hold = [
        Op::Backpressure(true),
        Op::Inject {
            prefix: 2,
            path: 1,
            preference: 2,
            blackhole: true,
        },
        Op::Reconnect {
            notification: false,
            helper: true,
            gr_families: true,
            writer_full: true,
        },
        Op::Delete { prefix: 2, path: 1 },
        Op::Backpressure(false),
        Op::Drain,
    ];
    // Grouped only: behind a full writer a private Adj-RIB-Out keeps the
    // aggregate, so the RTBH key is never carried. The private form is
    // `private_helper_keeps_its_stale_ordinary_row_under_a_dropped_rtbh`.
    let config = Config {
        grouped: true,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    if let Some(reason) = failure(config, &setup, &hold) {
        panic!("{reason}");
    }
}

/// I5 across a flap before the hold arms: the GR helper keeps our RTBH
/// stale, the new session's table waits behind a full writer, a waiter then
/// arms the hold and the RTBH is deleted. The helper must not keep the
/// deleted RTBH until release. A fresh session's writer starts empty, so
/// this pins the mechanism, not a production sequence; the deferred
/// registration in `gr_helper_stale_exempt` is the reachable one. Red
/// proof: without carrying the exempt keys of a helper teardown outside a
/// hold, it does.
#[test]
fn pre_hold_flap_leaves_a_deleted_rtbh_stale() {
    let config = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let setup = [
        Op::Inject {
            prefix: 1,
            path: 2,
            preference: 0,
            blackhole: false,
        },
        Op::Reconnect {
            notification: false,
            helper: false,
            gr_families: false,
            writer_full: true,
        },
    ];
    let hold = [
        Op::Delete { prefix: 1, path: 2 },
        Op::Backpressure(false),
        Op::Drain,
    ];
    if let Some(reason) = failure(config, &setup, &hold) {
        panic!("{reason}");
    }
}

/// A carried RTBH key whose prefix still has another route waits; once
/// that route is deleted too, the next flush withdraws the stale RTBH
/// inside the hold. Red proof: dropping the waiting keys after the first
/// flush leaves it until release.
/// This fresh private session needs no common admission-proof allocation:
/// the control exercises carried-key coverage without injecting a failure.
#[test]
fn waiting_stale_rtbh_leaves_once_its_prefix_has_no_route() {
    let reconnect = Op::Reconnect {
        notification: false,
        helper: false,
        gr_families: false,
        writer_full: true,
    };
    let cases = [
        (
            Config {
                grouped: false,
                add_path: false,
                per_client_best: false,
                orf: false,
                limit: false,
                late: false,
            },
            vec![
                Op::Inject {
                    prefix: 2,
                    path: 0,
                    preference: 0,
                    blackhole: true,
                },
                Op::Inject {
                    prefix: 2,
                    path: 1,
                    preference: 0,
                    blackhole: false,
                },
                reconnect.clone(),
                Op::Delete { prefix: 2, path: 0 },
                // Catch up the session, then run the re-armed helper flush
                // while the sibling still covers the carried key.
                Op::Resync,
                Op::Resync,
                Op::Delete { prefix: 2, path: 1 },
                Op::Drain,
            ],
        ),
        (
            Config {
                grouped: false,
                add_path: true,
                per_client_best: false,
                orf: false,
                limit: false,
                late: false,
            },
            vec![
                Op::Inject {
                    prefix: 1,
                    path: 1,
                    preference: 0,
                    blackhole: false,
                },
                Op::Inject {
                    prefix: 1,
                    path: 0,
                    preference: 0,
                    blackhole: false,
                },
                reconnect,
                Op::Delete { prefix: 1, path: 1 },
                Op::Resync,
                Op::Resync,
                Op::Delete { prefix: 1, path: 0 },
                Op::Drain,
            ],
        ),
    ];
    let failed: Vec<_> = cases
        .into_iter()
        .filter_map(|(config, hold)| failure(config, &[], &hold))
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Each `Regroup` trigger really moves a grouped receiver onto the per-peer
/// path and back, so the op cannot pass vacuously.
#[test]
fn regroup_triggers_move_a_grouped_receiver() {
    let config = Config {
        grouped: true,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    for kind in [
        RegroupKind::Slow,
        RegroupKind::PeerPolicy,
        RegroupKind::Conditional,
    ] {
        let mut harness = Harness::new(config);
        let observer = peer_v4(OBSERVER);
        assert!(harness.manager.grouped_member_of(observer).is_some());
        harness.apply(&Op::Regroup { kind, on: true });
        assert!(
            harness.manager.grouped_member_of(observer).is_none(),
            "{kind:?} on leaves the group"
        );
        harness.apply(&Op::Regroup { kind, on: false });
        assert!(
            harness.manager.grouped_member_of(observer).is_some(),
            "{kind:?} off rejoins a group"
        );
    }
}

/// A grouped receiver that leaves its group while dirty still owes the
/// withdrawal of a row deleted behind its full writer. Red proof: dropping
/// the leaver's owed withdrawals in `recompute_update_group` fails every
/// trigger here.
#[test]
fn regroup_leaver_keeps_its_owed_withdrawals() {
    let setup = vec![
        Op::Inject {
            prefix: 0,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Inject {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: false,
        },
    ];
    let mut failed = Vec::new();
    for per_client_best in [false, true] {
        let config = Config {
            grouped: true,
            add_path: false,
            per_client_best,
            orf: false,
            limit: false,
            late: false,
        };
        for kind in [
            RegroupKind::Slow,
            RegroupKind::PeerPolicy,
            RegroupKind::Conditional,
        ] {
            for prefix in [0, 2] {
                let hold = [
                    Op::Backpressure(true),
                    Op::Delete { prefix, path: 0 },
                    Op::Regroup { kind, on: true },
                    Op::Backpressure(false),
                    Op::Drain,
                ];
                if let Some(reason) = failure(config, &setup, &hold) {
                    failed.push(format!(
                        "pcb={per_client_best} {kind:?} prefix {prefix}: {reason}"
                    ));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// I5 under refused proof: an RTBH the refused retry itself admitted, then
/// deleted in the hold, leaves the wire inside the hold. Single-best (a),
/// and Add-Path (b) where the deleted path holds the key an unadmitted
/// exempt path would take while another exempt row covers the prefix.
#[test]
fn refused_retry_admitted_rtbh_leaves_the_wire_inside_the_hold() {
    let single = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let host = |path, preference| Op::Inject {
        prefix: 1,
        path,
        preference,
        blackhole: false,
    };
    let cases = [
        (
            "a: single-best",
            single,
            vec![
                Op::Backpressure(true),
                host(2, 0),
                Op::RefuseProof {
                    required: true,
                    cause: RefusalCause::Allocation,
                },
                Op::Delete { prefix: 1, path: 2 },
                Op::Drain,
            ],
        ),
        (
            "b: Add-Path with a covering exempt row",
            Config {
                add_path: true,
                ..single
            },
            vec![
                host(0, 0),
                Op::Backpressure(true),
                host(2, 0),
                Op::RefuseProof {
                    required: true,
                    cause: RefusalCause::Allocation,
                },
                host(1, 0),
                Op::Delete { prefix: 1, path: 0 },
                Op::Drain,
            ],
        ),
    ];
    let failed: Vec<_> = cases
        .into_iter()
        .filter_map(|(name, config, hold)| {
            failure(config, &[], &hold).map(|reason| format!("{name}: {reason}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The minimized hold-start case, checked between each envelope's phases
/// with every allowance off: a frozen ordinary path at `#1` and an exempt
/// RTBH path at `#2` keep their keys when the hold starts, so the prefix
/// never loses its blackhole.
#[test]
fn hold_start_keeps_add_path_rtbh_key_between_phases() {
    for (per_client_best, limit) in [(false, false), (true, false), (false, true), (true, true)] {
        let config = Config {
            grouped: false,
            add_path: true,
            per_client_best,
            orf: false,
            limit,
            late: false,
        };
        let setup = [
            Op::Inject {
                prefix: 2,
                path: 1,
                preference: 2,
                blackhole: false,
            },
            Op::Inject {
                prefix: 2,
                path: 0,
                preference: 0,
                blackhole: true,
            },
        ];
        if let Some(reason) = failure(config, &setup, &[]) {
            panic!("{config:?}: {reason}");
        }
    }
    // A source promoted to RTBH while a demoted one leaves, in one
    // backpressured pass, takes over the leaving RTBH row's key, so the swap
    // is one in-place replacement.
    let config = Config {
        grouped: false,
        add_path: true,
        per_client_best: false,
        orf: true,
        limit: false,
        late: false,
    };
    let inject = |prefix, path, preference, blackhole| Op::Inject {
        prefix,
        path,
        preference,
        blackhole,
    };
    let hold = [
        inject(2, 1, 0, true),
        Op::Backpressure(true),
        inject(2, 0, 0, true),
        inject(2, 1, 0, false),
        Op::Backpressure(false),
        Op::Drain,
        Op::Orf { deny: 8 },
    ];
    if let Some(reason) = failure(config, &[inject(2, 0, 0, false)], &hold) {
        panic!("rtbh swap: {reason}");
    }
}

/// I6 shapes: a hold never puts more than `send_max` paths on a prefix.
/// 1. In one pass, an ordinary source at `#1` is promoted to RTBH and takes
///    over the deleted RTBH row's `#2`; the freeze backstop keeps its old
///    `#1`, which must count against the limit when a new RTBH path arrives.
/// 2. In one pass, a frozen row holds `#1`, an ordinary source at `#2` is
///    promoted and a higher-ranked RTBH path arrives: the promoted source's
///    own `#2` is reserved before a new key is allocated.
#[test]
fn hold_keeps_add_path_rows_within_send_max() {
    let config = Config {
        grouped: false,
        add_path: true,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let inject = |path, preference, blackhole| Op::Inject {
        prefix: 2,
        path,
        preference,
        blackhole,
    };
    let cases = [
        (
            "retained own row",
            vec![inject(0, 2, false), inject(1, 1, true)],
            vec![
                Op::Backpressure(true),
                inject(0, 2, true),
                Op::Delete { prefix: 2, path: 1 },
                Op::Backpressure(false),
                Op::Drain,
                inject(2, 0, true),
            ],
        ),
        (
            "reserved own key",
            vec![inject(0, 2, false), inject(1, 1, false)],
            vec![
                Op::Backpressure(true),
                inject(1, 1, true),
                inject(2, 3, true),
                Op::Backpressure(false),
                Op::Drain,
            ],
        ),
    ];
    let failures: Vec<_> = cases
        .into_iter()
        .filter_map(|(name, setup, hold)| {
            failure(config, &setup, &hold).map(|reason| format!("{name}: {reason}"))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Outside a hold, an ordinary path that outranks an announced RTBH path
/// takes a new key: the RTBH row keeps its key, so no UPDATE leaves the
/// prefix without its blackhole. Rank-ordered keys re-announced `#1` with
/// the ordinary path before the RTBH path reached `#2`.
#[test]
fn add_path_rtbh_keeps_its_key_when_an_ordinary_path_outranks_it() {
    for per_client_best in [false, true] {
        let config = Config {
            grouped: false,
            add_path: true,
            per_client_best,
            orf: false,
            limit: false,
            late: false,
        };
        let setup = [
            Op::Inject {
                prefix: 2,
                path: 0,
                preference: 0,
                blackhole: true,
            },
            Op::Inject {
                prefix: 2,
                path: 1,
                preference: 2,
                blackhole: false,
            },
        ];
        if let Some(reason) = failure(config, &setup, &[]) {
            panic!("{config:?}: {reason}");
        }
    }
}

/// Outside a hold, deleting the ordinary path ranked above an RTBH path
/// withdraws only the deleted path's key. Rank-ordered keys withdrew the
/// RTBH path's `#2` before re-announcing it at `#1`.
#[test]
fn add_path_rtbh_keeps_its_key_when_the_path_above_it_is_deleted() {
    for per_client_best in [false, true] {
        let config = Config {
            grouped: false,
            add_path: true,
            per_client_best,
            orf: false,
            limit: false,
            late: false,
        };
        let setup = [
            Op::Inject {
                prefix: 2,
                path: 0,
                preference: 2,
                blackhole: false,
            },
            Op::Inject {
                prefix: 2,
                path: 1,
                preference: 0,
                blackhole: true,
            },
            Op::Delete { prefix: 2, path: 0 },
        ];
        if let Some(reason) = failure(config, &setup, &[]) {
            panic!("{config:?}: {reason}");
        }
    }
}

/// One pass that demotes an RTBH source to an ordinary path and adds a new
/// RTBH path (here a hold's backpressured release) hands the demoted path's
/// key to the new RTBH path in place; the demoted path takes another key.
/// Keeping the demoted path on its key replaced the last blackhole with an
/// ordinary row before the new RTBH path reached its own key.
#[test]
fn add_path_new_rtbh_takes_over_a_demoted_rtbh_key() {
    for per_client_best in [false, true] {
        let config = Config {
            grouped: false,
            add_path: true,
            per_client_best,
            orf: false,
            limit: false,
            late: false,
        };
        let setup = [Op::Inject {
            prefix: 2,
            path: 1,
            preference: 0,
            blackhole: true,
        }];
        let hold = [
            Op::Backpressure(true),
            Op::Inject {
                prefix: 2,
                path: 1,
                preference: 0,
                blackhole: false,
            },
            Op::Inject {
                prefix: 2,
                path: 0,
                preference: 0,
                blackhole: true,
            },
        ];
        if let Some(reason) = failure(config, &setup, &hold) {
            panic!("{config:?}: {reason}");
        }
    }
}

fn add_path_config() -> Config {
    Config {
        grouped: false,
        add_path: true,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    }
}

/// A GR helper keeps `#1` (ordinary) and `#2` (RTBH) as stale across a
/// reconnect outside the hold. The new session's dump plans keys on an
/// empty table and puts the RTBH path at `#1`, the ordinary one at `#2`:
/// if the ordinary row went first, `#2` would replace the stale RTBH row
/// while `#1` still held the stale ordinary row, so the dump sends every
/// blackholing row before any ordinary one.
#[test]
fn gr_reconnect_dump_sends_rtbh_rows_first() {
    let setup = [
        Op::Inject {
            prefix: 2,
            path: 0,
            preference: 2,
            blackhole: false,
        },
        Op::Inject {
            prefix: 2,
            path: 1,
            preference: 0,
            blackhole: true,
        },
        Op::Reconnect {
            notification: false,
            helper: true,
            gr_families: true,
            writer_full: false,
        },
    ];
    if let Some(reason) = failure(add_path_config(), &setup, &[]) {
        panic!("{reason}");
    }
}

/// An RTBH path added during the hold takes a fresh key beside the frozen
/// ordinary row and keeps it at release, though it now ranks first:
/// renumbering by rank would swap the two rows' keys at release.
#[test]
fn hold_added_rtbh_keeps_its_key_at_release() {
    let setup = [Op::Inject {
        prefix: 2,
        path: 0,
        preference: 0,
        blackhole: false,
    }];
    let hold = [Op::Inject {
        prefix: 2,
        path: 1,
        preference: 2,
        blackhole: true,
    }];
    if let Some(reason) = failure(add_path_config(), &setup, &hold) {
        panic!("{reason}");
    }
}

/// The receiver reads the rank swap and the sibling's withdrawal together.
/// Check keys at each envelope, not just the surviving row at drain time.
#[test]
fn lagged_received_blackhole_keeps_its_key_across_rank_swap_and_withdrawal() {
    let receive = |path, preference| Op::Receive {
        prefix: 2,
        path,
        preference,
        blackhole: true,
    };
    let setup = [
        receive(0, 1),
        receive(1, 0),
        Op::Lag(true),
        receive(1, 2),
        Op::ReceiveWithdraw { prefix: 2, path: 0 },
        Op::Lag(false),
    ];
    run(add_path_config(), &setup, &[]).unwrap();
}

/// Two received paths of one peer fill the send limit before the hold; an
/// RTBH path added during it replaces a frozen received row in place.
#[test]
fn hold_rtbh_displaces_a_frozen_received_row_at_the_limit() {
    let receive = |path| Op::Receive {
        prefix: 2,
        path,
        preference: 0,
        blackhole: false,
    };
    let setup = [receive(0), receive(1)];
    let hold = [Op::Inject {
        prefix: 2,
        path: 0,
        preference: 2,
        blackhole: true,
    }];
    if let Some(reason) = failure(add_path_config(), &setup, &hold) {
        panic!("{reason}");
    }
}

/// Outside a hold, one pass deletes a local RTBH path at `#1` while the
/// received path at `#2` gains BLACKHOLE. The received path must take over
/// `#1` in place, its old `#2` leaving, rather than keep `#2` while the
/// withdraw phase removes `#1`, the prefix's last blackhole, before the new
/// blackhole is announced.
#[test]
fn received_path_gaining_blackhole_takes_over_a_deleted_rtbh_key() {
    let setup = [
        Op::Inject {
            prefix: 2,
            path: 0,
            preference: 2,
            blackhole: true,
        },
        Op::Receive {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Backpressure(true),
        Op::Delete { prefix: 2, path: 0 },
        Op::Receive {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: true,
        },
        Op::Backpressure(false),
        Op::Drain,
    ];
    if let Some(reason) = failure(add_path_config(), &setup, &[]) {
        panic!("{reason}");
    }
}

/// One pass (a dirty resync after backpressure) deletes a local RTBH path at
/// `#1` while export policy starts tagging the local ordinary path at `#2`
/// with BLACKHOLE: the tagged path takes over `#1` in place.
#[test]
fn policy_tagged_path_takes_over_a_deleted_rtbh_key() {
    let setup = [
        Op::Inject {
            prefix: 2,
            path: 0,
            preference: 2,
            blackhole: true,
        },
        Op::Inject {
            prefix: 2,
            path: 1,
            preference: 0,
            blackhole: false,
        },
        Op::Backpressure(true),
        Op::Delete { prefix: 2, path: 0 },
        Op::Tag {
            prefix: 2,
            path: 1,
            received: false,
            exclusive: false,
        },
        Op::Resync,
    ];
    if let Some(reason) = failure(add_path_config(), &setup, &[]) {
        panic!("{reason}");
    }
}

/// One export-policy replacement drops the BLACKHOLE tag of the path at
/// `#1` and tags the path at `#2`: the newly tagged path takes over `#1` in
/// place, so the untagged path never replaces the prefix's last blackhole
/// first.
#[test]
fn policy_retag_moves_the_blackhole_key_in_place() {
    let setup = [
        Op::Inject {
            prefix: 2,
            path: 0,
            preference: 2,
            blackhole: false,
        },
        Op::Inject {
            prefix: 2,
            path: 1,
            preference: 0,
            blackhole: false,
        },
        Op::Tag {
            prefix: 2,
            path: 0,
            received: false,
            exclusive: false,
        },
        Op::Tag {
            prefix: 2,
            path: 1,
            received: false,
            exclusive: true,
        },
    ];
    if let Some(reason) = failure(add_path_config(), &setup, &[]) {
        panic!("{reason}");
    }
}

/// One distribution window: peer P1 withdraws its BLACKHOLE path at `#1`
/// while peer P2's path at `#2` gains BLACKHOLE. After the withdraw phase
/// the receiver must still hold a blackhole for the prefix.
#[test]
fn received_blackhole_moves_between_peers_in_one_window() {
    let (updates, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    super::distribution_window::untimed_window(&mut manager);
    let (first, second) = (Ipv4Addr::new(192, 0, 2, 91), Ipv4Addr::new(192, 0, 2, 92));
    let _first = connect(&mut manager, first, 64, false, false);
    let _second = connect(&mut manager, second, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (tx, mut rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(observer, OBSERVER_SESSION, tx);
    if let RibUpdate::PeerUp {
        export_policy,
        add_path_send_families,
        sendable_families,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY];
        *export_policy = Some(private_policy(None));
        *add_path_send_families = add_path_limits([FAMILY], u32::try_from(ADD_PATH_MAX).unwrap());
    }
    manager.handle_update(up);
    let Prefix::V4(v4) = prefix(2) else {
        unreachable!()
    };
    let path = |from: Ipv4Addr, preference: u32, blackhole: bool| {
        let mut route = make_route_with_lp(v4, from, preference);
        if blackhole {
            AttrSet::edit(&mut route.attributes, |attributes| {
                attributes.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_BLACKHOLE,
                ]));
            });
        }
        route
    };
    let received = |from: Ipv4Addr, announced: Vec<Route>, withdrawn| RibUpdate::RoutesReceived {
        peer: peer_v4(from),
        session_id: u64::from(from.octets()[3]),
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    let blackhole = |route: &Route| {
        route
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
    };
    let mut wire = HashMap::new();
    manager.handle_update(received(first, vec![path(first, 200, true)], vec![]));
    drain_route_chunks(&mut manager);
    manager.handle_update(received(second, vec![path(second, 100, false)], vec![]));
    drain_route_chunks(&mut manager);
    while let Ok(update) = rx.try_recv() {
        for route in update.announce.iter() {
            wire.insert(route.path_id, blackhole(route));
        }
    }
    assert_eq!(wire, HashMap::from([(1, true), (2, false)]));
    // The second update is already queued when the first settles, so the
    // distribution window admits it and both land in one pass.
    updates
        .try_send(received(second, vec![path(second, 100, true)], vec![]))
        .unwrap();
    manager.handle_update(received(first, vec![], vec![(prefix(2), 0)]));
    drain_route_chunks(&mut manager);
    assert!(
        updates.capacity() == updates.max_capacity(),
        "the window took the queued update"
    );
    while let Ok(update) = rx.try_recv() {
        for key in update.unicast_withdrawals() {
            wire.remove(&key.1);
        }
        assert!(
            wire.values().any(|&blackholed| blackholed),
            "the withdraw phase left the prefix without a blackhole: {wire:?}"
        );
        for route in update.announce.iter() {
            wire.insert(route.path_id, blackhole(route));
        }
    }
    assert_eq!(wire, HashMap::from([(1, true)]));
}

/// One pass replaces an ordinary path at `#1` and an RTBH path at `#2` with
/// two new BLACKHOLE paths, the higher-ranked one carrying OTC toward an
/// RFC 9234 peer. The OTC gate drops that one after planning, so it must not
/// take over the departing RTBH key: the sendable RTBH path replaces `#2` in
/// place, and the withdraw phase only removes `#1`.
#[test]
fn otc_blocked_path_never_takes_the_departing_rtbh_key() {
    let mut manager = manager_with_dormant_waiter();
    let observer = peer_v4(OBSERVER);
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer: observer,
        session_id: OBSERVER_SESSION,
        local_role: Some(rustbgpd_wire::BgpRole::Peer),
    });
    let (tx, mut rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(observer, OBSERVER_SESSION, tx);
    if let RibUpdate::PeerUp {
        export_policy,
        add_path_send_families,
        sendable_families,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY];
        *export_policy = Some(private_policy(None));
        *add_path_send_families = add_path_limits([FAMILY], u32::try_from(ADD_PATH_MAX).unwrap());
    }
    manager.handle_update(up);
    let Prefix::V4(v4) = prefix(2) else {
        unreachable!()
    };
    let local = |path_id: u32, preference: u32, blackhole: bool, otc: bool| {
        let mut route = make_route_with_lp(v4, SOURCE, preference);
        set_peer(&mut route, crate::PeerId::LOCAL);
        route.origin_type = crate::route::RouteOrigin::Local;
        route.path_id = path_id;
        AttrSet::edit(&mut route.attributes, |attributes| {
            if blackhole {
                attributes.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_BLACKHOLE,
                ]));
            }
            if otc {
                attributes.push(PathAttribute::OnlyToCustomer(65_001));
            }
        });
        route
    };
    let inject = |manager: &mut RibManager, route| {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute { route, reply });
        result.try_recv().unwrap().unwrap();
    };
    let delete = |manager: &mut RibManager, path_id| {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: prefix(2),
            path_id,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        assert!(result.try_recv().unwrap().unwrap().removed);
    };
    let blackhole = |route: &Route| {
        route
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
    };
    let mut wire = HashMap::new();
    inject(&mut manager, local(17, 300, false, false));
    inject(&mut manager, local(23, 100, true, false));
    while let Ok(update) = rx.try_recv() {
        for route in update.announce.iter() {
            wire.insert(route.path_id, blackhole(route));
        }
    }
    assert_eq!(wire, HashMap::from([(1, false), (2, true)]));
    // A full writer owes every change until the resync timer retries it.
    let writer = manager.outbound_peers[&observer].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    delete(&mut manager, 17);
    delete(&mut manager, 23);
    inject(&mut manager, local(29, 500, true, true));
    inject(&mut manager, local(31, 400, true, false));
    drop(occupied);
    manager.resync_dirty_peers_bounded();
    let mut announced = 0;
    while let Ok(update) = rx.try_recv() {
        for key in update.unicast_withdrawals() {
            wire.remove(&key.1);
        }
        assert!(
            wire.values().any(|&blackholed| blackholed),
            "the withdraw phase left the prefix without a blackhole: {wire:?}"
        );
        for route in update.announce.iter() {
            assert_eq!(route.path_id, 2, "only the sendable RTBH path is announced");
            announced += 1;
            wire.insert(route.path_id, blackhole(route));
        }
    }
    assert_eq!(announced, 1);
    assert_eq!(wire, HashMap::from([(2, true)]));
}

/// I2 compares the exported BLACKHOLE state, not only path identities: a
/// row still carrying a tag its export no longer intends (a policy retag
/// that announced nothing) fails, and the converged wire passes.
#[test]
fn i2_catches_a_stale_blackhole_tag() {
    let tagged = |stale: bool| {
        let mut harness = Harness::new(add_path_config());
        harness.apply(&Op::Inject {
            prefix: 2,
            path: 0,
            preference: 2,
            blackhole: false,
        });
        harness.apply(&Op::Inject {
            prefix: 2,
            path: 1,
            preference: 0,
            blackhole: false,
        });
        harness.drain().unwrap();
        harness.apply(&Op::Tag {
            prefix: 2,
            path: 0,
            received: false,
            exclusive: false,
        });
        harness.drain().unwrap();
        let before = (harness.wire[&(prefix(2), 1)], harness.wire[&(prefix(2), 2)]);
        assert_eq!(before, (harness.local[&(2, 0)], harness.local[&(2, 1)]));
        harness.apply(&Op::Tag {
            prefix: 2,
            path: 1,
            received: false,
            exclusive: true,
        });
        harness.drain().unwrap();
        assert_eq!(
            (harness.wire[&(prefix(2), 1)], harness.wire[&(prefix(2), 2)]),
            (before.1, before.0)
        );
        if stale {
            // Seed the old placement: the first path still tagged on the
            // wire, the second not.
            for (key, &injection) in &harness.wire {
                let first = harness.injections[injection].preference
                    == harness.injections[harness.local[&(2, 0)]].preference;
                harness.wire_tag.insert(*key, first);
            }
        }
        harness.check_converged()
    };
    assert!(tagged(false).is_ok(), "the retag converges");
    let error = tagged(true).expect_err("a stale tag placement fails I2");
    assert!(error.to_string().contains("I2:"), "{error}");
}

/// A GR-helper flap before the hold leaves our host route stale while the
/// new session waits behind a full writer, and the route is deleted before
/// the hold. Release frees the writer but leaves the End-of-RIB pending;
/// the resync timer the actor arms for it sends that End-of-RIB, so the
/// helper purges the stale row.
#[test]
fn release_tick_sends_the_end_of_rib_that_purges_a_stale_row() {
    let config = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let setup = [
        Op::Inject {
            prefix: 0,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Reconnect {
            notification: false,
            helper: false,
            gr_families: false,
            writer_full: true,
        },
        Op::Delete { prefix: 0, path: 0 },
    ];
    if let Some(reason) = failure(config, &setup, &[]) {
        panic!("{reason}");
    }
}

/// The timer race the actor's GR sweep once lost: the absent peer's
/// deadline falls due with a bulk UPDATE queued, its drain runs past the
/// source's later deadline, and the source's refresh, queued after the
/// earlier cutoff but before its own deadline, must still close its window.
/// Red proof: sweeping every deadline up to the current time at the earlier
/// turn expires the source's deadline (I7).
#[test]
fn queued_refresh_closes_its_window_behind_an_earlier_drain() {
    let config = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let setup = [
        Op::Receive {
            prefix: 3,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::RestartPeer {
            source: false,
            restart: 1,
            stale: 0,
        },
        Op::RestartPeer {
            source: true,
            restart: 1,
            stale: 3,
        },
        Op::QueueBulk,
        Op::AdvanceToDeadline,
        Op::QueueRefresh,
        Op::AdvanceToDeadline,
    ];
    if let Some(reason) = failure(config, &setup, &[Op::Drain]) {
        panic!("{reason}");
    }
}

/// The received BLACKHOLE expires before the late refresh. Its withdrawal
/// is legitimate, unlike a gap while a local blackhole is still selected.
#[test]
fn late_refresh_reannounces_an_expired_blackhole() {
    let setup = [
        Op::Receive {
            prefix: 0,
            path: 0,
            preference: 0,
            blackhole: true,
        },
        Op::RestartPeer {
            source: false,
            restart: 1,
            stale: 0,
        },
        Op::RestartPeer {
            source: true,
            restart: 1,
            stale: 2,
        },
        Op::AdvancePastDeadlinesAndRefresh,
    ];
    let mut harness = Harness::new(Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    });
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    for op in &setup {
        harness.apply(op);
        harness.observe().unwrap();
    }
    assert_eq!(harness.late_withdrawals, HashSet::from([(prefix(0), 0)]));
    assert_eq!(harness.late_announcements, HashSet::from([prefix(0)]));
    harness.settle();
    // observe requires the withdrawal before the fresh announcement.
    harness.observe().unwrap();
    assert_eq!(harness.wire.len(), 1);
    assert_eq!(
        harness.wire.get(&(prefix(0), 0)),
        harness.received.get(&(0, 0))
    );
    assert!(harness.exempt_rows().contains_key(&0));
    assert!((harness.source_expirations() - 1.0).abs() < f64::EPSILON);
}

/// The expired received BLACKHOLE won until its sweep. A plain local path
/// then takes over the row in place until the late refresh.
#[test]
fn late_refresh_replaces_an_expired_blackhole_in_place() {
    let config = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let setup = [
        Op::Inject {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Receive {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: true,
        },
        Op::RestartPeer {
            source: false,
            restart: 1,
            stale: 0,
        },
        Op::RestartPeer {
            source: true,
            restart: 1,
            stale: 2,
        },
        Op::AdvancePastDeadlinesAndRefresh,
    ];
    if let Some(reason) = failure(config, &setup, &[]) {
        panic!("{reason}");
    }
}

/// A refused send leaves one row owed. The late sweep and refresh wait for
/// the same retry, so the client may see only the fresh announcement.
#[test]
fn late_refresh_waits_for_an_owed_row() {
    let config = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    };
    let setup = [
        Op::Receive {
            prefix: 0,
            path: 1,
            preference: 0,
            blackhole: false,
        },
        Op::Backpressure(true),
        Op::Inject {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Backpressure(false),
        Op::RestartPeer {
            source: false,
            restart: 1,
            stale: 0,
        },
        Op::RestartPeer {
            source: true,
            restart: 1,
            stale: 2,
        },
        Op::AdvancePastDeadlinesAndRefresh,
    ];
    if let Some(reason) = failure(config, &setup, &[]) {
        panic!("{reason}");
    }
}

/// A later race in the same case restarts the absent peer again once its
/// first window has expired, so every race keeps its second GR deadline.
/// Red proof: keeping the expired window's state skips the second restart,
/// and the manager holds no absent deadline.
#[test]
fn a_later_race_restarts_the_absent_peer_after_its_window_expired() {
    let mut harness = Harness::new(Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: false,
        limit: false,
        late: false,
    });
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    let restart = Op::RestartPeer {
        source: false,
        restart: 1,
        stale: 0,
    };
    harness.apply(&restart);
    harness.apply(&Op::AdvanceToDeadline);
    harness.settle();
    assert!(
        !harness
            .manager
            .gr_stale_deadlines
            .contains_key(&peer_v4(ABSENT)),
        "the first window expired"
    );
    harness.apply(&restart);
    assert!(
        harness
            .manager
            .gr_stale_deadlines
            .contains_key(&peer_v4(ABSENT)),
        "the later race restarted the absent peer"
    );
}

/// I3 under every path id: a grouped receiver under a limit whose first
/// session establishes inside the hold behind a full writer was never sent
/// an exempt row deleted inside the hold, so the row takes no slot in its
/// advertised count. Seeding the limiter from the group's desired view kept
/// it counted after release in both grouped modes. The sweep's other
/// variants and a reconnect after the delete count the wire exactly too.
#[test]
fn limited_member_established_behind_a_full_writer_counts_its_wire() {
    let config = |grouped, per_client_best, limit, late| Config {
        grouped,
        add_path: false,
        per_client_best,
        orf: false,
        limit,
        late,
    };
    let variants = [
        ("grouped single-best", config(true, false, true, true), true),
        (
            "grouped per-client-best",
            config(true, true, true, true),
            true,
        ),
        ("without the limit", config(true, false, false, true), true),
        ("without late", config(true, false, true, false), true),
        ("private", config(false, false, true, true), true),
        (
            "without backpressure",
            config(true, false, true, true),
            false,
        ),
    ];
    let mut failed: Vec<_> = (0..PATH_IDS.len())
        .flat_map(|path| {
            variants
                .iter()
                .filter_map(move |&(name, config, backpressure)| {
                    let mut setup = vec![Op::Inject {
                        prefix: 1,
                        path,
                        preference: 0,
                        blackhole: false,
                    }];
                    if backpressure {
                        setup.push(Op::Backpressure(true));
                    }
                    failure(config, &setup, &[Op::Delete { prefix: 1, path }])
                        .map(|reason| format!("{name}, path {path}: {reason}"))
                })
        })
        .collect();
    // A reconnect after the delete starts a session with an empty limiter.
    let setup = [
        Op::Inject {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Backpressure(true),
    ];
    let hold = [
        Op::Delete { prefix: 1, path: 0 },
        Op::Reconnect {
            notification: false,
            helper: false,
            gr_families: false,
            writer_full: false,
        },
    ];
    failed.extend(
        failure(config(true, false, true, true), &setup, &hold)
            .map(|reason| format!("reconnected after the delete: {reason}")),
    );
    assert!(failed.is_empty(), "{failed:#?}");
}

/// I1 at release: a received RTBH withdrawn before the hold behind a full
/// writer is re-received inside it, and an IMMEDIATE ORF or a `GShut`
/// outbound refresh forces a resync the gate defers. Release must
/// replace the stale row in place. Running the deferred resync on the
/// frozen best withdrew it in one UPDATE and re-announced it in the next.
/// The withdrawal comes from the source's stale deadline or its own UPDATE.
#[test]
fn deferred_forced_resync_keeps_a_rereceived_rtbh_at_release() {
    let config = Config {
        grouped: false,
        add_path: false,
        per_client_best: false,
        orf: true,
        limit: false,
        late: false,
    };
    let rtbh = Op::Receive {
        prefix: 0,
        path: 0,
        preference: 0,
        blackhole: true,
    };
    let swept = [
        rtbh.clone(),
        Op::Backpressure(true),
        Op::RestartPeer {
            source: true,
            restart: 1,
            stale: 2,
        },
        Op::AdvanceToDeadline,
    ];
    let withdrawn = [
        rtbh.clone(),
        Op::Backpressure(true),
        Op::ReceiveWithdraw { prefix: 0, path: 0 },
    ];
    let without_orf = Config {
        orf: false,
        ..config
    };
    let triggers = [
        (config, Op::Orf { deny: 0 }),
        (config, Op::Orf { deny: 14 }),
        (config, Op::RefreshOutbound),
        (without_orf, Op::RefreshOutbound),
        (
            Config {
                grouped: true,
                ..without_orf
            },
            Op::RefreshOutbound,
        ),
        (
            Config {
                grouped: true,
                per_client_best: true,
                ..without_orf
            },
            Op::RefreshOutbound,
        ),
    ];
    let mut failed = Vec::new();
    for (name, setup) in [("stale sweep", &swept[..]), ("withdrawal", &withdrawn[..])] {
        for (config, trigger) in &triggers {
            let hold = [rtbh.clone(), trigger.clone()];
            if let Some(reason) = failure(*config, setup, &hold) {
                failed.push(format!("{name}, {config:?}, {trigger:?}: {reason}"));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// I5 after a regroup on and off across a full-writer reconnect inside the
/// hold. The receiver leaves its group, its session ends cleanly toward a
/// GR helper, and the new session registers privately behind a full writer,
/// so it sends nothing and stays dirty. It then rejoins the group still
/// dirty. Joining without an admission proof put it in recovery fallback,
/// and while the hold froze the withdrawal the fallback could not prove,
/// every resync tick refused its whole table: the new RTBH never went out
/// and the session never caught up, so the deleted RTBH the helper kept as
/// stale stayed on the wire until the release. The other regroup triggers,
/// per-client best, a GR-capable new session and a reset run the same
/// sequence; an Add-Path receiver is private and only reconnects.
#[test]
fn regroup_across_a_full_writer_reconnect_withdraws_a_deleted_exempt_row() {
    let config = |grouped, add_path, per_client_best| Config {
        grouped,
        add_path,
        per_client_best,
        orf: false,
        limit: false,
        late: false,
    };
    let setup = [Op::Inject {
        prefix: 1,
        path: 1,
        preference: 0,
        blackhole: false,
    }];
    let reconnect = |notification, helper| Op::Reconnect {
        notification,
        helper,
        gr_families: helper,
        writer_full: true,
    };
    let hold = |kind, reconnect| {
        vec![
            Op::Regroup { kind, on: true },
            reconnect,
            Op::Regroup { kind, on: false },
            Op::Inject {
                prefix: 0,
                path: 0,
                preference: 0,
                blackhole: false,
            },
            Op::Backpressure(false),
            Op::Delete { prefix: 1, path: 1 },
            Op::Drain,
        ]
    };
    let conditional = RegroupKind::Conditional;
    let cases = [
        (
            "conditional",
            config(true, false, false),
            hold(conditional, reconnect(false, false)),
        ),
        (
            "peer policy",
            config(true, false, false),
            hold(RegroupKind::PeerPolicy, reconnect(false, false)),
        ),
        (
            "slow peer",
            config(true, false, false),
            hold(RegroupKind::Slow, reconnect(false, false)),
        ),
        (
            "per-client best",
            config(true, false, true),
            hold(conditional, reconnect(false, false)),
        ),
        (
            "GR-capable new session",
            config(true, false, false),
            hold(conditional, reconnect(false, true)),
        ),
        (
            "reset",
            config(true, false, false),
            hold(conditional, reconnect(true, false)),
        ),
        (
            "Add-Path",
            config(false, true, false),
            hold(conditional, reconnect(false, false)),
        ),
    ];
    let failed: Vec<_> = cases
        .into_iter()
        .filter_map(|(name, config, hold)| {
            failure(config, &setup, &hold).map(|reason| format!("{name}: {reason}"))
        })
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
}

/// I1 after a regroup on and off around a reconnect whose new session
/// already sent rows: its writer is free, so it sends its table, then a full
/// writer leaves it dirty owing a new RTBH when it rejoins its group. Joining
/// without an admission proof stalled it in recovery fallback the same way,
/// so the new RTBH waited for the release. A clean end, a GR-capable new
/// session, a reset, an ordinary delete and per-client best run the same
/// sequence.
#[test]
fn regroup_after_a_reconnect_that_sent_rows_announces_a_new_exempt_row() {
    let config = |per_client_best| Config {
        grouped: true,
        add_path: false,
        per_client_best,
        orf: false,
        limit: false,
        late: false,
    };
    let conditional = RegroupKind::Conditional;
    let sent_setup = [
        Op::Inject {
            prefix: 1,
            path: 1,
            preference: 0,
            blackhole: false,
        },
        Op::Inject {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Receive {
            prefix: 3,
            path: 0,
            preference: 0,
            blackhole: false,
        },
    ];
    let sent = |notification, helper, delete: Op| {
        vec![
            Op::Regroup {
                kind: conditional,
                on: true,
            },
            Op::Reconnect {
                notification,
                helper,
                gr_families: helper,
                writer_full: false,
            },
            Op::Backpressure(true),
            Op::Inject {
                prefix: 4,
                path: 0,
                preference: 0,
                blackhole: true,
            },
            Op::Regroup {
                kind: conditional,
                on: false,
            },
            Op::Inject {
                prefix: 0,
                path: 0,
                preference: 0,
                blackhole: false,
            },
            Op::Backpressure(false),
            delete,
            Op::Drain,
        ]
    };
    let exempt = Op::Delete { prefix: 1, path: 1 };
    let ordinary = Op::Delete { prefix: 2, path: 0 };
    let single = config(false);
    let mut failed = Vec::new();
    for (name, config, hold) in [
        ("sent rows", single, sent(false, false, exempt.clone())),
        (
            "sent rows, GR-capable new session",
            single,
            sent(false, true, exempt.clone()),
        ),
        (
            "sent rows, reset",
            single,
            sent(true, false, exempt.clone()),
        ),
        (
            "sent rows, ordinary delete",
            single,
            sent(false, false, ordinary),
        ),
        (
            "sent rows, per-client best",
            config(true),
            sent(false, false, exempt),
        ),
    ] {
        failed
            .extend(failure(config, &sent_setup, &hold).map(|reason| format!("{name}: {reason}")));
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The successor's empty admission proof is refused while its initial
/// received row is held. Moving the writer must not make that row look sent.
fn refused_successor_fixture(
    index: usize,
    per_client_best: bool,
    per_peer_limit: bool,
    rejoin: bool,
) -> Checked {
    use crate::manager::update_groups::admitted_recovery::{DAEMON_LIMIT_BYTES, PEER_LIMIT_BYTES};

    let (cause, other) = if per_peer_limit {
        ("peer_limit", "daemon_limit")
    } else {
        ("daemon_limit", "peer_limit")
    };
    let count = |manager: &RibManager, cause: &str| {
        counter_metric_value(
            &manager.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", cause)],
        )
    };
    let observer = peer_v4(OBSERVER);
    let mut harness = Harness::new(Config {
        grouped: true,
        add_path: false,
        per_client_best,
        orf: false,
        limit: false,
        late: false,
    });
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    harness.observe()?;
    harness.apply(&Op::Receive {
        prefix: index,
        path: 0,
        preference: 0,
        blackhole: false,
    });
    harness.observe()?;
    harness.settle();
    harness.observe()?;
    harness.drain()?;
    assert!(harness.wire.contains_key(&(prefix(index), 0)));
    assert!(harness.manager.grouped_member_of(observer).is_some());
    harness.waiter = Some(connect(&mut harness.manager, WAITER, 64, true, false));
    harness.held = true;
    assert!(harness.manager.selection_deferred(FAMILY));
    harness.observe()?;

    if per_peer_limit {
        harness
            .manager
            .pending_group_admitted
            .set_test_peer_limit(0);
    } else {
        harness
            .manager
            .pending_group_admitted
            .set_test_daemon_limit(0);
    }
    harness.manager.mark_outbound_dirty(observer);
    harness
        .manager
        .distribute_scoped_resync([observer], HashMap::new(), false);
    let before = count(&harness.manager, cause);
    let other_before = count(&harness.manager, other);
    harness.apply(&Op::Reconnect {
        notification: false,
        helper: false,
        gr_families: false,
        writer_full: false,
    });
    harness.observe()?;
    assert!(harness.manager.grouped_member_of(observer).is_some());
    assert!(
        count(&harness.manager, cause) > before,
        "{cause} did not refuse"
    );
    assert_eq!(count(&harness.manager, other), other_before);
    let ledger = &mut harness.manager.pending_group_admitted;
    ledger.set_test_peer_limit(PEER_LIMIT_BYTES);
    ledger.set_test_daemon_limit(DAEMON_LIMIT_BYTES);

    harness.apply(&Op::Regroup {
        kind: RegroupKind::Slow,
        on: true,
    });
    harness.observe()?;
    assert!(harness.manager.grouped_member_of(observer).is_none());
    if rejoin {
        harness.apply(&Op::Regroup {
            kind: RegroupKind::Slow,
            on: false,
        });
        harness.observe()?;
        assert!(harness.manager.grouped_member_of(observer).is_some());
    }
    harness.release()?;
    harness.check_converged()
}

#[test]
fn budget_refusal_at_the_successor_then_slow_regroup_keeps_the_received_route() {
    let mut failed = Vec::new();
    for index in [1, 2] {
        // received /32 and /24
        for per_client_best in [false, true] {
            for per_peer_limit in [true, false] {
                for rejoin in [false, true] {
                    if let Err(error) =
                        refused_successor_fixture(index, per_client_best, per_peer_limit, rejoin)
                    {
                        failed.push(format!(
                            "{} per_client_best={per_client_best} per_peer_limit={per_peer_limit} rejoin={rejoin}: {error}",
                            prefix(index)
                        ));
                    }
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A grouped or Add-Path refusal receiver for a dedicated signature case.
fn refusal_config(per_client_best: bool, add_path: bool) -> Config {
    Config {
        grouped: !add_path,
        add_path,
        per_client_best,
        orf: false,
        limit: false,
        late: false,
    }
}

fn injected(prefix: usize, blackhole: bool) -> Op {
    Op::Inject {
        prefix,
        path: 0,
        preference: 0,
        blackhole,
    }
}

/// A live admitted host, so the refusal has an initial-replay proof to fail
/// on and the receiver starts with an exempt row.
fn seeded_host() -> [Op; 1] {
    [injected(0, false)]
}

/// The dedicated hold: fill the writer, inject a new exempt host, refuse the
/// named admission proof, optionally move to the private path, then drain.
/// A limit cause keeps the ledger pressure on through that drain and
/// restores it only after the drain-boundary assertions.
fn refusal_hold(regroup: bool, cause: RefusalCause) -> Vec<Op> {
    let mut hold = vec![
        Op::Backpressure(true),
        injected(1, false),
        Op::RefuseProof {
            required: true,
            cause,
        },
    ];
    if regroup {
        hold.push(Op::Regroup {
            kind: RegroupKind::Conditional,
            on: true,
        });
    }
    hold.push(Op::Drain);
    if cause != RefusalCause::Allocation {
        hold.push(Op::RestoreAdmissionLimits);
        hold.push(Op::Drain);
    }
    hold
}

/// LAN-3692's fixed matrix: both best modes × grouped or leaver × no
/// unrelated row, received row before the hosts, received row after them.
/// Every case must record the named refusal and carry the new exempt host at
/// the drain. The labels print on green for mutation evidence.
#[test]
fn refusal_fallback_does_not_stall_a_new_exempt_row() {
    let mut failed = Vec::new();
    for (per_client_best, best) in [(false, "single-best"), (true, "per-client-best")] {
        for (regroup, placement) in [(false, "grouped"), (true, "leaver")] {
            for (received, received_label) in [
                (None, "no unrelated row"),
                (Some(3), "received row a"),
                (Some(4), "received row b"),
            ] {
                let label = format!("{placement} {best}, {received_label}");
                let setup = match received {
                    None => seeded_host().to_vec(),
                    Some(index) => vec![
                        seeded_host()[0].clone(),
                        Op::Receive {
                            prefix: index,
                            path: 0,
                            preference: 0,
                            blackhole: false,
                        },
                    ],
                };
                let require = Require::exempt_row(1)
                    .with_cause(RefusalCause::Allocation)
                    .with_grouped(!regroup);
                match failure_required(
                    refusal_config(per_client_best, false),
                    &setup,
                    &refusal_hold(regroup, RefusalCause::Allocation),
                    require,
                ) {
                    Some(reason) => failed.push(format!("{label}: {reason}")),
                    None => eprintln!("LAN-3692 fixed case ok: {label}"),
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The peer and daemon byte limits are real refusal causes. The pressure
/// stays on for the first drain: the new exempt host must move from the
/// count receipt without a fresh full proof.
#[test]
fn limit_refusals_do_not_stall_a_new_exempt_row_while_pressure_is_on() {
    let mut failed = Vec::new();
    for cause in [RefusalCause::PeerLimit, RefusalCause::DaemonLimit] {
        for (regroup, per_client_best, placement) in [
            (false, false, "grouped single-best"),
            (true, true, "leaver per-client-best"),
        ] {
            let label = format!("{cause:?} {placement}");
            let require = Require::exempt_row(1)
                .with_cause(cause)
                .with_grouped(!regroup);
            match failure_required(
                refusal_config(per_client_best, false),
                &seeded_host(),
                &refusal_hold(regroup, cause),
                require,
            ) {
                Some(reason) => failed.push(format!("{label}: {reason}")),
                None => eprintln!("LAN-3692 limit case ok: {label}"),
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The unprovable signatures fail closed at the drain and converge only
/// at release. No `allowed()` call decides this test, so its outcome does
/// not depend on `ORACLE_STRICT`.
#[test]
fn unprovable_remainders_fail_closed_until_release() {
    let mut failed = Vec::new();
    let mut case = |label: &str, setup: &[Op], hold: &[Op], require: Require| match failure_required(
        refusal_config(false, false),
        setup,
        hold,
        require,
    ) {
        Some(reason) => failed.push(format!("{label}: {reason}")),
        None => eprintln!("held RTBH remainder case ok: {label}"),
    };
    case(
        "non-host community RTBH with an admitted nonlocal",
        &[
            seeded_host()[0].clone(),
            Op::Receive {
                prefix: 3,
                path: 0,
                preference: 0,
                blackhole: false,
            },
        ],
        &[
            Op::Backpressure(true),
            injected(2, true),
            Op::RefuseProof {
                required: true,
                cause: RefusalCause::Allocation,
            },
            Op::Drain,
        ],
        Require::absent_row(2).with_cause(RefusalCause::Allocation),
    );
    case(
        "host with an admitted nonlocal host",
        &[
            Op::Inject {
                prefix: 2,
                path: 0,
                preference: 0,
                blackhole: false,
            },
            Op::Receive {
                prefix: 0,
                path: 0,
                preference: 0,
                blackhole: false,
            },
        ],
        &refusal_hold(false, RefusalCause::Allocation),
        Require::absent_row(1).with_cause(RefusalCause::Allocation),
    );
    case(
        "tagged aggregate over frozen received OLD at the same key",
        &[Op::Receive {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: false,
        }],
        &[
            Op::Backpressure(true),
            injected(0, false),
            Op::RefuseProof {
                required: true,
                cause: RefusalCause::Allocation,
            },
            injected(2, true),
            Op::Drain,
        ],
        Require::absent_row(2).with_cause(RefusalCause::Allocation),
    );
    assert!(failed.is_empty(), "{failed:#?}");
}

/// The accepted remainder is per row, not per receiver: while a non-host
/// RTBH beside a received aggregate waits for release, a new host on the
/// same receiver is still proven absent by the host-key counts and must be
/// sent. Once the refusal holds the non-host row, and before the host is
/// injected (a delivered row joins the continuous history), the accepted
/// contract covers the non-host row and not the host, so narrowing or
/// widening it past the two shapes fails here.
#[test]
fn held_non_host_remainder_does_not_excuse_a_provable_host() {
    let setup = [
        seeded_host()[0].clone(),
        Op::Receive {
            prefix: 3,
            path: 0,
            preference: 0,
            blackhole: false,
        },
    ];
    let hold = [
        Op::Backpressure(true),
        injected(2, true),
        Op::RefuseProof {
            required: true,
            cause: RefusalCause::Allocation,
        },
        // The refusal frees the writer; refill it so the host waits behind
        // it whatever the recovery retry does.
        Op::Backpressure(true),
        injected(1, false),
        Op::Backpressure(false),
        Op::Drain,
    ];
    let mut harness = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&harness.rt);
    {
        let _clock = rt.enter();
        start_hold(&mut harness, &setup).unwrap();
        for op in &hold[..3] {
            harness.apply(op);
            harness.observe().unwrap();
        }
        assert!(
            harness.accepted_held_rtbh_refusal(2),
            "the non-host RTBH beside a received aggregate is the accepted remainder"
        );
        assert!(
            !harness.accepted_held_rtbh_refusal(1),
            "a host the host-key counts prove absent is outside the accepted remainder"
        );
        // Inject the host behind the full writer: it is wanted but not yet
        // on the wire, the state a widened contract would excuse.
        for op in &hold[3..5] {
            harness.apply(op);
            harness.observe().unwrap();
        }
        assert!(!harness.occupied.is_empty(), "the writer is full");
        assert!(
            harness
                .local
                .iter()
                .any(|(&(i, _), &id)| i == 1 && harness.injections[id].live)
                && !harness.local_row_on_wire(1),
            "the host is wanted but still behind the full writer; wire {}",
            show(&harness.wire)
        );
        assert!(
            !harness.accepted_held_rtbh_refusal(1),
            "a pending host the host-key counts prove absent is outside the accepted remainder"
        );
    }
    let require = Require {
        absent: Some(2),
        ..Require::exempt_row(1).with_cause(RefusalCause::Allocation)
    };
    if let Some(reason) = failure_required(refusal_config(false, false), &setup, &hold, require) {
        panic!("a provable host waited behind the non-host remainder: {reason}");
    }
    eprintln!("held RTBH remainder case ok: provable host beside a held non-host row");
}

/// A known-key replacement must not borrow the new-key remainder: the old
/// host row is at the hold start, so its replacement path must be admitted
/// even though a received host elsewhere makes the host-key totals unequal.
#[test]
fn known_key_replacement_with_a_nonlocal_host_is_not_masked() {
    let setup = [
        seeded_host()[0].clone(),
        Op::Receive {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        },
    ];
    let hold = [
        Op::Backpressure(true),
        // The proof already covers the replaced key. A genuinely new key in
        // the same batch is what grows the ledger and forces the reservation
        // refusal; the replacement is still the row this case judges.
        injected(2, true),
        Op::Inject {
            prefix: 0,
            path: 1,
            preference: 1,
            blackhole: false,
        },
        Op::RefuseProof {
            required: true,
            cause: RefusalCause::Allocation,
        },
        // This tagged aggregate drove growth, but its own admission is
        // intentionally ambiguous beside the received host.
        Op::Delete { prefix: 2, path: 0 },
        Op::Drain,
    ];
    let require = Require::replacement_row(0, 108).with_cause(RefusalCause::Allocation);
    if let Some(reason) = failure_required(refusal_config(false, false), &setup, &hold, require) {
        panic!("known-key replacement was masked or stalled: {reason}");
    }
    eprintln!("LAN-3692 fixed case ok: known-key replacement with a nonlocal host");
}

/// Add-Path is outside this remainder: its private refusal path must
/// announce the new host on its own evidence, which fails if a widened
/// allowance ever hides an Add-Path stall.
#[test]
fn add_path_refusal_announces_a_new_exempt_row_outside_lan_3692() {
    let require = Require::exempt_row(1).with_cause(RefusalCause::Allocation);
    if let Some(reason) = failure_required(
        refusal_config(false, true),
        &seeded_host(),
        &refusal_hold(false, RefusalCause::Allocation),
        require,
    ) {
        panic!("Add-Path refusal is not covered by LAN-3692: {reason}");
    }
    eprintln!("LAN-3692 fixed case ok: Add-Path refusal outside the remainder");
}

/// The refusal and the GR-helper carry happen in the order their gates
/// actually allow: the old host is deleted while dirty and the new host's
/// proof growth is really refused on S1; the S1 drain settles the new host.
/// A clean flap then registers S2 behind a full writer. The helper carries
/// the live new host stale, S2 inherits no refused-proof fallback, and the
/// initial table clears the stale carry once the writer drains. I5 still
/// requires the deleted old host to leave before End-of-RIB.
#[test]
fn gr_helper_stale_host_and_a_refused_new_host_release_together() {
    let live = (prefix(1), 0);
    let hold = [
        Op::Backpressure(true),
        Op::Delete { prefix: 0, path: 0 },
        injected(1, false),
        Op::RefuseProof {
            required: true,
            cause: RefusalCause::Allocation,
        },
        Op::Drain,
        Op::Reconnect {
            notification: false,
            helper: true,
            gr_families: true,
            writer_full: true,
        },
        Op::Backpressure(false),
        Op::Drain,
    ];
    let require = Require::exempt_row(1)
        .with_cause(RefusalCause::Allocation)
        .with_grouped(true)
        .with_stale(live)
        .without_fallback()
        .live_not_stale(1)
        .at_last_drain();
    match failure_required(refusal_config(false, false), &seeded_host(), &hold, require) {
        Some(reason) => panic!("grouped GR stale/refused host: {reason}"),
        None => eprintln!("LAN-3692 fixed case ok: grouped GR stale/refused host"),
    }
}

fn inject_local_aggregate(manager: &mut RibManager, prefix: Ipv4Prefix) {
    let mut route = make_route(prefix, SOURCE);
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ]);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
}

fn local_source_visits() -> usize {
    crate::adj_rib_out::LOCAL_SOURCE_ITER_VISITS.with(std::cell::Cell::get)
}

/// Work-count regression: with one held exempt candidate, 8 and 32 distinct
/// unrelated received *and* local ordinary rows must produce the same number
/// of witness evaluations and the same number of actual provenance rows
/// visited. A scan of `local_sources` per candidate fails this; the receipt's
/// host counters are O(1).
#[expect(
    clippy::too_many_lines,
    reason = "one fixture counts physical receiver rows and two work counters around the same commit"
)]
#[test]
fn unrelated_row_count_does_not_change_admission_witness_work() {
    use crate::manager::slice_timing::group_work;

    fn witnessed(rows: usize) -> (usize, Option<bool>, usize) {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect(&mut manager, SOURCE, 256, false, false);
        let mut observer = connect(&mut manager, OBSERVER, 256, false, false);
        let observer_peer = peer_v4(OBSERVER);
        assert!(manager.grouped_member_of(observer_peer).is_some());
        let initial = observer.try_recv().expect("observer initial EOR");
        assert_eq!(initial.end_of_rib, vec![FAMILY]);

        let received: Vec<_> = (0..rows)
            .map(|index| {
                let third = u8::try_from(index).unwrap();
                make_route_with_lp(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 0, third, 0), 24),
                    SOURCE,
                    100,
                )
            })
            .collect();
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: SOURCE_SESSION,
            announced: received,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        for index in 0..rows {
            inject_local_aggregate(
                &mut manager,
                Ipv4Prefix::new(Ipv4Addr::new(10, 1, u8::try_from(index).unwrap(), 0), 24),
            );
        }
        inject_host(
            &mut manager,
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
        );

        let mut announced = std::collections::BTreeSet::new();
        while let Ok(update) = observer.try_recv() {
            for route in update.announce.iter() {
                announced.insert(route.prefix);
            }
        }
        let received_rows = announced
            .iter()
            .filter(|prefix| {
                matches!(prefix, Prefix::V4(v4) if v4.len == 24 && v4.addr.octets()[1] == 0)
            })
            .count();
        let local_rows = announced
            .iter()
            .filter(|prefix| {
                matches!(prefix, Prefix::V4(v4) if v4.len == 24 && v4.addr.octets()[1] == 1)
            })
            .count();
        assert_eq!(received_rows, rows, "observed received ordinary rows");
        assert_eq!(local_rows, rows, "observed local ordinary provenance rows");

        let _waiter = connect(&mut manager, WAITER, 256, true, false);
        assert!(manager.selection_deferred(FAMILY));
        let sender = manager.outbound_peers[&observer_peer].clone();
        let occupied: Vec<_> =
            std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect();
        inject_host(
            &mut manager,
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
        );
        manager.pending_group_admitted.set_test_peer_limit(0);
        manager.mark_outbound_dirty(observer_peer);
        drop(occupied);
        let witness_before = group_work()
            .get("held_admission_witness_key")
            .copied()
            .unwrap_or(0);
        manager.distribute_scoped_resync([observer_peer], HashMap::new(), false);
        let witness_after = group_work()
            .get("held_admission_witness_key")
            .copied()
            .unwrap_or(0);
        // Measure the production witness alone on a key it must prove
        // absent, not the whole resync: other passes may legitimately walk
        // provenance.
        let probe = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 99), 32));
        let source_before = local_source_visits();
        let verdict = manager.refusal_unicast_key_admitted(observer_peer, probe, 0);
        let probe_visits = local_source_visits() - source_before;
        manager.pending_group_admitted.set_test_peer_limit(
            crate::manager::update_groups::admitted_recovery::PEER_LIMIT_BYTES,
        );
        (witness_after - witness_before, verdict, probe_visits)
    }

    let (eight_witness, eight_verdict, eight_visits) = witnessed(8);
    let (thirty_two_witness, thirty_two_verdict, thirty_two_visits) = witnessed(32);
    assert_eq!(
        eight_verdict,
        Some(false),
        "the refused state must prove a missing host absent"
    );
    assert_eq!(
        thirty_two_verdict,
        Some(false),
        "the refused state must prove a missing host absent"
    );
    assert!(
        eight_witness > 0,
        "the refusal ladder must evaluate the held candidate, not skip it"
    );
    assert_eq!(
        eight_witness, thirty_two_witness,
        "one held candidate must be evaluated the same number of times at 8 and 32 rows"
    );
    assert_eq!(
        eight_visits, 0,
        "one witness lookup must not visit provenance rows; visited {eight_visits} at 8 rows"
    );
    assert_eq!(
        thirty_two_visits, 0,
        "one witness lookup must not visit provenance rows; visited {thirty_two_visits} at 32 rows"
    );
}

#[test]
fn live_change_to_a_proven_source_path_reaches_the_writer_before_release() {
    // The two injections have the same key and preference, but different
    // identity communities. The oracle must see the second body at the drain.
    let host = injected(0, false);
    for per_client_best in [false, true] {
        run_required(
            refusal_config(per_client_best, false),
            &[],
            &[
                Op::RefuseProof {
                    required: false,
                    cause: RefusalCause::PeerLimit,
                },
                host.clone(),
                host.clone(),
                Op::Drain,
            ],
            Require::exempt_row(0).with_cause(RefusalCause::PeerLimit),
        )
        .unwrap();
    }
}

#[test]
fn a_blocked_reconnected_writer_gets_the_changed_host_body() {
    let hold = [
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::PeerLimit,
        },
        injected(0, false),
        Op::Reconnect {
            notification: false,
            helper: false,
            gr_families: false,
            writer_full: false,
        },
        Op::Backpressure(true),
        Op::Inject {
            prefix: 2,
            path: 2,
            preference: 0,
            blackhole: true,
        },
        Op::Delete { prefix: 2, path: 2 },
        injected(0, false),
        Op::Resync,
        Op::Drain,
    ];
    run(refusal_config(false, false), &[], &hold).unwrap();
}

#[test]
fn forced_refresh_replays_an_unchanged_private_body_after_refusal() {
    let mut h = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&h.rt);
    let _clock = rt.enter();
    let observer = peer_v4(OBSERVER);
    h.apply(&Op::Receive {
        prefix: 3,
        path: 0,
        preference: 0,
        blackhole: false,
    });
    h.drain().unwrap();
    h.waiter = Some(connect(&mut h.manager, WAITER, 64, true, false));
    h.held = true;
    for op in refusal_hold(true, RefusalCause::Allocation) {
        h.apply(&op);
        h.observe().unwrap();
    }
    // The leaver's old group rows have keys but no private bodies. Admit
    // another host on the private writer, so an equality skip is observable.
    h.apply(&injected(0, false));
    h.drain().unwrap();
    let host = prefix(0);
    assert!(h.manager.grouped_member_of(observer).is_none());
    assert!(h.manager.held_admission_proof_refused(observer));
    assert!(h.manager.private_common_admission_incomplete(observer));
    assert!(h.manager.adj_ribs_out[&observer].get(&host, 0).is_some());
    assert!(h.wire.contains_key(&(host, 0)));
    h.apply(&Op::RefreshOutbound);
    assert!(
        std::iter::from_fn(|| h.rx.try_recv().ok())
            .map(delivered)
            .any(|u| u.announce.iter().any(|r| r.prefix == host)),
        "a transport-only change must reach the writer despite an identical RIB body"
    );
}

/// Slow-peer isolation moves the receiver to a private writer. Draining it
/// during the hold must recover the host missed behind the full grouped writer.
#[test]
fn refused_grouped_proof_then_slow_regroup_keeps_the_live_exempt_row() {
    let setup = [
        injected(1, false),
        Op::Backpressure(true),
        injected(0, false),
    ];
    let hold = [
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::Allocation,
        },
        Op::Regroup {
            kind: RegroupKind::Slow,
            on: true,
        },
        Op::Drain,
    ];
    run(refusal_config(false, false), &setup, &hold).unwrap();
}

/// Under refused recovery proof on an Add-Path receiver, deleting the
/// advertised RTBH path while a higher-preference RTBH replacement waits for
/// admission must never unblackhole the prefix during the hold.
#[test]
fn add_path_refused_proof_keeps_deleted_rtbh_until_replacement_admits() {
    let config = Config {
        grouped: false,
        add_path: true,
        per_client_best: false,
        orf: false,
        limit: true,
        late: false,
    };
    for cause in [
        RefusalCause::Allocation,
        RefusalCause::PeerLimit,
        RefusalCause::DaemonLimit,
    ] {
        // Historical 8-op minimized sequence (complete private table).
        let historical = [
            Op::Inject {
                prefix: 1,
                path: 1,
                preference: 1,
                blackhole: true,
            },
            Op::Inject {
                prefix: 2,
                path: 1,
                preference: 0,
                blackhole: true,
            },
            Op::Backpressure(true),
            Op::Inject {
                prefix: 2,
                path: 0,
                preference: 0,
                blackhole: true,
            },
            Op::RefuseProof {
                required: true,
                cause,
            },
            Op::Inject {
                prefix: 2,
                path: 1,
                preference: 1,
                blackhole: false,
            },
            Op::Inject {
                prefix: 2,
                path: 2,
                preference: 2,
                blackhole: true,
            },
            Op::Delete { prefix: 2, path: 0 },
        ];
        run(config, &[], &historical).unwrap();

        // Pending-replacement sequence under refused proof where a lower free
        // or own key (`#1`) competes with the departing RTBH key (`#2`):
        // path 2 already holds ordinary `#1` while path 0 holds the sole RTBH
        // `#2`. Under backpressure, path 2 becomes the RTBH replacement while
        // path 0 is deleted, so replacement admission is still pending when
        // the delete lands. Without the departing-key handover in
        // `changed_key` (`distribution/unicast.rs`), path 2 reclaims `#1` and
        // withdraws `#2` before `#1` arrives, tripping the blackhole invariant.
        let setup_competing = [
            Op::Inject {
                prefix: 2,
                path: 2,
                preference: 0,
                blackhole: false,
            },
            Op::Inject {
                prefix: 2,
                path: 0,
                preference: 0,
                blackhole: true,
            },
        ];
        let pending_replacement = [
            Op::Backpressure(true),
            Op::Inject {
                prefix: 1,
                path: 1,
                preference: 1,
                blackhole: true,
            },
            Op::RefuseProof {
                required: true,
                cause,
            },
            Op::Backpressure(true),
            Op::Inject {
                prefix: 2,
                path: 2,
                preference: 2,
                blackhole: true,
            },
            Op::Delete { prefix: 2, path: 0 },
            Op::Backpressure(false),
            Op::Resync,
        ];
        run(config, &setup_competing, &pending_replacement).unwrap();
    }
}

#[path = "selection_deferral_oracle/blackhole_history.rs"]
mod blackhole_history;

#[path = "selection_deferral_oracle/lan3707.rs"]
mod lan3707;

#[path = "selection_deferral_oracle/proofless_receipt.rs"]
mod proofless_receipt;

/// A group replaces a deleted local RTBH before the hold while the client's
/// writer is full. The hold keeps the replacement back, so the client must
/// still get the withdrawal, and the replacement at the release.
#[test]
fn rtbh_replaced_behind_a_full_writer_leaves_the_wire_inside_the_hold() {
    let mut failed = Vec::new();
    // A host route, and an aggregate exempt by its BLACKHOLE community.
    for (prefix, blackhole) in [(1, false), (2, true)] {
        let inject = Op::Inject {
            prefix,
            path: 2,
            preference: 0,
            blackhole,
        };
        let receive = Op::Receive {
            prefix,
            path: 0,
            preference: 0,
            blackhole: false,
        };
        let full = Op::Backpressure(true);
        let delete = Op::Delete { prefix, path: 2 };
        // The replacement is learned before the RTBH or after its deletion.
        let histories = [
            [
                receive.clone(),
                inject.clone(),
                full.clone(),
                delete.clone(),
            ],
            [inject, full, delete, receive],
        ];
        for (history, ops) in histories.iter().enumerate() {
            for (grouped, per_client_best) in [(false, false), (true, false), (true, true)] {
                for refused in [false, true] {
                    let config = Config {
                        grouped,
                        ..refusal_config(per_client_best, false)
                    };
                    let mut setup = Vec::new();
                    if refused {
                        // The limit stays, so the full writer has no proof.
                        setup.push(Op::RefuseProof {
                            required: false,
                            cause: RefusalCause::PeerLimit,
                        });
                    }
                    setup.extend_from_slice(ops);
                    if let Some(reason) = failure(config, &setup, &[]) {
                        failed.push(format!(
                            "prefix {prefix}, history {history}, grouped {grouped}, \
                             per-client-best {per_client_best}, refused {refused}: {reason}"
                        ));
                    }
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

fn observer_limit_row(harness: &Harness) -> crate::update::OutboundPrefixLimitFamilyState {
    harness
        .manager
        .outbound_prefix_limit_rows(peer_v4(OBSERVER))
        .into_iter()
        .find(|row| row.family == "ipv4_unicast")
        .expect("observer reports its IPv4 limit row")
}

fn install_observer_limit(harness: &mut Harness, txn: u64, cap: Option<u32>) {
    let config =
        super::outbound_prefix_limits::limit_config(&[(peer_v4(OBSERVER), cap, None)], &[]);
    super::outbound_prefix_limits::prepare(&mut harness.manager, txn, config)
        .expect("the test limit prepares");
    super::outbound_prefix_limits::apply(&mut harness.manager, txn, true)
        .expect("the test limit activates");
}

fn stage_observer_limit(harness: &mut Harness, txn: u64, cap: Option<u32>) {
    let config =
        super::outbound_prefix_limits::limit_config(&[(peer_v4(OBSERVER), cap, None)], &[]);
    super::outbound_prefix_limits::prepare(&mut harness.manager, txn, config)
        .expect("the staged limit prepares");
    let (reply, mut response) = oneshot::channel();
    harness
        .manager
        .handle_update(RibUpdate::StageOutboundPrefixLimits { txn, reply });
    response
        .try_recv()
        .expect("stage replies synchronously")
        .expect("the staged limit applies");
}

fn receive_op(prefix: usize, preference: u32) -> Op {
    Op::Receive {
        prefix,
        path: 0,
        preference,
        blackhole: false,
    }
}

fn step_limit(harness: &mut Harness, op: &Op) {
    let drained = matches!(op, Op::Drain);
    harness.apply(op);
    harness.observe().unwrap();
    if drained {
        harness.drain().unwrap();
    }
    harness.check_hold(drained).unwrap();
}

fn held_prefixes(harness: &Harness) -> BTreeSet<Prefix> {
    harness
        .wire
        .keys()
        .filter(|key| !harness.stale.contains(*key))
        .map(|(prefix, _)| *prefix)
        .collect()
}

fn check_limit_wire(
    harness: &mut Harness,
    cap: Option<u32>,
    expected_prefixes: Option<&BTreeSet<Prefix>>,
) -> Checked {
    let current: BTreeMap<(Prefix, u32), usize> = harness
        .wire
        .iter()
        .filter(|(key, _)| !harness.stale.contains(*key))
        .map(|(&key, &injection)| (key, injection))
        .collect();
    let prefixes: BTreeSet<Prefix> = current.keys().map(|(prefix, _)| *prefix).collect();
    if let Some(expected_prefixes) = expected_prefixes {
        prop_assert_eq!(
            &prefixes,
            expected_prefixes,
            "held prefixes; wire {}",
            show(&current)
        );
    } else {
        let expected = harness.renumbered(harness.expected());
        let eligible: BTreeSet<Prefix> = expected.keys().map(|(prefix, _)| *prefix).collect();
        prop_assert!(
            prefixes.is_subset(&eligible),
            "ineligible prefixes: {:?}",
            show(&current)
        );
        let want = cap.map_or(eligible.len(), |limit| {
            eligible.len().min(usize::try_from(limit).unwrap())
        });
        prop_assert_eq!(
            prefixes.len(),
            want,
            "admitted prefix count under {:?}; wire {}",
            cap,
            show(&current)
        );
        let wire = harness.renumbered(current.iter().map(|(&key, &injection)| (key, injection)));
        let selected: BTreeMap<_, _> = expected
            .into_iter()
            .filter(|((prefix, _), _)| prefixes.contains(prefix))
            .collect();
        prop_assert_eq!(wire, selected, "selected paths; wire {}", show(&current));
        for (key, &injection) in &current {
            let row = &harness.injections[injection];
            let intended = row.community || harness.tags.contains(&(row.prefix, row.preference));
            let sent = harness.wire_tag.get(key).copied().unwrap_or(false);
            prop_assert_eq!(sent, intended, "blackhole tag on {:?}", key);
        }
    }
    let (reply, mut response) = oneshot::channel();
    harness.manager.handle_query_routes_page_versioned(
        crate::update::RouteQueryScope::Advertised {
            peer: peer_v4(OBSERVER),
        },
        None,
        None,
        None,
        64,
        reply,
    );
    let row = observer_limit_row(harness);
    prop_assert_eq!(row.limit, cap, "reported limit");
    let page = match response.try_recv().expect("the advertised listing replies") {
        // A dirty member without a baseline refuses the listing until
        // resync. A limited member still counts its own admitted rows.
        Err(crate::update::RoutePageError::ResyncInProgress)
            if harness.held && harness.manager.dirty_peers.contains(&peer_v4(OBSERVER)) =>
        {
            if cap.is_some() {
                prop_assert_eq!(row.usage, u64::try_from(prefixes.len()).unwrap());
            }
            return Ok(());
        }
        result => result.expect("the advertised listing answers"),
    };
    prop_assert!(!page.has_more, "the probe table fits one listing page");
    let listed: BTreeMap<(Prefix, u32), usize> = page
        .routes
        .iter()
        .map(|route| ((route.prefix, route.path_id), Harness::identity(route)))
        .collect();
    let wire_keys = current.len();
    prop_assert_eq!(listed, current, "advertised listing disagrees with wire");
    prop_assert_eq!(
        row.usage,
        u64::try_from(prefixes.len()).unwrap(),
        "reported usage"
    );
    let headroom = cap.map(|limit| limit.saturating_sub(u32::try_from(prefixes.len()).unwrap()));
    prop_assert_eq!(row.headroom, headroom, "reported headroom");
    prop_assert_eq!(
        harness
            .manager
            .actual_unicast_advertised_count(peer_v4(OBSERVER)),
        wire_keys,
        "actual advertised count"
    );
    Ok(())
}

const PRIVATE_RECEIVER: Config = Config {
    grouped: false,
    add_path: false,
    per_client_best: false,
    orf: false,
    limit: false,
    late: false,
};

fn limit_receivers() -> [(Config, &'static str); 4] {
    let grouped = Config {
        grouped: true,
        ..PRIVATE_RECEIVER
    };
    [
        (grouped, "grouped"),
        (
            Config {
                per_client_best: true,
                ..grouped
            },
            "per-client-best",
        ),
        (PRIVATE_RECEIVER, "private"),
        (add_path_config(), "add-path"),
    ]
}

#[test]
fn hold_limit_withdraws_advertised_and_replaces_at_release() {
    for (config, name) in limit_receivers() {
        for replacement in [0, 3] {
            let mut harness = Harness::new(config);
            let rt = Rc::clone(&harness.rt);
            let _clock = rt.enter();
            install_observer_limit(&mut harness, 2, Some(2));
            let setup = [2, 3, 4].map(|index| receive_op(index, 2));
            start_hold(&mut harness, &setup).unwrap();
            let initial = held_prefixes(&harness);
            assert_eq!(initial.len(), 2, "{name}");
            let mut admitted: Vec<usize> = initial
                .iter()
                .map(|&value| {
                    (0..PREFIXES)
                        .find(|&index| prefix(index) == value)
                        .expect("modelled prefix")
                })
                .collect();
            admitted.sort_unstable();
            let withheld = (2..PREFIXES)
                .find(|index| !admitted.contains(index))
                .expect("one prefix is withheld");
            let (withdrawn, kept) = (admitted[0], admitted[1]);
            step_limit(&mut harness, &Op::Backpressure(true));
            step_limit(
                &mut harness,
                &Op::ReceiveWithdraw {
                    prefix: withdrawn,
                    path: 0,
                },
            );
            step_limit(&mut harness, &receive_op(kept, replacement));
            step_limit(&mut harness, &Op::Backpressure(false));
            step_limit(&mut harness, &Op::Drain);
            assert_eq!(held_prefixes(&harness), initial, "{name}, {replacement}");
            check_limit_wire(&mut harness, Some(2), Some(&initial)).unwrap();
            harness.release().unwrap();
            check_limit_wire(&mut harness, Some(2), None).unwrap();
            assert_eq!(
                held_prefixes(&harness),
                BTreeSet::from([prefix(kept), prefix(withheld)]),
                "{name}, {replacement}"
            );
        }
    }
}

#[test]
fn hold_limit_staged_lower_abort_restores_capacity() {
    for (config, name) in limit_receivers() {
        let mut harness = Harness::new(config);
        let rt = Rc::clone(&harness.rt);
        let _clock = rt.enter();
        install_observer_limit(&mut harness, 2, Some(3));
        let setup = [receive_op(2, 0), receive_op(3, 0)];
        start_hold(&mut harness, &setup).unwrap();
        let initial = held_prefixes(&harness);
        assert_eq!(initial.len(), 2, "{name}");
        step_limit(&mut harness, &Op::Backpressure(true));
        stage_observer_limit(&mut harness, 3, Some(2));
        assert_eq!(observer_limit_row(&harness).limit, Some(2), "{name}");
        step_limit(&mut harness, &receive_op(4, 0));
        step_limit(&mut harness, &Op::Backpressure(false));
        step_limit(&mut harness, &Op::Drain);
        assert_eq!(held_prefixes(&harness), initial, "{name}");
        check_limit_wire(&mut harness, Some(2), Some(&initial)).unwrap();
        super::outbound_prefix_limits::apply(&mut harness.manager, 3, false)
            .expect("the staged limit aborts");
        harness.observe().unwrap();
        assert_eq!(observer_limit_row(&harness).limit, Some(3), "{name}");
        check_limit_wire(&mut harness, Some(3), Some(&initial)).unwrap();
        harness.release().unwrap();
        check_limit_wire(&mut harness, Some(3), None).unwrap();
        assert_eq!(held_prefixes(&harness).len(), 3, "{name}");
    }
}

#[test]
fn hold_limit_raise_remove_and_refresh_release() {
    for (config, name) in limit_receivers() {
        for change in ["raise", "remove", "refresh"] {
            let mut harness = Harness::new(config);
            let rt = Rc::clone(&harness.rt);
            let _clock = rt.enter();
            install_observer_limit(&mut harness, 2, Some(2));
            let setup = [2, 3, 4].map(|index| receive_op(index, 0));
            start_hold(&mut harness, &setup).unwrap();
            let initial = held_prefixes(&harness);
            assert_eq!(initial.len(), 2, "{name}, {change}");
            step_limit(&mut harness, &Op::Backpressure(true));
            let cap = match change {
                "raise" => {
                    install_observer_limit(&mut harness, 3, Some(3));
                    Some(3)
                }
                "remove" => {
                    install_observer_limit(&mut harness, 3, None);
                    None
                }
                "refresh" => {
                    step_limit(&mut harness, &Op::RefreshOutbound);
                    Some(2)
                }
                _ => unreachable!(),
            };
            step_limit(&mut harness, &Op::Backpressure(false));
            step_limit(&mut harness, &Op::Drain);
            assert_eq!(held_prefixes(&harness), initial, "{name}, {change}");
            check_limit_wire(&mut harness, cap, Some(&initial)).unwrap();
            harness.release().unwrap();
            check_limit_wire(&mut harness, cap, None).unwrap();
            let want = if change == "refresh" { 2 } else { 3 };
            assert_eq!(held_prefixes(&harness).len(), want, "{name}, {change}");
        }
    }
}

#[test]
fn hold_limit_private_policy_tag_at_cap() {
    let mut harness = Harness::new(PRIVATE_RECEIVER);
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    install_observer_limit(&mut harness, 2, Some(2));
    let setup = [2, 3, 4].map(|index| receive_op(index, 0));
    start_hold(&mut harness, &setup).unwrap();
    let initial = held_prefixes(&harness);
    assert_eq!(initial.len(), 2);
    let tagged = initial
        .iter()
        .map(|&value| {
            (0..PREFIXES)
                .find(|&index| prefix(index) == value)
                .expect("modelled prefix")
        })
        .min()
        .expect("an admitted prefix");
    step_limit(&mut harness, &Op::Backpressure(true));
    step_limit(
        &mut harness,
        &Op::Tag {
            prefix: tagged,
            path: 0,
            received: true,
            exclusive: true,
        },
    );
    step_limit(&mut harness, &Op::Backpressure(false));
    step_limit(&mut harness, &Op::Drain);
    assert_eq!(held_prefixes(&harness), initial);
    check_limit_wire(&mut harness, Some(2), Some(&initial)).unwrap();
    harness.release().unwrap();
    check_limit_wire(&mut harness, Some(2), None).unwrap();
    assert_eq!(held_prefixes(&harness).len(), 2);
}

/// A receiver that connects in the hold joins its group clean, without
/// counts. If its record is refused later, the counts are taken then. So a
/// new host reaches it in the hold, also when it missed the withdrawal of
/// another host, which the hold keeps back.
#[test]
fn a_late_receiver_without_a_record_gets_a_new_host_in_the_hold() {
    let refuse = |cause| Op::RefuseProof {
        required: false,
        cause,
    };
    let refused = [
        Op::Lag(true),
        injected(2, true),
        // Fills the unread channel, so the next refusal leaves it dirty.
        refuse(RefusalCause::Allocation),
        refuse(RefusalCause::PeerLimit),
        injected(0, false),
    ];
    let missed_withdrawal = [injected(1, false), Op::Delete { prefix: 1, path: 0 }];
    for (late, missed) in [(true, true), (true, false), (false, true)] {
        let config = Config {
            late,
            ..refusal_config(false, false)
        };
        let mut hold = refused.to_vec();
        if missed {
            hold.extend(missed_withdrawal.clone());
        }
        hold.push(Op::Drain);
        let require = Require::exempt_row(0).with_cause(RefusalCause::PeerLimit);
        if let Some(reason) = failure_required(config, &[], &hold, require) {
            panic!("late {late}, missed withdrawal {missed}: {reason}");
        }
    }
}
