//! Export-policy reloads of a member below its outbound prefix limit.
//!
//! The parent module's limited member starts at its limit. Here it has room
//! to spare, except in DRIFT, where its limit is four. As in the parent,
//! each check asserts the correct result. The expected routes come from the
//! policy and the source's routes, never from RIB state.
//!
//! A failed check starts with `RESULT` or `FIXTURE`, then the case, path and
//! limit. A `FIXTURE` check is a precondition. `RESULT` mismatches are
//! collected and asserted only once every path proof and `FIXTURE` check of
//! the run has passed.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::task::Poll;

use super::*;

const ROOM: Option<u32> = Some(1000);
const FOUR: Option<u32> = Some(4);
/// The prefix its source withdraws after the reload.
const P2: u8 = 2;
/// The new routes DRIFT announces, one per message.
const NEW_ROUTES: [u8; 5] = [11, 12, 13, 14, 15];

fn set(prefixes: &[u8]) -> BTreeSet<Prefix> {
    prefixes.iter().copied().map(prefix).collect()
}

fn deny(prefixes: &[u8]) -> PolicyChain {
    let prefixes: Vec<_> = prefixes.iter().copied().map(prefix).collect();
    deny_prefixes_chain(&prefixes)
}

fn peer_up(
    manager: &mut RibManager,
    (n, peer): (u64, PeerId),
    session_id: u64,
    per_client_best: bool,
    policy: &PolicyChain,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id,
        encoder: MockExactExportEncoder::accepting(n),
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: Some(policy.clone()),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// After the reload. In DRIFT, after each of the four.
    Reload,
    /// After the source withdraws P2. In DRIFT, after each new route.
    Then,
    /// After a repair, and after the later withdrawal if P2 was present.
    Repair,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    /// The routes the member holds, and that it is never over its limit.
    Table,
    /// Its listed routes, usage, limit, blocking flag and blocked counter.
    State,
}

/// What a checkpoint expects.
struct Expected {
    limited: BTreeSet<Prefix>,
    sibling: BTreeSet<Prefix>,
    /// The communities on every route.
    tags: Vec<u32>,
    /// Whether the limit has refused a route.
    blocking: bool,
}

impl Expected {
    fn both(prefixes: &[u8]) -> Self {
        Self {
            limited: set(prefixes),
            sibling: set(prefixes),
            tags: vec![],
            blocking: false,
        }
    }
}

struct Run {
    /// The case, path and limit.
    name: String,
    lab: Lab,
    limit: Option<u32>,
    per_client_best: bool,
    phase: Phase,
    wrong: Vec<(Phase, Check, String)>,
}

impl Run {
    /// [`Lab::new`] with the boot order of `Limit::AtStartup` and any limit.
    fn new(
        case: &str,
        path: Path,
        limit: Option<u32>,
        policy: &PolicyChain,
        source: &[u8],
        start: &Expected,
    ) -> Self {
        let shown = limit.map_or("no-limit".into(), |limit| format!("limit-{limit}"));
        let name = format!("{case} {path:?} {shown}");
        println!("== {name}");
        let per_client_best = path.per_client_best();
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peers = [1, 2].map(|n| peer_v4(Ipv4Addr::new(10, 113, 0, n)));
        if limit.is_some() {
            let config = limit_config(&[(peers[LIMITED], limit, None)], &[]);
            let prepared = prepare(&mut manager, 1, config);
            assert!(prepared.is_ok(), "FIXTURE {name}: prepare {prepared:?}");
            let applied = apply(&mut manager, 1, true);
            assert!(applied.is_ok(), "FIXTURE {name}: apply {applied:?}");
        }
        let receivers = (1..)
            .zip(peers)
            .map(|id| peer_up(&mut manager, id, 0, per_client_best, policy))
            .collect();
        register_test_peer(&mut manager, peer_v4(SOURCE), 0);
        let groups = peers.map(|peer| manager.grouped_member_of(peer));
        assert!(
            groups[0].is_some()
                && groups[0] == groups[1]
                && manager.group_ribs[&groups[0].unwrap()].per_client_best == per_client_best,
            "FIXTURE {name}: one group of the right shape, got {groups:?}"
        );
        let mut run = Self {
            name,
            lab: Lab {
                manager,
                peers,
                receivers,
                held: Default::default(),
                announced: Default::default(),
                withdrawn: Default::default(),
                payloads: Default::default(),
            },
            limit,
            per_client_best,
            phase: Phase::Reload,
            wrong: Vec::new(),
        };
        run.announce("initial", source);
        run.check("initial", start);
        assert!(
            run.wrong.is_empty(),
            "FIXTURE {}: before the reload: {:?}",
            run.name,
            run.wrong
        );
        run
    }

    fn announce(&mut self, step: &str, prefixes: &[u8]) {
        println!("[{step}] source announces {prefixes:?}");
        let routes = prefixes
            .iter()
            .map(|&n| {
                let Prefix::V4(v4) = prefix(n) else {
                    unreachable!()
                };
                make_route_with_lp(v4, SOURCE, 100)
            })
            .collect();
        self.lab.source_update(routes, vec![]);
        self.settle(step);
    }

    /// The source withdraws P2.
    fn withdraw(&mut self, step: &str) {
        let gone = prefix(P2);
        let [limited, sibling] = [LIMITED, SIBLING].map(|index| self.lab.holds(index));
        println!("[{step}] source withdraws {gone}");
        self.lab.withdrawn = Default::default();
        self.lab.source_update(vec![], vec![(gone, 0)]);
        self.settle(step);
        println!(
            "[{step}] {gone}: limited held it={} and got its withdrawal={}",
            limited.contains(&gone),
            self.lab.withdrawn[LIMITED].contains(&gone)
        );
        assert!(
            self.lab.manager.loc_rib.get(&gone).is_none()
                && sibling.contains(&gone)
                && self.lab.withdrawn[SIBLING].contains(&gone),
            "FIXTURE {}: the route is gone and the sibling was told",
            self.name
        );
    }

    /// Apply every message in order, and check the limit after each one.
    fn read(&mut self, step: &str) {
        for index in [LIMITED, SIBLING] {
            let name = ["limited", "sibling"][index];
            let mut messages = 0;
            while let Ok(update) = self.lab.receivers[index].try_recv().map(delivered) {
                messages += 1;
                let withdrawals: Vec<_> = update.unicast_withdrawals().map(|row| row.0).collect();
                let rows: Vec<_> = update
                    .announce
                    .iter()
                    .filter(|row| update.announce_source_exclusion != Some(row.peer))
                    .map(|row| (row.prefix, row.communities().to_vec()))
                    .collect();
                println!(
                    "[{step}]   CLIENT {name} <- #{messages} withdraw {withdrawals:?} announce {:?} eor {:?} refresh {:?} shared_encode={}",
                    rows.iter()
                        .map(|(prefix, tags)| format!("{prefix} {tags:08x?}"))
                        .collect::<Vec<_>>(),
                    update.end_of_rib,
                    update.refresh_markers,
                    update.shared_group_encode.is_some(),
                );
                for prefix in withdrawals {
                    self.lab.held[index].remove(&prefix);
                    self.lab.withdrawn[index].insert(prefix);
                }
                for (prefix, tags) in rows {
                    self.lab.held[index].insert(prefix, tags);
                    self.lab.announced[index].insert(prefix);
                }
                let held = self.lab.held[index].len();
                if index == LIMITED
                    && let Some(limit) = self.limit
                    && held > limit as usize
                {
                    self.wrong.push((
                        self.phase,
                        Check::Table,
                        format!("[{step}] message {messages}: holds {held}, limit {limit}"),
                    ));
                }
            }
            if messages == 0 {
                println!("[{step}]   CLIENT {name} <- nothing");
            }
        }
    }

    /// Finish every kind of queued work, then read what was sent.
    fn settle(&mut self, step: &str) {
        let manager = &mut self.lab.manager;
        for _ in 0..8 {
            drain_route_chunks(manager);
            drain_source_departure(manager);
            drain_unicast_release(manager);
            for _ in 0..64 {
                if manager.optional_destination_retirement_active() {
                    manager.advance_optional_destination_retirement();
                } else if manager.first_group_build.is_some() {
                    manager.advance_first_group_build();
                } else if manager.registration_runnable()
                    || manager.initial_member_replays.runnable()
                {
                    manager.advance_pending_initial_registration();
                } else {
                    break;
                }
            }
            let _ = manager.resync_dirty_peers_bounded();
        }
        let pending = [
            ("route chunks", manager.process_next_route_chunk()),
            ("departure", manager.source_departure.is_some()),
            ("release", manager.unicast_release_runnable()),
            (
                "optional retirement",
                manager.optional_destination_retirement_active(),
            ),
            ("group build", manager.first_group_build.is_some()),
            ("prestage", manager.pending_destination_prestage.is_some()),
            ("registration", manager.registration_runnable()),
            ("replay", manager.initial_member_replays.runnable()),
            ("resync", manager.resync_tick_pending()),
            ("dirty", !manager.dirty_peers.is_empty()),
            ("recovery", manager.outbound_limit_recovery_pending()),
        ]
        .into_iter()
        .filter_map(|(work, pending)| pending.then_some(work))
        .collect::<Vec<_>>();
        self.read(step);
        assert!(
            pending.is_empty(),
            "FIXTURE {}: [{step}] unfinished work: {pending:?}",
            self.name
        );
    }

    /// Run the parent's reload, which proves the path, then read and settle.
    ///
    /// That helper would apply the messages without checking the limit after
    /// each one, so it gets empty receivers. What it prints about messages
    /// and `one_shared_payload` is about those; the `CLIENT` lines are real.
    async fn reload(&mut self, step: &str, path: Path, policy: &PolicyChain) {
        println!("[{step}] the shared helper runs with empty receivers");
        let empty = (0..2).map(|_| mpsc::channel(1).1).collect();
        let receivers = std::mem::replace(&mut self.lab.receivers, empty);
        let outcome = {
            let mut reload = pin!(self.lab.reload(path, policy));
            std::future::poll_fn(|cx| {
                match catch_unwind(AssertUnwindSafe(|| reload.as_mut().poll(cx))) {
                    Ok(poll) => poll.map(Ok),
                    Err(panic) => Poll::Ready(Err(panic)),
                }
            })
            .await
        };
        self.lab.receivers = receivers;
        if let Err(panic) = outcome {
            let text = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied());
            panic!("FIXTURE {}: [{step}] {text:?}", self.name);
        }
        self.read(step);
        self.settle(&format!("{step}, settled"));
    }

    /// Compare both members with `expected`. The sibling must be right.
    fn check(&mut self, step: &str, expected: &Expected) {
        self.lab.report(step);
        for index in [LIMITED, SIBLING] {
            let prefixes = [&expected.limited, &expected.sibling][index];
            let (limit, blocking) = [(self.limit, expected.blocking), (None, false)][index];
            self.lab.assert_admitted(index, prefixes);
            let table: Held = prefixes
                .iter()
                .map(|prefix| (*prefix, expected.tags.clone()))
                .collect();
            let refused = counter_metric_value(
                &self.lab.manager.metrics,
                "bgp_outbound_prefix_blocked_total",
                &[
                    ("peer", &self.lab.peers[index].label()),
                    ("family", "ipv4_unicast"),
                ],
            );
            let want = (
                prefixes.clone(),
                (prefixes.len() as u64, limit, blocking),
                blocking,
            );
            let got = (self.lab.listed(index), self.lab.row(index), refused > 0.0);
            let held = &self.lab.held[index];
            let name = ["limited", "sibling"][index];
            println!(
                "[{step}]   CHECK {name} (held, usage, blocking): expected {:?}, got {:?}; listed {}; refused {refused}",
                (prefixes.len(), want.1.0, blocking),
                (held.len(), got.1.0, got.1.2),
                got.0.len(),
            );
            let mut wrong = Vec::new();
            if *held != table {
                wrong.push((
                    Check::Table,
                    format!("[{step}] holds {held:?}, expected {table:?}"),
                ));
            }
            if got != want {
                wrong.push((
                    Check::State,
                    format!(
                        "[{step}] (listed, (usage, limit, blocking), refused any) is {got:?}, expected {want:?}"
                    ),
                ));
            }
            if index == SIBLING {
                assert!(wrong.is_empty(), "FIXTURE {}: sibling {wrong:?}", self.name);
            }
            self.wrong.extend(
                wrong
                    .into_iter()
                    .map(|(check, text)| (self.phase, check, text)),
            );
        }
    }

    fn assert_right(self, phase: Phase, check: Check) {
        println!("[verdict] {} all mismatches: {:#?}", self.name, self.wrong);
        let wrong: Vec<_> = self
            .wrong
            .into_iter()
            .filter_map(|(p, c, text)| ((p, c) == (phase, check)).then_some(text))
            .collect();
        assert!(
            wrong.is_empty(),
            "RESULT {} {phase:?} {check:?}: {}",
            self.name,
            wrong.join("; ")
        );
    }
}

/// The reload permits P2.
async fn add(path: Path, limit: Option<u32>) -> Run {
    let mut run = Box::pin(added("ADD", path, limit)).await;
    run.phase = Phase::Then;
    run.withdraw("withdraw");
    run.check("withdraw", &Expected::both(&[1]));
    run
}

async fn added(case: &str, path: Path, limit: Option<u32>) -> Run {
    let start = Expected::both(&[1]);
    let mut run = Run::new(case, path, limit, &deny(&[P2]), &[1, 2], &start);
    run.reload("reload", path, &deny(&[])).await;
    run.check("reload", &Expected::both(&[1, 2]));
    run
}

/// The reload denies P1.
async fn remove(path: Path, limit: Option<u32>) -> Run {
    let start = Expected::both(&[1, 2]);
    let mut run = Run::new("REMOVE", path, limit, &deny(&[]), &[1, 2], &start);
    run.reload("reload", path, &deny(&[1])).await;
    run.check("reload", &Expected::both(&[2]));
    run
}

/// The reload denies P1 and permits P2. P3 is permitted throughout.
async fn swap(path: Path, limit: Option<u32>) -> Run {
    let start = Expected::both(&[1, 3]);
    let mut run = Run::new("SWAP", path, limit, &deny(&[P2]), &[1, 2, 3], &start);
    run.reload("reload", path, &deny(&[1])).await;
    run.check("reload", &Expected::both(&[2, 3]));
    run.phase = Phase::Then;
    run.withdraw("withdraw");
    run.check("withdraw", &Expected::both(&[3]));
    run
}

/// The reload changes one community and no prefix.
async fn clean(path: Path, limit: Option<u32>) -> Run {
    let tagged = |prefixes: &[u8], tag| Expected {
        tags: vec![tag],
        ..Expected::both(prefixes)
    };
    let start = tagged(&[1, 2], OLD);
    let mut run = Run::new("CLEAN", path, limit, &community_chain(OLD), &[1, 2], &start);
    run.reload("reload", path, &community_chain(NEW)).await;
    run.check("reload", &tagged(&[1, 2], NEW));
    run.phase = Phase::Then;
    run.withdraw("withdraw");
    run.check("withdraw", &tagged(&[1], NEW));
    run
}

/// The prefix both policies of STABLE deny.
const STABLE_DENIED: u8 = 3;

/// Denies `STABLE_DENIED` and tags every other route with `tag`.
fn stable_denial(tag: u32) -> PolicyChain {
    let mut terms = community_chain(tag).policies;
    let denial = deny(&[STABLE_DENIED])
        .policies
        .remove(0)
        .policy
        .entries
        .remove(0);
    terms[0].policy.entries.insert(0, denial);
    PolicyChain::from_named(terms)
}

/// The reload changes one community; P3 is denied before and after.
///
/// With `set_aside`, the limited member's limit of one admits P1 and then
/// refuses P2, so the clean cohort returns it for individual admission and
/// commits only the sibling. Otherwise both members commit on the clean path
/// with the stable denial in place. A set-aside run stops after the reload:
/// the withdrawal phase would test freeing the refused prefix, which the
/// parent module covers.
async fn stable(path: Path, limit: Option<u32>, set_aside: bool) -> Run {
    let tagged = |limited: &[u8], tag| Expected {
        limited: set(limited),
        sibling: set(&[1, 2]),
        tags: vec![tag],
        blocking: set_aside,
    };
    let policy = stable_denial(OLD);
    let mut run = if set_aside {
        // One message per prefix, so the admitted one does not depend on order.
        let start = Expected {
            tags: vec![OLD],
            ..Expected::both(&[1])
        };
        let mut run = Run::new("STABLE", path, limit, &policy, &[1, STABLE_DENIED], &start);
        run.announce("refused", &[2]);
        run
    } else {
        let source = [1, 2, STABLE_DENIED];
        Run::new(
            "STABLE",
            path,
            limit,
            &policy,
            &source,
            &tagged(&[1, 2], OLD),
        )
    };
    let held: &[u8] = if set_aside { &[1] } else { &[1, 2] };
    run.check("before reload", &tagged(held, OLD));
    assert!(
        run.wrong.is_empty()
            && run
                .lab
                .manager
                .loc_rib
                .get(&prefix(STABLE_DENIED))
                .is_some(),
        "FIXTURE {}: the denied route is selected and the start is right: {:?}",
        run.name,
        run.wrong
    );
    let commits = || {
        crate::manager::slice_timing::group_work()
            .get("shared_transition_member_commits")
            .copied()
            .unwrap_or(0)
    };
    let outcome = |run: &Run, outcome| {
        counter_metric_value(
            &run.lab.manager.metrics,
            "bgp_rib_policy_transition_total",
            &[("outcome", outcome)],
        )
    };
    let before = (commits(), outcome(&run, "committed"));
    run.reload("reload", path, &stable_denial(NEW)).await;
    let taken = (
        commits() - before.0,
        outcome(&run, "committed") - before.1,
        outcome(&run, "fallback_handoff"),
    );
    println!("[reload] (member commits, committed, fallback_handoff) = {taken:?}");
    if path == Path::Clean {
        let members = if set_aside { 1 } else { 2 };
        assert_eq!(
            taken,
            (members, 1.0, 0.0),
            "RESULT {}: the stable denial must commit on the clean path",
            run.name
        );
    }
    run.check("reload", &tagged(held, NEW));
    if set_aside {
        return run;
    }
    run.phase = Phase::Then;
    run.withdraw("withdraw");
    run.check(
        "withdraw",
        &Expected {
            sibling: set(&[1]),
            ..tagged(&[1], NEW)
        },
    );
    run
}

/// Four alternating reloads, as the prefixes each policy denies.
struct Drift {
    case: &'static str,
    source: &'static [u8],
    start: &'static [u8],
    reloads: [(&'static str, &'static [u8]); 4],
}

/// One prefix per reload, so equal errors would cancel.
const ONE: Drift = Drift {
    case: "DRIFT-ONE",
    source: &[1, 2, 3, 4],
    start: &[3, 4],
    reloads: [
        ("R1 add 3", &[4]),
        ("R2 remove 1", &[1, 4]),
        ("R3 add 4", &[1]),
        ("R4 remove 2", &[1, 2]),
    ],
};

/// The removals are larger: a stale count could block new routes early.
const EARLY: Drift = Drift {
    case: "DRIFT-EARLY",
    source: &[1, 2, 3, 4, 5],
    start: &[4, 5],
    reloads: [
        ("R1 remove 1,2", &[1, 2, 4, 5]),
        ("R2 add 4", &[1, 2, 5]),
        ("R3 remove 3,4", &[1, 2, 3, 4, 5]),
        ("R4 add 5", &[1, 2, 3, 4]),
    ],
};

/// The additions are larger: a low count could pass the limit.
const OVER: Drift = Drift {
    case: "DRIFT-OVER",
    source: &[1, 2, 3, 4, 5],
    start: &[2, 3, 4, 5],
    reloads: [
        ("R1 add 2,3", &[4, 5]),
        ("R2 remove 1", &[1, 4, 5]),
        ("R3 add 4,5", &[1]),
        ("R4 remove 2", &[1, 2]),
    ],
};

async fn drift(plan: Drift, path: Path, limit: Option<u32>) -> Run {
    let permitted = |denied: &[u8]| -> Vec<u8> {
        let kept = |n: &&u8| !denied.contains(n);
        plan.source.iter().filter(kept).copied().collect()
    };
    let mut held = permitted(plan.start);
    let mut run = Run::new(
        plan.case,
        path,
        limit,
        &deny(plan.start),
        plan.source,
        &Expected::both(&held),
    );
    for (step, denied) in plan.reloads {
        run.reload(step, path, &deny(denied)).await;
        held = permitted(denied);
        assert!(held.len() <= 4, "FIXTURE {}: at most four", run.name);
        run.check(step, &Expected::both(&held));
    }
    run.phase = Phase::Then;
    let mut expected = Expected::both(&held);
    for n in NEW_ROUTES {
        let step = format!("new route P{n}");
        run.announce(&step, &[n]);
        expected.sibling.insert(prefix(n));
        if limit.is_none_or(|limit| expected.limited.len() < limit as usize) {
            expected.limited.insert(prefix(n));
        } else {
            expected.blocking = true;
        }
        println!(
            "[{step}] correct: holds {}, limit {limit:?}, blocking={}",
            expected.limited.len(),
            expected.blocking
        );
        run.check(&step, &expected);
    }
    run
}

/// The checks of a case's two phases, or of its reload only.
macro_rules! cases {
    (@$name:ident $run:expr; $($test:ident: $phase:ident $check:ident,)*) => {
        mod $name {
            use super::*;
            $(
                #[tokio::test]
                async fn $test() {
                    $run.await.assert_right(Phase::$phase, Check::$check);
                }
            )*
        }
    };
    ($($name:ident: $case:ident($($arg:expr),*);)*) => {$(
        cases! { @$name $case($($arg),*);
            reload_table: Reload Table,
            reload_state: Reload State,
            then_table: Then Table,
            then_state: Then State,
        }
    )*};
    (reload only; $($name:ident: $case:ident($($arg:expr),*);)*) => {$(
        cases! { @$name $case($($arg),*);
            reload_table: Reload Table,
            reload_state: Reload State,
        }
    )*};
}

cases! {
    add_batched: add(Path::Batched, ROOM);
    add_batched_per_client_best: add(Path::BatchedPerClientBest, ROOM);
    add_report_paged: add(Path::PagedReload, ROOM);
    add_control_batched_no_limit: add(Path::Batched, None);
    add_control_batched_per_client_best_no_limit: add(Path::BatchedPerClientBest, None);
    add_control_paged_no_limit: add(Path::PagedReload, None);
    add_control_ordinary_limit: add(Path::Ordinary, ROOM);
    add_control_ordinary_per_client_best_limit: add(Path::OrdinaryPerClientBest, ROOM);

    swap_batched: swap(Path::Batched, ROOM);
    swap_batched_per_client_best: swap(Path::BatchedPerClientBest, ROOM);
    swap_report_paged: swap(Path::PagedReload, ROOM);
    swap_control_batched_no_limit: swap(Path::Batched, None);
    swap_control_batched_per_client_best_no_limit: swap(Path::BatchedPerClientBest, None);
    swap_control_paged_no_limit: swap(Path::PagedReload, None);
    swap_control_ordinary_limit: swap(Path::Ordinary, ROOM);
    swap_control_ordinary_per_client_best_limit: swap(Path::OrdinaryPerClientBest, ROOM);

    clean_control_limit: clean(Path::Clean, ROOM);
    clean_control_no_limit: clean(Path::Clean, None);
    clean_control_ordinary_limit: clean(Path::Ordinary, ROOM);

    stable_denial_clean_room: stable(Path::Clean, ROOM, false);
    stable_denial_clean_at_limit: stable(Path::Clean, Some(2), false);
    stable_denial_control_clean_no_limit: stable(Path::Clean, None, false);
    stable_denial_control_ordinary_limit: stable(Path::Ordinary, ROOM, false);

    drift_one_batched: drift(ONE, Path::Batched, FOUR);
    drift_one_control_no_limit: drift(ONE, Path::Batched, None);
    drift_one_control_ordinary_limit: drift(ONE, Path::Ordinary, FOUR);
    drift_early_batched: drift(EARLY, Path::Batched, FOUR);
    drift_early_control_no_limit: drift(EARLY, Path::Batched, None);
    drift_early_control_ordinary_limit: drift(EARLY, Path::Ordinary, FOUR);
    drift_over_batched: drift(OVER, Path::Batched, FOUR);
    drift_over_control_no_limit: drift(OVER, Path::Batched, None);
    drift_over_control_ordinary_limit: drift(OVER, Path::Ordinary, FOUR);
}

cases! {
    reload only;
    remove_batched: remove(Path::Batched, ROOM);
    remove_batched_per_client_best: remove(Path::BatchedPerClientBest, ROOM);
    remove_report_paged: remove(Path::PagedReload, ROOM);
    remove_control_batched_no_limit: remove(Path::Batched, None);
    remove_control_batched_per_client_best_no_limit: remove(Path::BatchedPerClientBest, None);
    remove_control_paged_no_limit: remove(Path::PagedReload, None);
    remove_control_ordinary_limit: remove(Path::Ordinary, ROOM);
    remove_control_ordinary_per_client_best_limit: remove(Path::OrdinaryPerClientBest, ROOM);

    stable_denial_clean_set_aside: stable(Path::Clean, Some(1), true);
}

#[derive(Clone, Copy, Debug)]
enum Fix {
    RouteRefresh,
    OperatorRefresh,
    /// A live change to this limit, or its removal.
    Limit(Option<u32>),
    /// `PeerDown`, then `PeerUp` with a new session and the current policy.
    Reset,
}

/// Report only: what corrects the member after ADD, with P2 still in the
/// table (`present`) or already withdrawn. Nothing before the repair is
/// asserted.
async fn repair(path: Path, limit: Option<u32>, fix: Fix, present: bool) {
    let when = if present { "present" } else { "gone" };
    let mut run = Box::pin(added(&format!("REPAIR {fix:?} {when}"), path, limit)).await;
    if !present {
        run.withdraw("withdraw first");
        run.lab.report("withdraw first");
    }
    run.phase = Phase::Repair;
    println!("[repair] {fix:?}, P2 {when}");
    let peer = run.lab.peers[LIMITED];
    let manager = &mut run.lab.manager;
    match fix {
        Fix::RouteRefresh => manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }),
        Fix::OperatorRefresh => {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::RefreshPeerOutbound {
                peer,
                reply,
                done: None,
            });
            println!("[repair] reply {:?}", response.try_recv());
        }
        Fix::Limit(limit) => {
            let config = limit_config(&[(peer, limit, None)], &[]);
            let prepared = prepare(manager, 2, config);
            assert!(prepared.is_ok(), "FIXTURE {}: {prepared:?}", run.name);
            let applied = apply(manager, 2, true);
            assert!(applied.is_ok(), "FIXTURE {}: {applied:?}", run.name);
            run.limit = limit;
        }
        Fix::Reset => {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 0,
            });
            run.settle("session down");
            println!("[repair] the client drops the old session's routes");
            run.lab.held[LIMITED].clear();
            run.lab.receivers[LIMITED] = peer_up(
                &mut run.lab.manager,
                (1, peer),
                1,
                run.per_client_best,
                &deny(&[]),
            );
        }
    }
    run.settle("repair");
    let kept: &[u8] = if present { &[1, 2] } else { &[1] };
    run.check("repair", &Expected::both(kept));
    if present {
        run.withdraw("withdraw after");
        run.check("withdraw after", &Expected::both(&[1]));
    }
    println!("[verdict] {} all mismatches: {:#?}", run.name, run.wrong);
    let wrong: Vec<_> = run
        .wrong
        .iter()
        .filter(|(phase, ..)| *phase == Phase::Repair)
        .collect();
    assert!(wrong.is_empty(), "RESULT {}: {wrong:?}", run.name);
}

macro_rules! repairs {
    ($($name:ident: $path:ident, $limit:expr, $fix:expr;)*) => {$(
        mod $name {
            use super::*;

            #[tokio::test]
            async fn present() {
                repair(Path::$path, $limit, $fix, true).await;
            }

            #[tokio::test]
            async fn gone() {
                repair(Path::$path, $limit, $fix, false).await;
            }
        }
    )*};
}

repairs! {
    repair_route_refresh: Batched, ROOM, Fix::RouteRefresh;
    repair_operator_refresh: Batched, ROOM, Fix::OperatorRefresh;
    repair_raise_limit: Batched, ROOM, Fix::Limit(Some(2000));
    repair_lower_limit: Batched, ROOM, Fix::Limit(Some(999));
    repair_remove_limit: Batched, ROOM, Fix::Limit(None);
    repair_session_reset: Batched, ROOM, Fix::Reset;
    repair_control_ordinary_route_refresh: Ordinary, ROOM, Fix::RouteRefresh;
    repair_control_ordinary_operator_refresh: Ordinary, ROOM, Fix::OperatorRefresh;
    repair_control_ordinary_raise_limit: Ordinary, ROOM, Fix::Limit(Some(2000));
    repair_control_ordinary_lower_limit: Ordinary, ROOM, Fix::Limit(Some(999));
    repair_control_ordinary_remove_limit: Ordinary, ROOM, Fix::Limit(None);
    repair_control_ordinary_session_reset: Ordinary, ROOM, Fix::Reset;
    repair_control_no_limit_route_refresh: Batched, None, Fix::RouteRefresh;
    repair_control_no_limit_operator_refresh: Batched, None, Fix::OperatorRefresh;
    repair_control_no_limit_session_reset: Batched, None, Fix::Reset;
}
