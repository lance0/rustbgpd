//! Enqueue at an actual install, not at admission to the transition.
use super::*;
use crate::manager::tests::{
    lifecycle::test_session_routes_received, update_groups::community_chain,
};
use crate::update::{CohortPreparation, DestinationPreparation};
use std::cell::{Cell, RefCell};
use std::num::NonZeroU64;

struct Trigger {
    at: usize,
    tx: mpsc::Sender<RibUpdate>,
    events: Vec<RibUpdate>,
}

thread_local! {
    static ARRIVAL: RefCell<Option<Trigger>> = const { RefCell::new(None) };
    static POLL_START: Cell<Option<usize>> = const { Cell::new(None) };
    static TERMINAL: Cell<usize> = const { Cell::new(0) };
}
fn work(name: &str) -> usize {
    slice_timing::group_work()
        .get(name)
        .copied()
        .unwrap_or_default()
}
fn installs() -> usize {
    work("shared_transition_member_commits")
}
fn inject(manager: &RibManager) {
    // Include retirement and publication, not the subsequent event handler.
    if manager.pending_clean_policy_transition.is_some() {
        POLL_START.set(Some(slice_timing::checkpoint_count()));
    } else if let Some(start) = POLL_START.take() {
        TERMINAL.set(slice_timing::checkpoint_count() - start);
    }
    ARRIVAL.with_borrow_mut(|slot| {
        if let Some(t) = slot
            && installs() >= t.at
        {
            let t = slot.take().unwrap();
            assert_eq!(installs(), t.at);
            for update in t.events {
                t.tx.try_send(update).unwrap();
            }
        }
    });
}

fn backup() -> PeerId {
    peer_v4(Ipv4Addr::new(198, 51, 100, 2))
}
fn input(peer: PeerId, session: u64, keys: impl IntoIterator<Item = usize>) -> RibUpdate {
    let IpAddr::V4(hop) = peer.addr() else {
        unreachable!()
    };
    let rows = keys
        .into_iter()
        .map(|k| {
            let mut route = make_route(prefix(42, k), hop);
            let mut attrs = if peer == backup() {
                vec![PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![64502, 64503])],
                })]
            } else {
                vec![as_path(if session == 2 { 64504 } else { 64501 })]
            };
            if k == 3 {
                attrs.push(PathAttribute::LargeCommunities(vec![
                    large(0, 0),
                    large(1, 65100),
                ]));
            }
            route.attributes = AttrSet::new(attrs);
            route
        })
        .collect();
    test_session_routes_received(peer, session, rows)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Idle,
    Down,
    GuardedDown,
    Flap,
    Refresh,
    Eor,
    Member(usize),
    Last,
    Owed,
    Second,
    Full,
    Refused,
    Lost,
    Discarded,
    CountQuery,
}
impl Event {
    fn rolls_back(self) -> bool {
        matches!(
            self,
            Self::Full | Self::Refused | Self::Lost | Self::Discarded
        )
    }
}
fn down(peer: PeerId, session_id: u64) -> RibUpdate {
    RibUpdate::PeerDown { peer, session_id }
}
fn replacements(range: std::ops::Range<usize>, tag: u32) -> Vec<PeerExportPolicyReplacement> {
    replacements_for(range, &community_chain(tag))
}
fn replacements_for(
    range: std::ops::Range<usize>,
    chain: &rustbgpd_policy::PolicyChain,
) -> Vec<PeerExportPolicyReplacement> {
    range
        .map(|i| PeerExportPolicyReplacement {
            peer: member(i),
            export_policy: Some(chain.clone()),
            original_registration: None,
        })
        .collect()
}
async fn prepare(tx: &mpsc::Sender<RibUpdate>, peer: PeerId, id: NonZeroU64) {
    prepare_for(tx, peer, id, community_chain(NEW)).await;
}

async fn prepare_for(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    id: NonZeroU64,
    target: rustbgpd_policy::PolicyChain,
) {
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: Some(id),
        peer,
        export_policy: Some(target),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(rx.await.unwrap(), Ok(DestinationPreparation::Staged));
}

#[derive(Debug, PartialEq, Eq)]
struct Count {
    ahead: usize,
    slots: usize,
    rows: usize,
    checkpoints: usize,
}
fn events(event: Event, size: usize) -> Vec<RibUpdate> {
    match event {
        Event::Owed => vec![input(backup(), 0, [5]), down(external(), 0)],
        Event::Member(i) => vec![down(member(i), 1)],
        Event::Last => vec![down(member(size - 1), 1)],
        Event::Down
        | Event::GuardedDown
        | Event::Second
        | Event::Full
        | Event::Lost
        | Event::Refused
        | Event::Discarded => {
            vec![down(external(), 0)]
        }
        Event::Flap => vec![
            down(external(), 0),
            crate::manager::tests::registering_peer_up(external(), 2),
            input(external(), 2, [2]),
        ],
        Event::Refresh => vec![RibUpdate::RouteRefreshRequest {
            peer: member(size - 1),
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }],
        Event::Eor => vec![RibUpdate::EndOfRib {
            peer: member(size - 1),
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        }],
        Event::Idle | Event::CountQuery => Vec::new(),
    }
}

async fn apply(
    tx: &mpsc::Sender<RibUpdate>,
    range: std::ops::Range<usize>,
    preparation: CohortPreparation,
) -> ExportPolicyCohortOutcome {
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(preparation),
        replacements: replacements(range, NEW),
        reply,
    })
    .await
    .unwrap();
    result.await.unwrap().unwrap()
}

#[expect(
    clippy::too_many_lines,
    reason = "the ordered actor experiment compares all deliveries with the same starting inventory and work counters"
)]
async fn scenario(size: usize, event: Event) -> Count {
    let (tx, mut m) = manager();
    m.flush_poll_budget = Duration::ZERO;
    let mut receivers = members(&mut m, size, true, Some(&community_chain(OLD)));
    register_test_peer(&mut m, backup(), 0);
    // Key 0 disappears; 1 must switch to the worse backup; 2 is the new
    // session's alone. A real control rule makes a stride one member.
    for update in [
        input(backup(), 0, [1, 3]),
        input(backup(), 0, 10..135),
        input(external(), 0, [0, 1]),
    ] {
        m.handle_update(update);
        drain_route_chunks(&mut m);
    }
    let key = |i| prefix(42, i).to_string();
    let mut wires: Vec<_> = (0..size).map(|_| Wire::default()).collect();
    record_all(&mut wires, &mut receivers, false);
    for w in &mut wires {
        assert!(w.held[&key(0)].contains("as64501") && w.held[&key(1)].contains("as64501"));
        w.sequence.clear();
    }
    let before = installs();
    let slots = work("prepared_inventory_slots");
    let fenced = work("fenced_inventory_rows");
    let checks = slice_timing::checkpoint_count();
    if event == Event::GuardedDown {
        m = m.with_flowspec_validation(65_000);
    }
    let mut events = events(event, size);
    let target = m.outbound_peers[&member(size - 1)].clone();
    let (reply, handled) = oneshot::channel();
    if event != Event::Idle {
        // A FIFO read, not a general-query-lane read. Count before the
        // caller can submit any more installs.
        events.push(RibUpdate::QueryLocRibCount { reply });
        let at = if event == Event::Last { size - 1 } else { 1 };
        ARRIVAL.with_borrow_mut(|s| {
            *s = Some(Trigger {
                at: before + at,
                tx: tx.clone(),
                events,
            });
        });
        m.actor_turn_check = Some(inject);
    }
    let actor = tokio::spawn(m.run_actor());
    let id = NonZeroU64::MIN;
    prepare(&tx, member(0), id).await;
    let result = apply(&tx, 0..size, CohortPreparation::Initial(id)).await;
    let ahead = if event == Event::Idle {
        0
    } else {
        handled.await.unwrap();
        if event == Event::Down {
            let terminal = TERMINAL.get();
            // The cut must release every unsent writer reservation, even
            // though the departure can already have queued a withdrawal.
            for rx in &receivers[1..] {
                assert_eq!(rx.capacity() + rx.len(), rx.max_capacity());
            }
            eprintln!("yielded {size}: terminal checkpoints {terminal}");
            // Release one bundle per unsent client, never revisit its table.
            assert!((size - 1..128 + 8 * size).contains(&terminal));
        }
        installs() - before - 1
    };
    let mut total = size;
    if matches!(
        event,
        Event::Idle | Event::Last | Event::CountQuery | Event::GuardedDown
    ) {
        assert_eq!(result, ExportPolicyCohortOutcome::Committed);
    } else {
        let start = 1 + usize::from(event == Event::Owed);
        let exemplar = member(start + usize::from(event == Event::Member(start)));
        assert_eq!(
            result,
            ExportPolicyCohortOutcome::Yielded {
                first: member(start),
                exemplar
            }
        );
        if matches!(event, Event::Member(i) if i >= start) {
            total -= 1;
        }
        if event == Event::Owed {
            record_all(&mut wires, &mut receivers, false);
            for (i, w) in wires.iter().enumerate() {
                assert!(w.held[&key(5)].contains(if i < start { "new" } else { "old" }));
            }
        }
        let id = NonZeroU64::new(2).unwrap();
        if event == Event::Refused {
            // The next event takes the exemplar away before Prepare.
            tx.send(down(exemplar, 1)).await.unwrap();
            let (reply, rx) = oneshot::channel();
            tx.send(RibUpdate::PrepareExportPolicyDestination {
                preparation: Some(id),
                peer: exemplar,
                export_policy: Some(community_chain(NEW)),
                reply,
            })
            .await
            .unwrap();
            assert!(rx.await.unwrap().is_err());
        } else {
            prepare(&tx, exemplar, id).await;
        }
        if event == Event::Second {
            ARRIVAL.with_borrow_mut(|s| {
                *s = Some(Trigger {
                    at: before + 2,
                    tx: tx.clone(),
                    events: vec![down(backup(), 0)],
                });
            });
        }
        if matches!(event, Event::Full | Event::Discarded) {
            let permits = if event == Event::Full {
                assert!(target.capacity() > 0);
                Some(target.try_reserve_many(target.capacity()).unwrap())
            } else {
                // Resume must hand off, not reconstruct the missing inventory
                // while mutations are fenced (see fenced_inventory_rows below).
                tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
                    peer: exemplar,
                    export_policy: Some(community_chain(NEW)),
                    prepared_batch: Some(id),
                })
                .await
                .unwrap();
                None
            };
            assert_eq!(
                apply(&tx, start..size, CohortPreparation::Resume(id)).await,
                ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                    prepared_batch: None
                }
            );
            drop(permits);
        } else if event == Event::Lost {
            let (reply, lost) = oneshot::channel();
            tx.send(RibUpdate::ReplacePeerExportPolicies {
                preparation: Some(CohortPreparation::Resume(id)),
                replacements: replacements(start..size, NEW),
                reply,
            })
            .await
            .unwrap();
            let (reply, barrier) = oneshot::channel();
            tx.send(RibUpdate::QueryLocRibCount { reply })
                .await
                .unwrap();
            barrier.await.unwrap();
            assert_eq!(installs() - before, size);
            drop(lost);
        } else if event != Event::Refused {
            assert_eq!(
                apply(&tx, start..size, CohortPreparation::Resume(id)).await,
                ExportPolicyCohortOutcome::Committed
            );
        }
        if event.rolls_back() {
            assert_eq!(work("fenced_inventory_rows") - fenced, 0);
            tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
                peer: exemplar,
                export_policy: Some(community_chain(NEW)),
                prepared_batch: Some(id),
            })
            .await
            .unwrap();
            restore(&tx, size).await;
        }
    }
    drop(tx);
    let m = actor.await.unwrap();
    if matches!(event, Event::Idle | Event::Down) {
        let commits = crate::manager::tests::counter_metric_value(
            &m.metrics,
            "bgp_rib_policy_transition_total",
            &[("outcome", "committed")],
        );
        let expected = if event == Event::Idle { 1.0 } else { 2.0 };
        assert!(
            (commits - expected).abs() < f64::EPSILON,
            "{event:?}: {commits}"
        );
    }
    if !event.rolls_back() {
        assert_eq!(installs() - before, total);
    }
    if let Event::Member(i) = event {
        assert_eq!(m.current_session_id(member(i)), None);
    }
    if event == Event::Last {
        assert_eq!(m.current_session_id(member(size - 1)), None);
    }
    if !event.rolls_back() {
        assert_eq!(work("fenced_inventory_rows") - fenced, 0);
    }
    let count = Count {
        ahead,
        slots: work("prepared_inventory_slots") - slots,
        rows: m.policy_transition_stats.route_shell_materializations,
        checkpoints: slice_timing::checkpoint_count() - checks,
    };
    eprintln!("{size} {event:?} {count:?}");
    record_all(&mut wires, &mut receivers, false);
    for (i, w) in wires.iter().enumerate() {
        if event == Event::Member(i)
            || (event == Event::Last && i == size - 1)
            || (event == Event::Refused && i == 1)
        {
            continue;
        }
        if matches!(
            event,
            Event::Down | Event::GuardedDown | Event::Flap | Event::Owed | Event::Second
        ) || event.rolls_back()
        {
            let pos = w
                .sequence
                .iter()
                .position(|e| e.contains(&format!("-{}", key(0))))
                .expect("withdrawn");
            assert!(
                w.sequence[pos..]
                    .iter()
                    .all(|s| !s.contains(&format!("+{}{{", key(0)))),
                "resurrection: {:?}",
                w.sequence
            );
            assert!(!w.held.contains_key(&key(0)));
            if event == Event::Second {
                assert!(w.held.is_empty());
                assert!(m.current_session_id(backup()).is_none());
                continue;
            }
            assert!(w.held[&key(1)].contains("as64502_64503"));
            if event == Event::Flap {
                assert!(w.held[&key(2)].contains("as64504") && w.held[&key(2)].contains("new"));
            }
        }
        let tag = if event.rolls_back() { "old" } else { "new" };
        assert!(w.held.values().all(|attrs| attrs.contains(tag)));
        if event == Event::Refresh {
            let markers = w.sequence.iter().filter(|e| e.contains("eor(")).count();
            assert_eq!(markers, usize::from(i == size - 1));
            if i == size - 1 {
                let marker = w.sequence.iter().position(|e| e.contains("eor(")).unwrap();
                assert!(
                    w.sequence[..=marker]
                        .iter()
                        .any(|e| e.contains(&format!("+{}{{", key(0))) && e.contains("old"))
                );
                assert!(w.sequence[marker + 1..].iter().any(|e| e.contains("new")));
            }
        }
    }
    count
}

#[tokio::test(start_paused = true)]
async fn one_ordered_event_at_the_first_install_does_not_wait_for_the_fleet() {
    let mut idle = [0; 2];
    for (index, size) in [SMALL, LARGE].into_iter().enumerate() {
        let count = scenario(size, Event::Idle).await;
        assert_eq!((count.ahead, count.slots, count.rows), (0, 128, 128));
        idle[index] = count.checkpoints;
        for event in [Event::Down, Event::Flap, Event::Refresh, Event::Eor] {
            assert_eq!(scenario(size, event).await.ahead, 0, "{size} {event:?}");
        }
    }
    // Parent including prestage: 10_027 / 11_047. With bench-internals,
    // ExportMemo::record_replacement_capacities visits three entries at
    // either size. That fixed cost cancels in the additional 24 members.
    let [small, large] = idle;
    assert!(small <= 10_030 && large <= 11_050, "{idle:?}");
    assert_eq!(large, small + 1_020);
}

#[tokio::test(start_paused = true)]
async fn only_the_initial_forward_cohort_can_yield() {
    for event in [
        Event::Member(0),
        Event::Member(1),
        Event::Member(5),
        Event::Last,
        Event::Owed,
        Event::Second,
        Event::Full,
        Event::Refused,
        Event::Lost,
    ] {
        scenario(SMALL, event).await;
    }
    scenario(3, Event::Member(1)).await;
    scenario(2, Event::Last).await;
}

/// Subscribe after the initial two permits. The departed member's counter
/// handle outlives its registration, so a charge to the lost suffix is visible.
fn denial_accounting(m: &RibManager) -> impl FnMut(&[usize], [(u64, u64); 4]) + use<> {
    let mut events = m.route_events_tx.subscribe();
    let counters = [0, 1, 2, 3].map(|i| m.export_policy_counters[&member(i)].clone());
    move |denied, totals| {
        let mut targets = Vec::new();
        while let Ok(event) = events.try_recv() {
            assert_eq!(
                event.event_type,
                crate::event::RouteEventType::PolicyFiltered
            );
            assert_eq!(event.prefix, Prefix::V4(prefix(42, 0)));
            assert_eq!(event.peer, Some(external().addr()));
            targets.push(event.target_peer.unwrap());
        }
        targets.sort_unstable();
        assert!(
            targets
                .iter()
                .copied()
                .eq(denied.iter().map(|&i| member(i).addr())),
            "{targets:?}"
        );
        for (counter, expected) in counters.iter().zip(totals) {
            let stats = counter.snapshot();
            assert_eq!(
                (
                    stats.export_policy_routes_permitted,
                    stats.export_policy_routes_denied
                ),
                expected
            );
        }
    }
}

/// The clients are told in a page after the turn that moves them.
async fn settle_denials() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

/// Lose an unsent member immediately after the first withdrawal. The
/// suffix must release its reservations and take a new inventory before
/// commit. Roll back, then deny the route again on the surviving sessions.
#[tokio::test(start_paused = true)]
async fn new_denial_across_departure_restore_and_second_reload() {
    use crate::manager::tests::update_groups::deny_statement;
    let (tx, mut m) = manager();
    m.flush_poll_budget = Duration::ZERO;
    let mut receivers = members(&mut m, 4, true, Some(&community_chain(OLD)));
    m.handle_update(input(external(), 0, [0, 1]));
    drain_route_chunks(&mut m);
    let mut wires: [Wire; 4] = std::array::from_fn(|_| Wire::default());
    record_all(&mut wires, &mut receivers, false);
    let key = prefix(42, 0).to_string();
    for w in &mut wires {
        assert!(w.held.contains_key(&key));
        w.sequence.clear();
    }
    ARRIVAL.with_borrow_mut(|slot| {
        *slot = Some(Trigger {
            at: installs() + 1,
            tx: tx.clone(),
            events: vec![down(member(3), 1)],
        });
    });
    let mut check = denial_accounting(&m);
    m.actor_turn_check = Some(inject);
    let actor = tokio::spawn(m.run_actor());
    let mut terms = community_chain(OLD).policies;
    terms[0]
        .policy
        .entries
        .insert(0, deny_statement(prefix(42, 0)));
    let target = rustbgpd_policy::PolicyChain::from_named(terms);
    for (round, range) in [(1, 0..4), (2, 1..3), (3, 0..3)] {
        let id = NonZeroU64::new(round).unwrap();
        prepare_for(&tx, member(range.start), id, target.clone()).await;
        let batch = replacements_for(range, &target);
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(if round == 2 {
                CohortPreparation::Resume(id)
            } else {
                CohortPreparation::Initial(id)
            }),
            replacements: batch,
            reply,
        })
        .await
        .unwrap();
        let outcome = result.await.unwrap().unwrap();
        record_all(&mut wires, &mut receivers, false);
        if round == 1 {
            assert_eq!(
                outcome,
                ExportPolicyCohortOutcome::Yielded {
                    first: member(1),
                    exemplar: member(1),
                }
            );
            for rx in &receivers[1..] {
                assert_eq!(rx.capacity(), rx.max_capacity());
            }
            assert!(wires[1..].iter().all(|w| w.sequence.is_empty()));
            settle_denials().await;
            check(&[0], [(3, 1), (2, 0), (2, 0), (2, 0)]);
            continue;
        }
        assert_eq!(outcome, ExportPolicyCohortOutcome::Committed);
        for w in &mut wires[..3] {
            assert_eq!(w.sequence, [format!("-{key}")]);
            assert!(!w.held.contains_key(&key));
            assert!(w.held.contains_key(&prefix(42, 1).to_string()));
            w.sequence.clear();
        }
        if round == 2 {
            settle_denials().await;
            check(&[1, 2], [(3, 1), (3, 1), (3, 1), (2, 0)]);
            restore(&tx, 3).await;
            check(&[], [(5, 1), (5, 1), (5, 1), (2, 0)]);
            record_all(&mut wires, &mut receivers, false);
            for w in &mut wires[..3] {
                assert_eq!(w.sequence.len(), 1);
                assert!(w.held[&key].contains("old"));
                w.sequence.clear();
            }
        } else {
            settle_denials().await;
            check(&[0, 1, 2], [(6, 2), (6, 2), (6, 2), (2, 0)]);
        }
    }
    drop(tx);
    let m = actor.await.unwrap();
    assert_eq!(m.current_session_id(member(3)), None);
    for i in 0..3 {
        assert_eq!(
            m.grouped_member_of(member(i)),
            m.grouped_member_of(member(0))
        );
        assert_eq!(m.recorded_denials(member(i)).len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn initial_and_restore_require_two_members() {
    let id = NonZeroU64::MIN;
    for preparation in [
        CohortPreparation::Initial(id),
        CohortPreparation::Restore(id),
    ] {
        let (tx, mut m) = manager();
        let _feeds = members(&mut m, 1, true, Some(&community_chain(OLD)));
        m.handle_update(input(external(), 0, [0]));
        drain_route_chunks(&mut m);
        let actor = tokio::spawn(m.run_actor());
        prepare(&tx, member(0), id).await;
        assert_eq!(
            apply(&tx, 0..1, preparation).await,
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: None,
            },
            "{preparation:?}"
        );
        drop(tx);
        assert_eq!(actor.await.unwrap().policy_transition_stats.plan_builds, 0);
    }
}

fn checkpoints(stage: &str) -> usize {
    slice_timing::checkpoints()
        .get(stage)
        .copied()
        .unwrap_or_default()
}

async fn commit_with_private_suffix(
    preparation: CohortPreparation,
    event: Event,
    rows: usize,
) -> ExportPolicyCohortOutcome {
    let (tx, mut m) = manager();
    m.flush_poll_budget = Duration::ZERO;
    let mut receivers = members(&mut m, SMALL, true, Some(&community_chain(OLD)));
    let mut update = input(external(), 0, 10..10 + rows);
    let RibUpdate::RoutesReceived { announced, .. } = &mut update else {
        unreachable!()
    };
    // Member 1 alone needs a private rewrite of every row. It is still
    // unsent when member 0's install exposes the barrier.
    for route in announced {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::LargeCommunities(vec![
                large(101, 0),
                large(103, 65_101),
            ]));
        });
    }
    m.handle_update(update);
    drain_route_chunks(&mut m);
    // Charge a wildcard visit to member 0, forcing a poll after its install.
    m.handle_update(input(external(), 0, [3]));
    drain_route_chunks(&mut m);
    super::super::drain(&mut receivers);
    let before = installs();
    let private = checkpoints("rs_private_rows");
    ARRIVAL.with_borrow_mut(|slot| {
        *slot = Some(Trigger {
            at: before + 1,
            tx: tx.clone(),
            events: events(event, SMALL),
        });
    });
    m.actor_turn_check = Some(inject);
    let actor = tokio::spawn(m.run_actor());
    prepare(&tx, member(0), preparation.id()).await;
    let result = apply(&tx, 0..SMALL, preparation).await;
    assert!(ARRIVAL.with_borrow(Option::is_none));
    assert_eq!(checkpoints("rs_private_rows") - private, rows);
    drop(tx);
    actor.await.unwrap();
    result
}

#[tokio::test(start_paused = true)]
async fn prepared_restore_commits_once_across_ordered_events() {
    for event in [Event::Down, Event::Refresh, Event::Eor] {
        let before = installs();
        let result =
            commit_with_private_suffix(CohortPreparation::Restore(NonZeroU64::MIN), event, 8).await;
        assert_eq!(result, ExportPolicyCohortOutcome::Committed, "{event:?}");
        assert_eq!(installs() - before, SMALL);
    }
}

#[tokio::test(start_paused = true)]
async fn cut_retires_unsent_private_rows_one_checkpoint_at_a_time() {
    for rows in [512, 4096] {
        let before = checkpoints("rs_rule_retirement");
        let result = commit_with_private_suffix(
            CohortPreparation::Initial(NonZeroU64::MIN),
            Event::Eor,
            rows,
        )
        .await;
        assert!(matches!(result, ExportPolicyCohortOutcome::Yielded { .. }));
        let checkpoints = checkpoints("rs_rule_retirement") - before;
        eprintln!("{rows} private rows: {checkpoints} private checkpoints");
        assert!(
            checkpoints >= rows,
            "{checkpoints} checkpoints for {rows} rows"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn restore_rebuilds_missing_inventory_under_the_original_fence() {
    let (tx, mut m) = manager();
    let _feeds = members(&mut m, SMALL, true, Some(&community_chain(OLD)));
    m.handle_update(input(external(), 0, [0, 1, 3]));
    drain_route_chunks(&mut m);
    let actor = tokio::spawn(m.run_actor());
    let id = NonZeroU64::MIN;
    prepare(&tx, member(0), id).await;
    tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: member(0),
        export_policy: Some(community_chain(NEW)),
        prepared_batch: Some(id),
    })
    .await
    .unwrap();
    let before = work("fenced_inventory_rows");
    assert_eq!(
        apply(&tx, 0..SMALL, CohortPreparation::Restore(id)).await,
        ExportPolicyCohortOutcome::Committed
    );
    assert_eq!(work("fenced_inventory_rows") - before, 3);
    drop(tx);
    actor.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn resume_without_a_prepared_inventory_hands_off_without_a_fenced_scan() {
    scenario(SMALL, Event::Discarded).await;
}

#[tokio::test(start_paused = true)]
async fn guarded_departure_waits_for_the_complete_cohort() {
    assert_eq!(scenario(SMALL, Event::GuardedDown).await.ahead, SMALL - 1);
}

#[tokio::test(start_paused = true)]
async fn a_queued_count_query_does_not_split_the_commit() {
    scenario(SMALL, Event::CountQuery).await;
}

#[tokio::test(start_paused = true)]
async fn a_deferred_member_must_be_reported_not_lost_at_a_cut() {
    let (tx, mut m) = manager();
    m.flush_poll_budget = Duration::ZERO;
    let _feeds = members(&mut m, SMALL, true, Some(&community_chain(OLD)));
    register_test_peer(&mut m, backup(), 0);
    for update in [input(backup(), 0, [1, 3]), input(external(), 0, [0, 1])] {
        m.handle_update(update);
        drain_route_chunks(&mut m);
    }
    // The limited peer belongs to neither group. Queue the departure
    // once the commit has passed the deferred entry, with a suffix left.
    super::limit_outbound(&mut m, backup());
    let mut cohort = replacements(0..SMALL, NEW);
    cohort.insert(
        2,
        PeerExportPolicyReplacement {
            peer: backup(),
            export_policy: Some(community_chain(NEW)),
            original_registration: None,
        },
    );
    m.actor_turn_check = Some(inject);
    ARRIVAL.with_borrow_mut(|slot| {
        *slot = Some(Trigger {
            at: installs() + 3,
            tx: tx.clone(),
            events: vec![down(external(), 0)],
        });
    });
    let actor = tokio::spawn(m.run_actor());
    prepare(&tx, member(0), NonZeroU64::MIN).await;
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(NonZeroU64::MIN)),
        replacements: cohort,
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        rx.await.unwrap().unwrap(),
        ExportPolicyCohortOutcome::CommittedExcept {
            peers: vec![backup()],
            prepared_batch: None,
        }
    );
    assert!(ARRIVAL.with_borrow(Option::is_none));
    drop(tx);
    actor.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cut_invalidates_advertised_cursor_before_resume() {
    use crate::update::{RoutePageError, RouteQueryScope, route_query_key};

    let (tx, mut m) = manager();
    m.flush_poll_budget = Duration::ZERO;
    let _feeds = members(&mut m, SMALL, true, Some(&community_chain(OLD)));
    m.handle_update(input(external(), 0, 0..8));
    drain_route_chunks(&mut m);
    let id = NonZeroU64::MIN;
    let (reply, staged) = oneshot::channel();
    m.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation: Some(id),
        peer: member(0),
        export_policy: Some(community_chain(NEW)),
        reply,
    });
    while m.pending_destination_prestage.is_some() {
        m.advance_destination_prestage();
    }
    assert_eq!(staged.await.unwrap(), Ok(DestinationPreparation::Staged));
    let (reply, result) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(id)),
        replacements: replacements(0..SMALL, NEW),
        reply,
    });
    // Acceptance already invalidated older cursors. Start a real walk in
    // the open query lane now, before the first member changes groups.
    let (queries, rx) = mpsc::channel(1);
    m.query_rx = rx;
    let page = |after, expected_version, reply| RibUpdate::QueryRoutesPage {
        scope: RouteQueryScope::Advertised { peer: member(0) },
        filter: None,
        accept_releasing: false,
        live: false,
        after,
        expected_version,
        page_size: 1,
        reply,
    };
    let (reply, mut first) = oneshot::channel();
    queries.try_send(page(None, None, reply)).unwrap();
    m.drain_general_queries_between_transition_polls();
    let first = first.try_recv().unwrap().unwrap();
    assert!(first.has_more);
    // A late refresh for a superseded session still stops the seam but
    // cannot itself invalidate the cursor when the actor discards it.
    let mut refresh = events(Event::Refresh, SMALL);
    let RibUpdate::RouteRefreshRequest { session_id, .. } = &mut refresh[0] else {
        unreachable!()
    };
    *session_id = 9;
    ARRIVAL.with_borrow_mut(|slot| {
        *slot = Some(Trigger {
            at: installs() + 1,
            tx: tx.clone(),
            events: refresh,
        });
    });
    m.actor_turn_check = Some(inject);
    let actor = tokio::spawn(m.run_actor());
    assert!(matches!(
        result.await.unwrap().unwrap(),
        ExportPolicyCohortOutcome::Yielded { .. }
    ));
    let (reply, next) = oneshot::channel();
    queries
        .try_send(page(
            first.routes.last().map(route_query_key),
            Some(first.version),
            reply,
        ))
        .unwrap();
    assert_eq!(
        next.await.unwrap().unwrap_err(),
        RoutePageError::Invalidated
    );
    drop((tx, queries));
    actor.await.unwrap();
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Churn {
    Reconnect,
    Full,
    Leave { count: usize, exemplar: bool },
}

async fn authoritative_suffix(tx: &mpsc::Sender<RibUpdate>, id: NonZeroU64) {
    tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: member(0),
        export_policy: Some(community_chain(NEW)),
        prepared_batch: Some(id),
    })
    .await
    .unwrap();
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: replacements(1..LARGE, NEW),
        reply,
    })
    .await
    .unwrap();
    let mut pending = rx.await.unwrap().unwrap();
    while !pending.is_empty() {
        let remaining = pending.len();
        let (reply, rx) = oneshot::channel();
        tx.send(RibUpdate::ApplyPacedExportPolicies {
            replacements: pending
                .into_iter()
                .map(|peer| PeerExportPolicyReplacement {
                    peer,
                    export_policy: Some(community_chain(NEW)),
                    original_registration: None,
                })
                .collect(),
            cost: Some(TWO_PER_COMMAND),
            reply,
        })
        .await
        .unwrap();
        let next = rx.await.unwrap().unwrap().pending;
        assert!(next.len() < remaining);
        pending = next;
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one real actor and wire image compare the same cut with and without the exemplar"
)]
async fn churn_at_cut(churn: Churn) {
    let (tx, mut m) = manager();
    m.flush_poll_budget = Duration::ZERO;
    let mut feeds = members(&mut m, LARGE, true, Some(&community_chain(OLD)));
    register_test_peer(&mut m, backup(), 0);
    for u in [
        input(backup(), 0, [1, 3]),
        input(backup(), 0, 10..135),
        input(external(), 0, [0, 1]),
    ] {
        m.handle_update(u);
        drain_route_chunks(&mut m);
    }
    let mut wires: Vec<_> = (0..LARGE).map(|_| Wire::default()).collect();
    record_all(&mut wires, &mut feeds, false);
    let slow = m.outbound_peers[&member(6)].clone();
    let mut replacement = None;
    let mut events = match churn {
        Churn::Leave { count, exemplar } => (1..LARGE)
            .filter(|&i| exemplar || i != 2)
            .take(count)
            .map(|i| down(member(i), 1))
            .collect(),
        Churn::Full => vec![down(external(), 0)],
        Churn::Reconnect => {
            let peer = member(5);
            let (out, rx) = mpsc::channel(64);
            let mut up = test_peer_up(peer, 2, out);
            if let RibUpdate::PeerUp {
                export_policy,
                peer_asn,
                ..
            } = &mut up
            {
                *export_policy = Some(community_chain(NEW));
                *peer_asn = 65_105;
            }
            replacement = Some(rx);
            vec![
                down(peer, 1),
                RibUpdate::SetPeerExportEncoder {
                    peer,
                    session_id: 2,
                    encoder: ReusableExactExportEncoder::new(1005, WIRE_PROFILE),
                },
                RibUpdate::SetPeerRsControl {
                    peer,
                    session_id: 2,
                    rs_control_asn: Some(RS_AS),
                },
                up,
            ]
        }
    };
    let (reply, handled) = oneshot::channel();
    events.push(RibUpdate::QueryLocRibCount { reply });
    m.actor_turn_check = Some(inject);
    ARRIVAL.with_borrow_mut(|s| {
        *s = Some(Trigger {
            at: installs() + 1,
            tx: tx.clone(),
            events,
        });
    });
    let actor = tokio::spawn(m.run_actor());
    prepare(&tx, member(0), NonZeroU64::MIN).await;
    let ExportPolicyCohortOutcome::Yielded { first, exemplar } =
        apply(&tx, 0..LARGE, CohortPreparation::Initial(NonZeroU64::MIN)).await
    else {
        panic!("no cut")
    };
    // Fill before the queued departure runs: missing its withdrawal is
    // what dirties this member and invalidates the destination proof.
    let permits = (churn == Churn::Full).then(|| {
        slow.try_reserve_many(slow.capacity())
            .unwrap()
            .collect::<Vec<_>>()
    });
    handled.await.unwrap();
    assert_eq!(first, member(1));
    if let Some(rx) = replacement {
        feeds[5] = rx;
        wires[5] = Wire::default();
    }
    record_all(&mut wires, &mut feeds, false);
    for w in &mut wires {
        w.sequence.clear();
    }
    let gone = prefix(42, 0).to_string();
    let held: Vec<_> = wires
        .iter()
        .map(|w| w.held.len() - usize::from(churn == Churn::Full && w.held.contains_key(&gone)))
        .collect();
    let before = slice_timing::checkpoint_count();
    let slots = work("prepared_inventory_slots");
    let fenced = work("fenced_inventory_rows");
    let id = NonZeroU64::new(2).unwrap();
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: Some(id),
        peer: exemplar,
        export_policy: Some(community_chain(NEW)),
        reply,
    })
    .await
    .unwrap();
    let prepared = rx.await.unwrap();
    drop(permits);
    match churn {
        Churn::Full | Churn::Leave { exemplar: true, .. } => {
            assert!(prepared.is_err(), "{churn:?}: {prepared:?}");
            authoritative_suffix(&tx, id).await;
        }
        Churn::Reconnect => {
            assert_eq!(prepared, Ok(DestinationPreparation::Staged));
            assert_eq!(
                apply(&tx, 1..LARGE, CohortPreparation::Resume(id)).await,
                ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                    prepared_batch: None
                }
            );
            authoritative_suffix(&tx, id).await;
        }
        Churn::Leave {
            exemplar: false, ..
        } => {
            assert_eq!(prepared, Ok(DestinationPreparation::Staged));
            assert_eq!(
                apply(&tx, 1..LARGE, CohortPreparation::Resume(id)).await,
                ExportPolicyCohortOutcome::Committed
            );
        }
    }
    let checks = slice_timing::checkpoint_count() - before;
    eprintln!(
        "suffix {churn:?}: {checks} checkpoints, {} slots, {} fenced rows",
        work("prepared_inventory_slots") - slots,
        work("fenced_inventory_rows") - fenced
    );
    drop(tx);
    let m = actor.await.unwrap();
    record_all(&mut wires, &mut feeds, false);
    assert!(wires[0].sequence.is_empty(), "committed prefix sent twice");
    assert_eq!(
        (0..LARGE)
            .filter(|&i| m.outbound_peers.contains_key(&member(i)))
            .count(),
        LARGE
            - match churn {
                Churn::Leave { count, .. } => count,
                _ => 0,
            }
    );
    for (i, w) in wires.iter().enumerate() {
        if m.outbound_peers.contains_key(&member(i)) {
            assert_eq!(w.held.len(), held[i], "{churn:?} client {i}");
            assert_eq!(w.held.contains_key(&gone), churn != Churn::Full);
            assert!(
                w.held.contains_key(&prefix(42, 10).to_string())
                    && w.held.values().all(|v| v.contains("new")),
                "{churn:?} client {i}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn suffix_handoff_after_reconnect_or_full_writer() {
    churn_at_cut(Churn::Reconnect).await;
    churn_at_cut(Churn::Full).await;
}

#[tokio::test(start_paused = true)]
async fn suffix_handoff_with_and_without_the_exemplar() {
    for count in [4, 8] {
        for exemplar in [false, true] {
            churn_at_cut(Churn::Leave { count, exemplar }).await;
        }
    }
}

// A helper carry outside the cohort makes the scoped settlement observable:
// the cut must check just the installed client, not zero or the whole group.
fn check_cut_scope(manager: &RibManager) {
    thread_local! { static BEFORE: Cell<Option<usize>> = const { Cell::new(None) }; }
    let visits = || {
        slice_timing::checkpoints()
            .get("helper_stale_candidate")
            .copied()
            .unwrap_or(0)
    };
    if let Some(before) = BEFORE.get() {
        if manager.pending_clean_policy_transition.is_none() {
            assert_eq!(visits() - before, 1, "helper checks at first commit");
            BEFORE.set(None);
        }
    } else if ARRIVAL.with_borrow(|t| t.as_ref().is_some_and(|t| installs() == t.at)) {
        BEFORE.set(Some(visits()));
    }
    inject(manager);
}

// A mover cannot start with an outstanding initial marker. Outside clients
// can: hold their markers for GR, then deliver the wire changes and expire
// grace between the two commands.
#[tokio::test(start_paused = true)]
async fn grace_markers_follow_the_withdrawal_across_a_cut() {
    use crate::{EorGraceConfig, EorGracePeerConfig};
    let (tx, m) = manager();
    let grace = Duration::from_secs(30);
    let peers = [member(90), member(91)];
    let mut m = m.with_eor_grace(EorGraceConfig {
        peers: [peers[0], peers[1], member(92)]
            .map(|peer| EorGracePeerConfig {
                peer: peer.into(),
                deadline: tokio::time::Instant::now() + grace,
                families: ipv4_sendable(),
            })
            .into(),
        replay_owners: Vec::new(),
    });
    m.flush_poll_budget = Duration::ZERO;
    let _feeds = members(&mut m, SMALL, true, Some(&community_chain(OLD)));
    let mut witnesses = peers.map(|peer| {
        m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved(ipv4_sendable()),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (out, rx) = mpsc::channel(32);
        m.handle_update(test_peer_up(peer, 1, out));
        assert!(m.eor.owes_peer(peer));
        rx
    });
    register_test_peer(&mut m, backup(), 0);
    for update in [input(external(), 0, [0, 1]), input(backup(), 0, [1, 3])] {
        m.handle_update(update);
        drain_route_chunks(&mut m);
    }
    let (ended, _) = mpsc::channel(1);
    m.helper_stale_exempt.insert(
        member(92),
        crate::manager::HelperStaleExempt {
            ended: ended.downgrade(),
            keys: [(Prefix::V4(prefix(42, 0)), 0).into()].into(),
            after: None,
            settled: true,
            release_changed: [false; 2],
            orf_blocked: vec![],
            gate_blocked: vec![],
        },
    );
    m.actor_turn_check = Some(check_cut_scope);
    ARRIVAL.with_borrow_mut(|s| {
        *s = Some(Trigger {
            at: installs() + 1,
            tx: tx.clone(),
            events: vec![down(external(), 0)],
        });
    });
    let actor = tokio::spawn(m.run_actor());
    prepare(&tx, member(0), NonZeroU64::MIN).await;
    assert!(matches!(
        apply(&tx, 0..SMALL, CohortPreparation::Initial(NonZeroU64::MIN)).await,
        ExportPolicyCohortOutcome::Yielded { .. }
    ));
    let id = NonZeroU64::new(2).unwrap();
    prepare(&tx, member(1), id).await;
    tokio::time::advance(grace).await;
    assert_eq!(
        apply(&tx, 1..SMALL, CohortPreparation::Resume(id)).await,
        ExportPolicyCohortOutcome::Committed
    );
    drop(tx);
    let m = actor.await.unwrap();
    for (peer, rx) in peers.into_iter().zip(&mut witnesses) {
        let mut w = Wire::default();
        while let Ok(msg) = rx.try_recv() {
            w.record(false, &msg);
        }
        assert!(!m.eor.owes_peer(peer));
        assert_eq!(
            w.sequence
                .iter()
                .filter(|line| line.contains("eor("))
                .count(),
            1
        );
        assert!(w.sequence.last().unwrap().ends_with("eor(Ipv4/Unicast)"));
        assert!(
            w.sequence
                .iter()
                .any(|line| line.contains(&format!("-{}", prefix(42, 0))))
        );
        assert!(!w.held.contains_key(&prefix(42, 0).to_string()));
        assert!(w.held[&prefix(42, 1).to_string()].contains("as64502_64503"));
    }
}

// A clean transition commits no mover that still owes its End-of-RIB or is
// dirty. A marker owed under End-of-RIB grace refuses the cohort at its
// fenced classification; a dirty source member already rejects the
// prepared inventory. Either way the cohort goes to the authoritative path
// before any envelope is sent. With paging on, that path is a reload build,
// which commits while the member still owes its marker: a ready member
// moves on the shared delta, a dirty one is handed back to its paced apply
// and resync. Every member ends with the new table and its marker exactly
// once, after its routes.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one actor run follows the refusal, the reload build and every member's wire"
)]
async fn markers_owed_through_a_clean_refusal_and_reload_build_follow_the_routes_once() {
    use crate::{EorGraceConfig, EorGracePeerConfig};
    const KEYS: usize = 4;
    for dirty in [false, true] {
        let (tx, m) = manager();
        let late = member(SMALL - 1);
        let mut m = m.with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: late.into(),
                deadline: tokio::time::Instant::now() + Duration::from_secs(30),
                families: ipv4_sendable(),
            }],
            replay_owners: Vec::new(),
        });
        m.flush_poll_budget = Duration::ZERO;
        m.first_group_build_min_routes = 1;
        let mut feeds = members(&mut m, SMALL - 1, true, Some(&community_chain(OLD)));
        m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: late,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved(ipv4_sendable()),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        feeds.push(join(&mut m, SMALL - 1, true, Some(community_chain(OLD))).0);
        assert!(m.eor.owes_peer(late));
        let mut wires: Vec<Wire> = feeds.iter().map(|_| Wire::default()).collect();
        let read = |feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>], wires: &mut [Wire]| {
            for (rx, wire) in feeds.iter_mut().zip(wires.iter_mut()) {
                while let Ok(update) = rx.try_recv() {
                    wire.record(false, &update);
                }
            }
        };
        read(&mut feeds, &mut wires);
        if dirty {
            let writer = m.outbound_peers[&late].clone();
            while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
        }
        m.handle_update(input(external(), 0, 0..KEYS));
        drain_route_chunks(&mut m);
        assert_eq!(m.dirty_peers.contains(&late), dirty);
        let pages = crate::manager::first_group_build::authoritative_reload_build_pages();
        let actor = tokio::spawn(m.run_actor());

        // A dirty source member rejects the prepared inventory; otherwise the
        // fenced classification refuses the member that owes its marker.
        let id = NonZeroU64::MIN;
        let (reply, prepared) = oneshot::channel();
        tx.send(RibUpdate::PrepareExportPolicyDestination {
            preparation: Some(id),
            peer: member(0),
            export_policy: Some(community_chain(NEW)),
            reply,
        })
        .await
        .unwrap();
        if dirty {
            assert_eq!(
                prepared.await.unwrap(),
                Ok(DestinationPreparation::InventoryRejected)
            );
        } else {
            assert_eq!(prepared.await.unwrap(), Ok(DestinationPreparation::Staged));
            assert_eq!(
                apply(&tx, 0..SMALL, CohortPreparation::Initial(id)).await,
                ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                    prepared_batch: None,
                }
            );
        }
        // The peer manager's fallback: discard the staged destination, then
        // the authoritative command and paced applies for its residuals.
        tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: member(0),
            export_policy: Some(community_chain(NEW)),
            prepared_batch: Some(id),
        })
        .await
        .unwrap();
        let (reply, rx) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements(0..SMALL, NEW),
            reply,
        })
        .await
        .unwrap();
        let mut pending = rx.await.unwrap().unwrap();
        assert_eq!(
            pending,
            dirty.then_some(late).into_iter().collect::<Vec<_>>()
        );
        assert!(
            crate::manager::first_group_build::authoritative_reload_build_pages() > pages,
            "the reload build paged"
        );
        while !pending.is_empty() {
            let (reply, rx) = oneshot::channel();
            tx.send(RibUpdate::ApplyPacedExportPolicies {
                replacements: replacements(0..0, NEW)
                    .into_iter()
                    .chain(pending.iter().map(|&peer| PeerExportPolicyReplacement {
                        peer,
                        export_policy: Some(community_chain(NEW)),
                        original_registration: None,
                    }))
                    .collect(),
                cost: None,
                reply,
            })
            .await
            .unwrap();
            pending = rx.await.unwrap().unwrap().pending;
        }
        // Drain the full writer as transport would, until the held marker
        // goes out at the grace deadline.
        let marked = |wire: &Wire| wire.sequence.iter().any(|line| line.contains("eor("));
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                read(&mut feeds, &mut wires);
                if marked(&wires[SMALL - 1]) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the late member's End-of-RIB");
        tokio::time::sleep(Duration::from_secs(60)).await;
        drop(tx);
        let m = actor.await.unwrap();
        read(&mut feeds, &mut wires);
        for (index, wire) in wires.iter().enumerate() {
            // Key 3's route-server control communities announce it to member 0 only.
            let keys = if index == 0 { KEYS } else { KEYS - 1 };
            let expected: BTreeSet<String> = (0..keys).map(|k| prefix(42, k).to_string()).collect();
            let label = format!("dirty {dirty} member {index}: {:?}", wire.sequence);
            let markers = wire
                .sequence
                .iter()
                .filter(|line| line.contains("eor("))
                .count();
            assert_eq!(markers, 1, "{label}");
            assert!(
                wire.held.keys().cloned().eq(expected.iter().cloned()),
                "{label}"
            );
            assert!(
                wire.held.values().all(|attrs| attrs.contains("new")),
                "{label}"
            );
        }
        let late_wire = &wires[SMALL - 1].sequence;
        assert!(
            late_wire.last().unwrap().ends_with("eor(Ipv4/Unicast)"),
            "dirty {dirty}: {late_wire:?}"
        );
        assert!(!m.eor.owes_peer(late));
        assert!(m.dirty_peers.is_empty());
        assert!(m.first_group_build.is_none());
        let destination = m.grouped_member_of(member(0));
        assert!((0..SMALL).all(|i| m.grouped_member_of(member(i)) == destination));
        crate::manager::tests::assert_paced_fallbacks(
            &m.metrics,
            &[if dirty {
                ("authoritative_cohort", "already_dirty", 1.0)
            } else {
                ("clean_transition", "ineligible_shape", 1.0)
            }],
        );
    }
}

async fn restore(tx: &mpsc::Sender<RibUpdate>, size: usize) {
    use crate::update::{ExportPolicyRestoreOutcome, PeerExportPolicyRestoreReceipt};
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::RestorePeerExportPolicies {
        replacements: replacements(0..size, OLD),
        reply,
    })
    .await
    .unwrap();
    let receipts = match result.await.unwrap().unwrap() {
        ExportPolicyRestoreOutcome::Committed(receipts) => receipts,
        ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore => {
            let (reply, result) = oneshot::channel();
            tx.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements: replacements(0..size, OLD),
                reply,
            })
            .await
            .unwrap();
            result.await.unwrap().unwrap()
        }
    };
    assert!(
        receipts
            .iter()
            .map(PeerExportPolicyRestoreReceipt::peer)
            .eq((0..size).rev().map(member))
    );
    for receipt in receipts {
        if let PeerExportPolicyRestoreReceipt::Deferred { peer } = receipt {
            let (reply, result) = oneshot::channel();
            let batch = replacements(0..size, OLD)
                .into_iter()
                .filter(|r| r.peer == peer)
                .collect();
            tx.send(RibUpdate::RestorePacedExportPolicies {
                replacements: batch,
                cost: None,
                reply,
            })
            .await
            .unwrap();
            let applied = result.await.unwrap().unwrap();
            assert!(applied.pending.is_empty() && applied.skipped.is_empty());
        }
    }
}
