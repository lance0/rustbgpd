//! A complete IPv4 table beside an IPv6 table still arriving after restart.
use super::super::exportability::ReusableExactExportEncoder;
use super::super::update_groups::community_chain;
use super::*;
use crate::manager::distribution::CleanPolicyTransitionAdvance;
use crate::manager::slice_timing;
use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
use rustbgpd_telemetry::reason_labels::PacedFallbackCause;
use std::task::{Context, Waker};

mod conditions;
mod forced_resend;
mod loss;
mod prepared_reload;
mod reload_release;
mod waiting_clients;

const TAG: u32 = 0xfde8_0001;

type Output = mpsc::Receiver<OutboundRouteUpdate>;

#[derive(Default)]
struct Table {
    rows: BTreeMap<Prefix, (PeerId, IpAddr, Arc<AttrSet>)>,
    markers: Vec<(Afi, Safi)>,
}

impl Table {
    fn read(&mut self, rx: &mut Output, held: bool) {
        while let Ok(batch) = rx.try_recv() {
            self.apply(batch, held);
        }
    }

    fn apply(&mut self, batch: OutboundRouteUpdate, held: bool) {
        for &(prefix, path) in batch.unicast_withdrawals() {
            assert_eq!(path, 0);
            assert!(!held || matches!(prefix, Prefix::V4(_)));
            self.rows.remove(&prefix);
        }
        for (i, row) in batch.announce.iter().enumerate() {
            if !batch.announces(i) {
                continue;
            }
            assert!(!held || matches!(row.prefix, Prefix::V4(_)));
            assert_eq!(row.path_id, 0);
            self.rows
                .insert(row.prefix, (row.peer, row.next_hop, row.attributes.clone()));
        }
        assert!(!held || !batch.end_of_rib.contains(&V6));
        self.markers.extend(batch.end_of_rib);
    }
}

fn join(m: &mut RibManager, peer: Ipv4Addr, tag: Option<u32>) -> Output {
    m.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: peer_v4(peer),
        session_id: 1,
        encoder: ReusableExactExportEncoder::new(u64::from(u32::from(peer)), 1),
    });
    let (mut up, rx) = client_up(peer, &[V4, V6]);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = tag.map(community_chain);
    m.handle_update(up);
    rx
}

fn client(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 10 + n)
}

fn setup(clients: u8, rows: u32) -> (RibManager, mpsc::Sender<RibUpdate>, Vec<Output>) {
    let (tx, rx) = mpsc::channel(64);
    let mut m = manager(rx);
    for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(msg);
    }
    let outputs = (0..clients)
        .map(|i| join(&mut m, client(i), None))
        .collect();
    m.handle_update(update(SOURCE, v4_rows(rows)));
    drain_route_chunks(&mut m);
    m.handle_update(update(V6_WAITER, v6_rows(7)));
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    assert!(!m.selection_convergence_held(V4) && m.selection_deferred(V6));
    m.flush_poll_budget = Duration::ZERO;
    (m, tx, outputs)
}

fn replacements(clients: u8, tag: u32) -> Vec<PeerExportPolicyReplacement> {
    (0..clients)
        .map(|i| PeerExportPolicyReplacement {
            peer: peer_v4(client(i)),
            export_policy: Some(community_chain(tag)),
            original_registration: None,
        })
        .collect()
}

fn policy(
    tx: &mpsc::Sender<RibUpdate>,
    clients: u8,
    tag: u32,
) -> oneshot::Receiver<Result<ExportPolicyCohortOutcome, String>> {
    let (reply, rx) = oneshot::channel();
    tx.try_send(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: replacements(clients, tag),
        reply,
    })
    .unwrap();
    rx
}

fn inventory() -> usize {
    slice_timing::checkpoints()
        .get("shared_inventory")
        .copied()
        .unwrap_or(0)
}

fn step(actor: std::pin::Pin<&mut impl Future<Output = RibManager>>) {
    assert!(
        actor
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

fn down(peer: Ipv4Addr) -> RibUpdate {
    RibUpdate::PeerDown {
        peer: peer_v4(peer),
        session_id: 1,
    }
}

#[derive(Clone, Copy, Debug)]
enum Event {
    End,
    Deadline,
    Leave,
    ChangeAgain,
}

// Cross only the selection deadline mid-job. Advancing two minutes inside
// a policy move would also expire its much shorter pre-commit budget.
async fn approach_deadline(m: &RibManager, event: Event) {
    if matches!(event, Event::Deadline) {
        let remaining = m.next_selection_deferral_deadline().unwrap() - tokio::time::Instant::now();
        tokio::time::advance(remaining.checked_sub(Duration::from_millis(1)).unwrap()).await;
    }
}

// Rebuild independently, with no hold, group move or recovery state.
fn fresh(rows: u32, tag: Option<u32>, v6: bool) -> Table {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    for (peer, family, routes) in [
        (SOURCE, V4, v4_rows(rows)),
        (V6_WAITER, V6, v6_rows(if v6 { 7 } else { 0 })),
    ] {
        for msg in receive_only_waiter(peer_v4(peer), 1, &[family]) {
            m.handle_update(msg);
        }
        m.handle_update(update(peer, routes));
        drain_route_chunks(&mut m);
    }
    let mut rx = join(&mut m, client(200), tag);
    let mut table = Table::default();
    table.read(&mut rx, false);
    assert_eq!(table.rows.len(), rows as usize + if v6 { 7 } else { 0 });
    table
}

const CLIENTS: u8 = 8;
const ROWS: u32 = 2_048;

async fn finish(
    event: Event,
    tx: mpsc::Sender<RibUpdate>,
    mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>,
    outputs: &mut [Output],
    tables: &mut [Table],
    rows: u32,
    tag: Option<u32>,
) {
    let mut next = None;
    match event {
        Event::Deadline => tokio::time::advance(Duration::from_millis(1)).await,
        Event::Leave => tx.try_send(down(V6_WAITER)).unwrap(),
        Event::End | Event::ChangeAgain => {
            if matches!(event, Event::ChangeAgain) {
                next = Some(policy(&tx, CLIENTS, TAG + 1));
            }
            tx.try_send(end_of_rib(V6_WAITER, V6)).unwrap();
        }
    }
    let want = fresh(
        rows,
        if next.is_some() { Some(TAG + 1) } else { tag },
        !matches!(event, Event::Leave),
    );
    for _ in 0..100_000 {
        step(actor.as_mut());
        for (table, rx) in tables.iter_mut().zip(&mut *outputs) {
            table.read(rx, false);
        }
        if let Some(reply) = &mut next
            && let Ok(outcome) = reply.try_recv()
        {
            assert!(matches!(
                outcome.unwrap(),
                ExportPolicyCohortOutcome::Committed
            ));
            next = None;
        }
        // The timer can release the family before a reload commits.
        let done = |t: &Table| t.markers.contains(&V6) && t.rows == want.rows;
        if next.is_none() && tables.iter().all(done) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(next.is_none());
    for (i, table) in tables.iter().enumerate() {
        assert_eq!(table.markers, [V4, V6], "{event:?} client {i}");
        assert!(
            table.rows == want.rows,
            "{event:?} client {i}: {} vs {} rows",
            table.rows.len(),
            want.rows.len()
        );
    }
}

fn initial(outputs: &mut [Output]) -> Vec<Table> {
    outputs
        .iter_mut()
        .map(|rx| {
            let mut t = Table::default();
            t.read(rx, true);
            assert_eq!(t.markers, [V4]);
            t
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn policy_change_keeps_the_other_table_behind_its_marker_gate() {
    for event in [
        Event::End,
        Event::Deadline,
        Event::Leave,
        Event::ChangeAgain,
    ] {
        let (m, tx, mut outputs) = setup(CLIENTS, ROWS);
        approach_deadline(&m, event).await;
        let mut tables = initial(&mut outputs);
        let mut reply = policy(&tx, CLIENTS, TAG);
        let mut actor = std::pin::pin!(m.run_actor());
        // Destination staging also takes single-row strides. Wait
        // for the first visit to the subsequent inventory walk.
        let start = inventory();
        for _ in 0..100_000 {
            step(actor.as_mut());
            if inventory() > start {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!((1..ROWS as usize).contains(&(inventory() - start)));
        for (t, rx) in tables.iter_mut().zip(&mut outputs) {
            t.read(rx, true);
        }
        finish(
            event,
            tx,
            actor.as_mut(),
            &mut outputs,
            &mut tables,
            ROWS,
            Some(TAG),
        )
        .await;
        assert!(matches!(
            reply.try_recv().unwrap().unwrap(),
            ExportPolicyCohortOutcome::Committed
        ));
    }
}

// Exercise the record kept for writers already connected at hold activation.
fn recorded_clients() -> (RibManager, mpsc::Sender<RibUpdate>, Vec<Output>) {
    let (mut m, tx, outputs) = setup(CLIENTS, 32);
    m.retain_selection_group_admission(&[V6].into(), &crate::fast_hash::FastMap::default());
    for i in 0..CLIENTS {
        let peer = peer_v4(client(i));
        assert_eq!(m.initial_group_admitted(peer).unwrap().len(), 32);
        assert_eq!(m.initial_group_admitted_counts(peer).unwrap()[0], 32);
    }
    (m, tx, outputs)
}

async fn move_recorded_clients(
    mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>,
    tx: &mpsc::Sender<RibUpdate>,
    tag: u32,
) -> ExportPolicyCohortOutcome {
    let mut reply = policy(tx, CLIENTS, tag);
    for _ in 0..10_000 {
        step(actor.as_mut());
        if let Ok(result) = reply.try_recv() {
            return result.unwrap();
        }
        tokio::task::yield_now().await;
    }
    panic!("policy {tag} did not finish");
}

#[tokio::test(start_paused = true)]
async fn a_partial_live_record_requires_authoritative_apply() {
    use crate::manager::update_groups::admitted_recovery::Key;

    let (mut m, tx, mut outputs) = recorded_clients();
    let mut tables = initial(&mut outputs);
    // The writer lacks one live key. Both its exact proof and counts
    // describe that smaller table; the group still wants the missing row.
    let peer = peer_v4(client(0));
    let (prefix, _) = tables[0].rows.pop_first().unwrap();
    m.pending_group_admitted
        .apply_admitted(
            peer,
            std::iter::empty(),
            std::iter::once(Key::Unicast(prefix, 0)),
        )
        .unwrap();
    m.seed_initial_group_admitted_counts(peer);
    assert_eq!(m.initial_group_admitted_counts(peer).unwrap()[0], 31);
    let mut actor = std::pin::pin!(m.run_actor());
    let outcome = move_recorded_clients(actor.as_mut(), &tx, TAG).await;
    assert!(matches!(
        outcome,
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. }
    ));
    for (table, rx) in tables.iter_mut().zip(&mut outputs) {
        table.read(rx, true);
    }
}

#[tokio::test(start_paused = true)]
async fn two_attribute_moves_keep_the_live_record_until_release() {
    let (m, tx, mut outputs) = recorded_clients();
    let mut tables = initial(&mut outputs);
    let mut actor = std::pin::pin!(m.run_actor());
    for tag in [TAG, TAG + 1] {
        assert!(
            matches!(
                move_recorded_clients(actor.as_mut(), &tx, tag).await,
                ExportPolicyCohortOutcome::Committed
            ),
            "policy {tag} fell back"
        );
        let want = fresh(32, Some(tag), false);
        for (table, rx) in tables.iter_mut().zip(&mut outputs) {
            table.read(rx, true);
            assert_eq!(table.rows, want.rows);
        }
    }
    finish(
        Event::End,
        tx,
        actor.as_mut(),
        &mut outputs,
        &mut tables,
        32,
        Some(TAG + 1),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn authoritative_build_keeps_the_marker_behind_the_release() {
    for event in [
        Event::End,
        Event::Deadline,
        Event::Leave,
        Event::ChangeAgain,
    ] {
        let (mut m, tx, mut outputs) = setup(CLIENTS, ROWS);
        approach_deadline(&m, event).await;
        let mut tables = initial(&mut outputs);
        m.first_group_build_min_routes = 1;
        let (reply, mut response) = oneshot::channel();
        m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements(CLIENTS, TAG),
            reply,
        });
        assert!(m.accepted_reload_build());
        m.advance_first_group_build();
        assert!(m.accepted_reload_build());
        for (t, rx) in tables.iter_mut().zip(&mut outputs) {
            t.read(rx, true);
        }
        let mut actor = std::pin::pin!(m.run_actor());
        finish(
            event,
            tx,
            actor.as_mut(),
            &mut outputs,
            &mut tables,
            ROWS,
            Some(TAG),
        )
        .await;
        assert_eq!(response.try_recv().unwrap().unwrap(), [], "{event:?}");
    }
}

/// Take a policy change through its phases without the actor, with
/// `before_commit` in front of the last check. Gives the cause of a refusal.
fn move_directly(
    m: &mut RibManager,
    policy: &PolicyChain,
    before_commit: impl Fn(&mut RibManager),
) -> Option<PacedFallbackCause> {
    let mut replacements = replacements(CLIENTS, TAG);
    for replacement in &mut replacements {
        replacement.export_policy = Some(policy.clone());
    }
    m.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements,
        reply: oneshot::channel().0,
    });
    loop {
        let pending = m.pending_clean_policy_transition.take().unwrap();
        if pending.phase_name() == "validate" {
            before_commit(m);
        }
        match m.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                m.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Fallback(mut failed, cause) => {
                failed.discard_uncommitted_transition(m).unwrap();
                return Some(cause);
            }
            CleanPolicyTransitionAdvance::Committed(_) => return None,
        }
    }
}

/// The actor keeps input back until the commit, but the commit does not rely
/// on that. A route of the waiting family after the walk refuses the move.
#[test]
fn the_commit_checks_the_waiting_family_again() {
    let (mut m, _tx, mut outputs) = setup(CLIENTS, 32);
    let mut tables = initial(&mut outputs);
    let cause = move_directly(&mut m, &community_chain(TAG), |m| {
        m.handle_update(RibUpdate::InjectRoute {
            route: v6_blackhole(),
            reply: oneshot::channel().0,
        });
    });
    assert!(matches!(cause, Some(PacedFallbackCause::SelectionRelease)));
    let old = fresh(32, None, false);
    for (t, rx) in tables.iter_mut().zip(&mut outputs) {
        t.read(rx, false);
        t.rows.retain(|prefix, _| matches!(prefix, Prefix::V4(_)));
        assert_eq!((&t.rows, &t.markers[..]), (&old.rows, &[V4][..]));
    }
}

/// A shared move does not write to the records of sent routes, so one that
/// adds or removes routes leaves clients with such a record alone.
#[test]
fn a_move_that_denies_a_route_leaves_recorded_clients_alone() {
    let (mut m, _tx, mut outputs) = recorded_clients();
    let mut tables = initial(&mut outputs);
    let mut policy = community_chain(TAG).policies;
    let mut deny = policy[0].policy.entries[0].clone();
    deny.action = rustbgpd_policy::PolicyAction::Deny;
    deny.modifications = rustbgpd_policy::RouteModifications::default();
    deny.prefix = Some(v4_rows(1)[0].prefix);
    policy[0].policy.entries.insert(0, deny);
    let cause = move_directly(&mut m, &PolicyChain::from_named(policy), |_| ());
    for (i, (t, rx)) in tables.iter_mut().zip(&mut outputs).enumerate() {
        t.read(rx, true);
        let peer = peer_v4(client(u8::try_from(i).unwrap()));
        assert_eq!(m.initial_group_admitted(peer).unwrap().len(), t.rows.len());
    }
    assert!(matches!(cause, Some(PacedFallbackCause::IneligibleShape)));
}

#[tokio::test(start_paused = true)]
async fn an_exempt_route_keeps_policy_on_the_held_path() {
    let (mut m, tx, mut outputs) = setup(CLIENTS, ROWS);
    let mut tables = initial(&mut outputs);
    m.handle_update(RibUpdate::InjectRoute {
        route: v6_blackhole(),
        reply: oneshot::channel().0,
    });
    let metrics = m.metrics.clone();
    let mut reply = policy(&tx, CLIENTS, TAG);
    let mut actor = std::pin::pin!(m.run_actor());
    for _ in 0..100 {
        step(actor.as_mut());
        if let Ok(result) = reply.try_recv() {
            assert!(matches!(
                result.unwrap(),
                ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. }
            ));
            assert_paced_fallbacks_where(
                &metrics,
                |job| job == "clean_transition",
                &[("clean_transition", "selection_release", 1.0)],
            );
            for (t, rx) in tables.iter_mut().zip(&mut outputs) {
                t.read(rx, false);
                assert_eq!(t.markers, [V4]);
            }
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("no handback");
}

/// Move `clients` as the peer manager does: together where that is possible.
async fn reload(tx: mpsc::Sender<RibUpdate>, clients: u8, tag: u32) {
    let pending = match policy(&tx, clients, tag).await.unwrap().unwrap() {
        ExportPolicyCohortOutcome::Committed => return,
        ExportPolicyCohortOutcome::CommittedExcept { peers, .. } => peers,
        _ => (0..clients).map(|n| peer_v4(client(n))).collect(),
    };
    let left = |pending: Vec<PeerId>| {
        let mut left = replacements(clients, tag);
        left.retain(|replacement| pending.contains(&replacement.peer));
        left
    };
    let (reply, response) = oneshot::channel();
    tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: left(pending),
        reply,
    })
    .unwrap();
    let (mut pending, mut cost) = (response.await.unwrap().unwrap(), None);
    while !pending.is_empty() {
        let (reply, response) = oneshot::channel();
        tx.try_send(RibUpdate::ApplyPacedExportPolicies {
            replacements: left(pending),
            cost,
            reply,
        })
        .unwrap();
        let outcome = response.await.unwrap().unwrap();
        (pending, cost) = (outcome.pending, outcome.cost);
    }
}

/// A client joins beside the hold while input never stops, and a reload moves
/// everybody, either during its first table or after that. The catch-up turns
/// end the table, with no End-of-RIB for the held family. The reload ends
/// too, and the release completes every client.
#[tokio::test(start_paused = true)]
async fn a_joining_client_and_a_reload_end_beside_a_hold_under_steady_input() {
    const HOT: u32 = 512;
    const JOINER: usize = CLIENTS as usize;
    let page = crate::loc_rib::TEST_PAGE_ROWS.replace(128);
    let catch_ups = || {
        let work = slice_timing::group_work();
        work.get("initial_replay_catch_ups").copied().unwrap_or(0)
    };
    for during in [true, false] {
        let (mut m, tx, mut outputs) = setup(CLIENTS, ROWS);
        let mut tables = initial(&mut outputs);
        m.initial_member_replays.min_routes = Some(1);
        m.flush_poll_budget = Duration::from_millis(25);
        outputs.push(join(&mut m, client(CLIENTS), None));
        tables.push(Table::default());
        let before = catch_ups();
        let mut actor = std::pin::pin!(m.run_actor());
        let mut reload = std::pin::pin!(reload(tx.clone(), CLIENTS + 1, TAG));
        let (mut sent, mut polls) = (0, 0);
        let (mut asked, mut moved) = (false, false);
        while !moved || tables[JOINER].markers.is_empty() {
            polls += 1;
            assert!(polls < 5_000, "during={during} moved={moved}");
            while tx.capacity() > 32 {
                let first = sent % 2 * (HOT / 2);
                let mut rows = v4_rows(first + HOT / 2).split_off(first as usize);
                for row in &mut rows {
                    AttrSet::edit(&mut row.attributes, |attributes| {
                        attributes.push(rustbgpd_wire::PathAttribute::Med(1 + sent / 2 % 2));
                    });
                }
                tx.try_send(update(SOURCE, rows)).unwrap();
                sent += 1;
            }
            step(actor.as_mut());
            for (table, rx) in tables.iter_mut().zip(&mut outputs) {
                table.read(rx, true);
            }
            asked |=
                !tables[JOINER].markers.is_empty() || (during && !tables[JOINER].rows.is_empty());
            if asked && !moved {
                let mut cx = Context::from_waker(Waker::noop());
                moved = reload.as_mut().poll(&mut cx).is_ready();
            }
            tokio::task::yield_now().await;
        }
        assert!(during || catch_ups() > before);
        // The table as it was before.
        tx.send(update(SOURCE, v4_rows(ROWS))).await.unwrap();
        finish(
            Event::End,
            tx,
            actor.as_mut(),
            &mut outputs,
            &mut tables,
            ROWS,
            Some(TAG),
        )
        .await;
    }
    crate::loc_rib::TEST_PAGE_ROWS.set(page);
}

/// Count both the clean walk and the authoritative walk used on refusal.
#[tokio::test(start_paused = true)]
async fn policy_inventory_is_paged_beside_an_empty_hold() {
    let mut peaks = Vec::new();
    for clients in [8, 32] {
        for rows in [2_048, 4_096] {
            let (m, tx, mut outputs) = setup(clients, rows);
            for rx in &mut outputs {
                while rx.try_recv().is_ok() {}
            }
            let mut response = policy(&tx, clients, TAG);
            let mut fallback = None;
            let mut actor = std::pin::pin!(m.run_actor());
            let mut peak = 0;
            let start = inventory();
            for _ in 0..100_000 {
                let before = inventory();
                step(actor.as_mut());
                peak = peak.max(inventory() - before);
                if let Some(rx) = &mut fallback {
                    let rx: &mut oneshot::Receiver<Result<Vec<PeerId>, crate::RibCommandError>> =
                        rx;
                    if let Ok(result) = rx.try_recv() {
                        assert_eq!(result.unwrap(), []);
                        break;
                    }
                } else if let Ok(result) = response.try_recv() {
                    match result.unwrap() {
                        ExportPolicyCohortOutcome::Committed => break,
                        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. } => {
                            let (reply, rx) = oneshot::channel();
                            tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                                replacements: replacements(clients, TAG),
                                reply,
                            })
                            .unwrap();
                            fallback = Some(rx);
                        }
                        other => panic!("unexpected handback: {other:?}"),
                    }
                }
                tokio::task::yield_now().await;
            }
            for rx in &mut outputs {
                let mut table = Table::default();
                table.read(rx, true);
                assert_eq!(table.rows.len(), rows as usize);
            }
            eprintln!(
                "clients={clients} rows={rows} fallback={} inventory={} peak={peak}",
                fallback.is_some(),
                inventory() - start
            );
            assert!(inventory() - start >= rows as usize);
            peaks.push((clients, rows, peak));
        }
    }
    eprintln!("policy inventory visits per poll: {peaks:?}");
    assert!(
        peaks
            .iter()
            .all(|&(_, _, n)| n <= crate::manager::POLICY_TRANSITION_ROUTE_SLICE)
    );
}
