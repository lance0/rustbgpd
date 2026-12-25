//! A policy reload prepares its table while a restart hold is released.
use super::*;
use crate::update::{CohortPreparation, DestinationPreparation};

/// Rows of each family, more than a scan can keep as repairs.
const RELEASED: u16 = 4_200;
/// Rows selected before the hold. The release opens them without a change.
const EARLY: usize = 16;
const EARLY_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 4);
/// The commit compares one changed row per turn in test builds.
const TURNS: usize = 50_000;

fn load(m: &mut RibManager, peer: Ipv4Addr, family: (Afi, Safi), rows: Vec<Route>) {
    for msg in receive_only_waiter(peer_v4(peer), 1, &[family]) {
        m.handle_update(msg);
    }
    m.handle_update(update(peer, rows));
    drain_route_chunks(m);
}

fn load_v6(m: &mut RibManager) {
    let mut early = v6_rows(RELEASED);
    let late = early.split_off(EARLY);
    for row in &mut early {
        set_peer(row, peer_v4(EARLY_SOURCE));
    }
    load(m, EARLY_SOURCE, V6, early);
    load(m, V6_WAITER, V6, late);
}

fn without_a_hold() -> Table {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut rx = join(&mut m, client(200), Some(TAG));
    load(&mut m, SOURCE, V4, v4_rows(RELEASED.into()));
    load_v6(&mut m);
    let mut table = Table::default();
    table.read(&mut rx, false);
    assert_eq!(table.rows.len(), 2 * usize::from(RELEASED));
    table
}

/// `turns_first` is how long the reload prepares before the release begins,
/// or `None` when the release begins first.
fn reload_beside_a_release(clients: u8, turns_first: Option<usize>, expected: &Table) {
    let (tx, rx) = mpsc::channel(64);
    let mut m = manager(rx);
    load_v6(&mut m);
    let mut outputs: Vec<_> = (0..clients)
        .map(|i| join(&mut m, client(i), None))
        .collect();
    m.handle_update(update(SOURCE, v4_rows(RELEASED.into())));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    assert!(!m.selection_convergence_held(V4) && m.selection_deferred(V6));
    assert_eq!(m.loc_rib.len(), usize::from(RELEASED) + EARLY);

    let batch = std::num::NonZeroU64::MIN;
    let metrics = m.metrics.clone();
    let mut actor = std::pin::pin!(m.run_actor());
    let mut tables: Vec<_> = (0..clients).map(|_| Table::default()).collect();
    let mut turn = |tables: &mut [Table]| {
        step(actor.as_mut());
        for (table, rx) in tables.iter_mut().zip(&mut outputs) {
            table.read(rx, false);
        }
    };
    if turns_first.is_none() {
        tx.try_send(end_of_rib(V6_WAITER, V6)).unwrap();
    }
    let (reply, mut prepared) = oneshot::channel();
    tx.try_send(RibUpdate::PrepareExportPolicyDestination {
        preparation: Some(batch),
        peer: peer_v4(client(0)),
        export_policy: Some(community_chain(TAG)),
        reply,
    })
    .unwrap();
    let mut answer = None;
    for n in 0..TURNS {
        if turns_first == Some(n) {
            tx.try_send(end_of_rib(V6_WAITER, V6)).unwrap();
        }
        turn(&mut tables);
        answer = answer.or_else(|| prepared.try_recv().ok());
        if answer.is_some() && tables.iter().all(|table| table.markers == [V4, V6]) {
            break;
        }
    }
    assert_eq!(
        answer,
        Some(Ok(DestinationPreparation::Staged)),
        "{clients} clients, release after {turns_first:?} turns"
    );

    let (reply, mut committed) = oneshot::channel();
    tx.try_send(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch)),
        replacements: replacements(clients, TAG),
        reply,
    })
    .unwrap();
    let outcome = (0..TURNS).find_map(|_| {
        turn(&mut tables);
        committed.try_recv().ok()
    });
    assert_eq!(outcome, Some(Ok(ExportPolicyCohortOutcome::Committed)));
    assert_paced_fallbacks_where(&metrics, |job| job == "destination_prestage", &[]);
    for table in &tables {
        assert_eq!(table.markers, [V4, V6]);
        assert_eq!(table.rows.len(), expected.rows.len());
        assert!(table.rows == expected.rows, "a client has a wrong route");
    }
}

/// The release changes every table itself, one that no client uses yet
/// included. The scan that fills such a table must not also keep each
/// released route as a repair: it would run out of room and never end.
#[tokio::test(start_paused = true)]
async fn a_reload_beside_a_large_release_is_answered_with_a_full_table() {
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    let expected = without_a_hold();
    for turns_first in [None, Some(0), Some(4), Some(8), Some(1_000)] {
        reload_beside_a_release(8, turns_first, &expected);
    }
    for turns_first in [None, Some(4)] {
        reload_beside_a_release(32, turns_first, &expected);
    }
}
