//! Count accepted predecessors separately from work still held by transport.
//! The actor is never spawned: each poll has a matching Loc-RIB event sample
//! and a read of the witness session's output before the next poll.
use super::*;
use receiver::Witness;
use rustbgpd_rib::ingest_budget::FLEET_FREE_ENVELOPES;
use rustbgpd_rib::{RibManager, RouteEventType};
use sources::{Sources, prefix};
use std::collections::BTreeSet;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;
use tokio::sync::broadcast;

mod receiver;
mod sources;

const BUSY: u8 = 8;
const FLEET: usize = 64;

// Registration is setup, not traffic. Use the session's own epoch, outbound
// channel and primary sender, then wait for its initial IPv4 unicast EoR.
fn register_session(session: &mut PeerSession) {
    let peer_up = RibUpdate::PeerUp {
        peer: session.rib_peer(),
        session_id: session.session_identity.id,
        supersedes: None,
        peer_asn: session.config.peer.remote_asn,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: session.outbound_tx.clone(),
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
        is_ebgp: true,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        add_path_send_max: 0,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    };
    assert!(
        session.send_to_rib(peer_up).is_ok(),
        "the RIB channel closed during registration"
    );
}

async fn poll_once(actor: Pin<&mut impl Future<Output = ()>>) {
    // Let the executor replenish this test task's own cooperative budget.
    // No other task can poll the RIB.
    tokio::task::yield_now().await;
    let mut actor = actor;
    assert!(
        poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
            .await
            .is_pending()
    );
}

// Read the existing best-path event stream rather than infer installation
// from sender admission or receipt of an outbound UPDATE.
fn next_install(events: &mut broadcast::Receiver<Arc<rustbgpd_rib::RouteEvent>>) -> Option<Prefix> {
    loop {
        match events.try_recv() {
            Ok(event) if event.event_type == RouteEventType::PolicyFiltered => {}
            Ok(event) => {
                assert_eq!(event.event_type, RouteEventType::Added);
                return Some(event.prefix);
            }
            Err(broadcast::error::TryRecvError::Empty) => return None,
            Err(err) => panic!("incomplete Loc-RIB event stream: {err}"),
        }
    }
}

async fn finish_registration(
    mut actor: Pin<&mut impl Future<Output = ()>>,
    sources: &mut Sources,
    witness: &mut Witness,
    tx: &mpsc::Sender<RibUpdate>,
) {
    sources.register();
    witness.register();
    for step in 0.. {
        assert!(step < 1024, "registrations did not finish");
        poll_once(actor.as_mut()).await;
        assert!(
            witness.drain().await.is_empty(),
            "unexpected setup announcement"
        );
        if sources.registrations_ready() && witness.ready() {
            break;
        }
    }
    assert_eq!(tx.capacity(), tx.max_capacity(), "setup left accepted work");
}

async fn run_cell(rows: u8) -> usize {
    run_probes(rows, 1).await
}

/// Measure with the quiet source sending `probes` one-row changes in all.
/// After the first, it sends the next while its previous change is still
/// unfinished and the fleet lacks a paid envelope's units, as a source
/// sending every 20 ms does while busy sources keep the fleet saturated.
async fn run_probes(rows: u8, probes: u8) -> usize {
    tokio::time::timeout(Duration::from_secs(30), measure(rows, probes))
        .await
        .expect("wire witness or session registration did not settle")
}

async fn measure(rows: u8, probes: u8) -> usize {
    // Channel capacity is deliberately not the admission bound in either cell.
    let (tx, rx) = mpsc::channel(4096);
    let (queries, query_rx) = mpsc::channel(8);
    let mut actor = Box::pin(RibManager::new(rx, query_rx, None, None, BgpMetrics::new()).run());
    let fleet = FleetIngest::with_rows(FLEET);
    let mut sources = Sources::new(&tx, &fleet);
    let mut witness = Witness::new(&tx).await;
    let (reply, subscription) = oneshot::channel();
    queries
        .try_send(RibUpdate::SubscribeRouteEvents { reply })
        .unwrap();
    let mut events = tokio::select! {
        result = subscription => result.unwrap(),
        () = &mut actor => panic!("RIB stopped during subscription"),
    };
    finish_registration(actor.as_mut(), &mut sources, &mut witness, &tx).await;
    let older = sources.offer(rows);
    let rank = tx.max_capacity() - tx.capacity();
    assert_eq!(rank, older.len());
    let older_by_source: Vec<_> = (1..=BUSY)
        .map(|source| {
            (0..rows)
                .filter(|&row| older.contains(&prefix(source, row)))
                .count()
        })
        .collect();
    assert!(
        older_by_source.iter().all(|&count| count > 0),
        "each busy source must have an admitted update"
    );
    let free_at_admission = fleet.available().unwrap();
    sources.offer_quiet(0);
    assert_eq!(
        tx.max_capacity() - tx.capacity(),
        rank + 1,
        "quiet change must actually enter the FIFO"
    );

    let quiet = prefix(BUSY + 1, 0);
    let expected: BTreeSet<_> = (1..=BUSY)
        .flat_map(|source| (0..rows).map(move |row| prefix(source, row)))
        .chain((0..probes).map(|row| prefix(BUSY + 1, row)))
        .collect();
    let (mut sent, mut overlapped) = (1, 0);
    let mut installed = BTreeSet::new();
    let mut older_applied = 0;
    let mut install_poll = None;
    let mut witness_poll = None;
    for poll in 1.. {
        assert!(poll < 4096, "sources did not drain; {installed:?}");
        if sent < probes
            && sources.quiet_unfinished() <= 1
            && fleet.available().unwrap() < FLEET_BYPASS_ROWS
        {
            overlapped += usize::from(sources.quiet_unfinished() > 0);
            sources.offer_quiet(sent);
            sent += 1;
        }
        poll_once(actor.as_mut()).await;
        for event in std::iter::from_fn(|| next_install(&mut events)) {
            assert!(expected.contains(&event) && installed.insert(event));
            if event == quiet {
                install_poll = Some(poll);
            } else if install_poll.is_none() && older.contains(&event) {
                older_applied += 1;
            }
        }
        if witness.drain().await.contains(&quiet) {
            assert!(install_poll.is_some());
            assert!(witness_poll.replace(poll).is_none());
        }
        sources.advance().await;
        if sources.settled() && installed == expected && witness.announced() == &expected {
            break;
        }
    }
    // Most later probes, not all: two can finish in one poll.
    let later = usize::from(sent) - 1;
    assert!(
        later == 0 || 2 * overlapped > later,
        "{overlapped} of {later} later probes were sent while the previous one was unfinished"
    );
    assert_eq!(
        sent, probes,
        "every probe was sent while the fleet was saturated"
    );
    assert_eq!(fleet.available(), Some(FLEET));
    let (install, wire) = (install_poll.unwrap(), witness_poll.unwrap());
    let changed = installed.len();
    eprintln!(
        "distinct_best_changes={changed} busy_sources={BUSY} offered_per_source={rows} rank={rank} older_by_source={older_by_source:?} older_applied={older_applied} install_poll={install} witness_poll={wire} free_fleet_units_at_admission={free_at_admission} probes={sent} overlapped={overlapped}"
    );
    rank
}

#[tokio::test]
async fn distinct_rows_reach_loc_rib_and_wire_and_return_their_credits() {
    for rows in [8, 32] {
        run_cell(rows).await;
    }
}

async fn assert_bounded_rank(rows: u8) {
    let rank = run_cell(rows).await;
    assert!(
        rank <= FLEET_FREE_ENVELOPES * usize::from(BUSY) + FLEET / FLEET_BYPASS_ROWS,
        "{rows} rows/source: quiet rank {rank} exceeds 8 sources x 2 free + 4 paid envelopes"
    );
}

#[tokio::test]
async fn quiet_rank_after_eight_rows_per_source() {
    assert_bounded_rank(8).await;
}

#[tokio::test]
async fn quiet_rank_after_thirty_two_rows_per_source() {
    assert_bounded_rank(32).await;
}

/// A one-row source whose previous change is still queued keeps a free
/// envelope while busy sources hold every fleet unit: its session is never
/// held, so it never stops reading its socket.
#[tokio::test]
async fn a_quiet_source_is_never_held_while_its_last_change_is_queued() {
    run_probes(32, 6).await;
}
