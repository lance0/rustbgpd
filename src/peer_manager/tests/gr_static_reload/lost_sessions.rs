//! An Established session whose task crashes or is aborted cannot report its
//! own end. Its flap is counted when the task drops, so the manager publishes
//! the loss, once and before the next establishment.

use super::*;

use rustbgpd_api::peer_types::SessionLifecycleEventType::{
    Established, Lost, PeerDisabled, PeerRemoved,
};
use rustbgpd_transport::NeighborCounters;

/// Panics in the task that wakes it.
struct PanicOnWake;

impl std::task::Wake for PanicOnWake {
    fn wake(self: Arc<Self>) {
        panic!("injected session panic");
    }
}

struct AbortOnDrop(PeerHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort_for_transport_safety();
    }
}

async fn established() -> (Retained, TcpStream, NeighborCounters) {
    let (fixture, stream) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let counters = fixture.mgr.peers[&key(SOURCE)]
        .transport_config
        .neighbor_counters
        .clone();
    assert_eq!(counters.flaps(), 0);
    (fixture, stream, counters)
}

/// Panic the real primary's task: answering this state query wakes a waker
/// that panics. Handles its notices up to the crash.
async fn crash_primary(mgr: &mut PeerManager) {
    let (reply, mut answer) = oneshot::channel();
    let waker = std::task::Waker::from(Arc::new(PanicOnWake));
    let mut context = std::task::Context::from_waker(&waker);
    assert!(
        std::pin::Pin::new(&mut answer)
            .poll(&mut context)
            .is_pending()
    );
    let commands = mgr.peers[&key(SOURCE)].handle().commands_sender();
    commands
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notice = mgr.session_notify_rx.recv().await.unwrap();
            let crashed = matches!(notice, SessionNotification::TaskExited { .. });
            mgr.handle_session_notification(notice).await;
            if crashed {
                return;
            }
        }
    })
    .await
    .expect("the panicked task reports its exit");
}

/// The history holds exactly `expected`, in order, and one flap was counted
/// for each loss. Every loss is the primary's and names `cause`.
async fn assert_rows(
    mgr: &mut PeerManager,
    counters: &NeighborCounters,
    expected: &[SessionLifecycleEventType],
    cause: &str,
) {
    mgr.drain_ready_session_lifecycle_notifications();
    let kinds = BTreeSet::from([Established, Lost, PeerDisabled, PeerRemoved]);
    let rows = query_session_event_history(mgr, Some(SOURCE), kinds, 0).await;
    let types: Vec<_> = rows.iter().map(|row| row.event_type).collect();
    assert_eq!(types, expected, "{rows:?}");
    let lost: Vec<_> = rows.iter().filter(|row| row.event_type == Lost).collect();
    for row in &lost {
        assert!(row.reason.ends_with(cause), "{}", row.reason);
        assert_eq!(row.session_role.as_deref(), Some("primary"));
        assert_eq!(row.old_state, Some(SessionState::Established));
        assert_eq!(row.new_state, Some(SessionState::Idle));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while counters.flaps() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the ended task counts its flap");
    assert_eq!(counters.flaps(), lost.len() as u64);
}

/// A static neighbor's crashed session is replaced; the next one establishes.
#[tokio::test]
async fn a_crashed_session_reports_its_loss_before_the_next_establishment() {
    let (mut fixture, _old, counters) = established().await;
    crash_primary(&mut fixture.mgr).await;
    let _new = establish_source_with(&mut fixture.mgr, graceful_open(SOURCE_ASN)).await;
    assert_rows(
        &mut fixture.mgr,
        &counters,
        &[Established, Lost, Established],
        "; session task crashed",
    )
    .await;
    fixture.rib_task.abort();
}

/// A dynamic neighbor's crashed session is retired as if it fell to Idle.
#[tokio::test]
async fn a_crashed_dynamic_session_reports_its_loss() {
    let (mut fixture, _old, counters) = established().await;
    fixture.mgr.peers.get_mut(&key(SOURCE)).unwrap().is_dynamic = true;
    fixture.mgr.dynamic_peer_count = 1;
    crash_primary(&mut fixture.mgr).await;
    assert_rows(
        &mut fixture.mgr,
        &counters,
        &[Established, Lost, PeerRemoved],
        "; session task crashed",
    )
    .await;
    fixture.rib_task.abort();
}

/// A session that does not take its stop within the bounded shutdown is
/// aborted. The fixture puts a command lane nobody reads in front of it.
#[tokio::test]
async fn a_session_aborted_after_its_stop_timed_out_reports_its_loss() {
    let (mut fixture, _old, counters) = established().await;
    let peer = key(SOURCE);
    let session_id = fixture.mgr.peers[&peer].session_id();
    let (commands, unread) = mpsc::channel(8);
    let (installed, session) = oneshot::channel::<PeerHandle>();
    let task = tokio::spawn(async move {
        let _unread = unread;
        let _session = AbortOnDrop(session.await.unwrap());
        std::future::pending().await
    });
    let (session, _) = fixture
        .mgr
        .peers
        .replace_handle(&peer, PeerHandle::from_parts(commands, task), session_id)
        .unwrap();
    assert!(installed.send(session).is_ok());

    fixture.mgr.delete_peer(peer, false).await.unwrap();
    assert_rows(
        &mut fixture.mgr,
        &counters,
        &[Established, Lost, PeerRemoved],
        "; session task aborted before it reported its end",
    )
    .await;
    fixture.rib_task.abort();
}

/// A dampening capacity block aborts the source's session before it disables
/// the neighbor.
#[tokio::test]
async fn a_session_aborted_by_a_dampening_capacity_block_reports_its_loss() {
    use rustbgpd_rib::update::{PeerSourceContext, ReceivedRouteSource};

    let (mut fixture, _old, counters) = established().await;
    let admission = Box::pin(super::super::dampening_control::capacity_blocked_admission()).await;
    let (asn, reason) = admission.capacity_failure().unwrap();
    let session_id = fixture.mgr.peers[&key(SOURCE)].session_id();
    let managed = fixture.mgr.peers.get_mut(&key(SOURCE)).unwrap();
    managed.transport_config.dampening_admission = Some(admission.clone());
    let notice = rustbgpd_rib::dampening::DampeningCapacityNotice {
        source: ReceivedRouteSource {
            peer: fixture.source_peer,
            session_id,
            peer_asn: Some(asn),
            context: Some(Arc::new(PeerSourceContext {
                exact_export_families: Vec::new(),
                dampening_admission: Some(admission),
                peer_interface: None,
                accepted_dynamic_range: None,
                route_server_client: false,
            })),
        },
        reason,
    };
    assert!(matches!(
        fixture.mgr.disable_dampening_capacity(notice).await,
        rustbgpd_api::peer_types::OwnedDampeningControlOutcome::Applied
    ));
    assert_rows(
        &mut fixture.mgr,
        &counters,
        &[Established, Lost, PeerDisabled],
        "; session task aborted before it reported its end",
    )
    .await;
    fixture.rib_task.abort();
}

/// A failed key change aborts the primary in place: nothing replaces it yet.
#[tokio::test]
async fn a_session_aborted_in_place_reports_its_loss() {
    let (mut fixture, _old, counters) = established().await;
    fixture.mgr.peers[&key(SOURCE)]
        .handle()
        .abort_for_transport_safety();
    tokio::time::timeout(Duration::from_secs(5), async {
        while counters.flaps() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_rows(
        &mut fixture.mgr,
        &counters,
        &[Established, Lost],
        "; session task aborted before it reported its end",
    )
    .await;
    fixture.rib_task.abort();
}
