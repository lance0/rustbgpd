//! Deterministic fixture for the shared-group outbound stream window.
//!
//! Members are real `PeerSession`s writing into the production bounded writer
//! queue; admission is observed through the frames held in that queue, never
//! through semaphore counts. The published stream is one progressive slice
//! plus one chunk, so a member that admits a slice is incomplete and keeps its
//! slot. Writer queues are roomy, so an admitted member is not
//! capacity-blocked by the fixture itself.

use super::*;
use crate::session::shared_group::{ProgressiveGroupEncode, StreamTerminal};
use tokio::sync::Semaphore;

/// Test window width: the narrowest width that still queues members.
const TEST_WINDOW: usize = 2;

/// Writer queue that holds more than one progressive slice, so an admitted
/// member is streaming rather than capacity-blocked.
const ROOMY_WRITER: usize = 4 * super::shared_group::PROGRESSIVE_SLICE_ROUTES;

/// A source outside the published inventory, so nothing is filtered.
const EXCLUDED_SOURCE: Ipv4Addr = Ipv4Addr::new(10, 43, 0, 254);

/// One progressive slice plus one chunk: the first advance admits one slice
/// and leaves the member incomplete with work still published.
fn window_stream_len() -> usize {
    super::shared_group::PROGRESSIVE_SLICE_ROUTES + 1
}

fn window_routes(count: usize) -> Vec<Route> {
    (0..count)
        .map(|index| {
            let index = u32::try_from(index).unwrap();
            make_sourced_route(
                Ipv4Addr::from(0x0A40_0001 + index),
                Ipv4Prefix::new(Ipv4Addr::from(0x0A50_0000 + index * 256), 24),
                64_601,
            )
        })
        .collect()
}

fn window_member(
    writer_capacity: usize,
    window: &Arc<Semaphore>,
) -> (PeerSession, mpsc::Receiver<Bytes>) {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.config.route_server_client = true;
    let (bulk, frames) = mpsc::channel(writer_capacity);
    session.writer_bulk_tx = Some(bulk);
    session.config.shared_stream_window = crate::SharedStreamWindow::for_test(Arc::clone(window));
    (session, frames)
}

fn encode_window_chunks(
    profile: &crate::session::export::SessionExportProfile,
    announce: &[Route],
) -> Vec<super::shared_group::SharedAnnounceChunk> {
    super::shared_group::encode_shared_unicast_slice(
        profile,
        &mut super::export::PreparedAttrCache::default(),
        announce,
        &vec![None; announce.len()],
        &[],
        &(0..announce.len()).collect::<Vec<_>>(),
    )
    .expect("fixture inventory must encode")
}

/// Publish a full stream of `announce` and install its cell without advancing
/// any member. Every route carries a distinct source, so the stream has one
/// chunk per route and a row count that stays far above what a single
/// envelope can admit in one slice.
fn publish_stream(
    session: &PeerSession,
    shared: &Arc<rustbgpd_rib::SharedGroupEncode>,
    announce: Arc<Vec<Route>>,
) -> Arc<Vec<Route>> {
    let profile = (*session.publish_export_profile()).clone();
    let template = shared_group_envelope(session, shared, EXCLUDED_SOURCE, &announce);
    let typed = Arc::new(ProgressiveGroupEncode::test_new(profile.clone(), &template));
    assert!(
        shared
            .cell
            .set(Arc::clone(&typed) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok()
    );
    let chunks = encode_window_chunks(&profile, &announce);
    assert_eq!(chunks.len(), announce.len());
    typed.test_publish(chunks);
    typed.test_finish(StreamTerminal::Complete);
    announce
}

/// Publish a full but long stream and install its cell without advancing any
/// member.
fn publish_window_stream(
    session: &PeerSession,
    shared: &Arc<rustbgpd_rib::SharedGroupEncode>,
) -> Arc<Vec<Route>> {
    publish_stream(
        session,
        shared,
        Arc::new(window_routes(window_stream_len())),
    )
}

fn window_envelope(
    session: &PeerSession,
    shared: &Arc<rustbgpd_rib::SharedGroupEncode>,
    announce: &Arc<Vec<Route>>,
) -> OutboundRouteUpdate {
    shared_group_envelope(session, shared, EXCLUDED_SOURCE, announce)
}

/// A one-slot window whose only permit another live streamer holds.
fn held_window() -> (Arc<Semaphore>, tokio::sync::OwnedSemaphorePermit) {
    let window = Arc::new(Semaphore::new(1));
    let held = Arc::clone(&window)
        .try_acquire_owned()
        .expect("the fixture owns a fresh window");
    (window, held)
}

/// An initial-replay page: a whole-table operation's envelope, so its
/// producer and consumers are latched.
fn latched(mut update: OutboundRouteUpdate) -> OutboundRouteUpdate {
    update.latch = Some(Arc::new(rustbgpd_rib::OperationLatch::new(Arc::default())));
    update
}

/// Install one envelope and run one cursor admission step. The step is the
/// only work a consumer does without a slot; a gated envelope stays pending.
async fn admit_envelope(member: &mut PeerSession, update: OutboundRouteUpdate) {
    member.handle_outbound_route_update(update).await;
    if member.pending_outbound.is_some() {
        member.advance_ready_pending_outbound().await;
    }
}

/// The single UPDATE in `frames` must carry exactly `prefix`.
fn assert_one_row_frame(frames: &mut mpsc::Receiver<Bytes>, prefix: Prefix) {
    let frame = frames.try_recv().expect("the one-row UPDATE was admitted");
    let message = parse_frame(&frame, false);
    assert_eq!(
        message
            .announced
            .iter()
            .map(|row| Prefix::V4(row.prefix))
            .collect::<Vec<_>>(),
        vec![prefix]
    );
}

/// One real member and the frames currently held in its bounded writer queue.
struct WindowMember {
    session: PeerSession,
    frames: mpsc::Receiver<Bytes>,
    /// Frames freed from the queue by previous drains.
    drained: usize,
}

impl WindowMember {
    fn room(&self) -> usize {
        self.session
            .writer_bulk_tx
            .as_ref()
            .map_or(0, mpsc::Sender::capacity)
    }

    /// Whether a shared announce cursor remains to advance.
    fn shared_cursor(&self) -> bool {
        self.session
            .pending_outbound
            .as_ref()
            .is_some_and(|pending| pending.shared.is_some())
    }

    /// Frames admitted so far: still queued plus previously drained.
    fn delivered(&self) -> usize {
        self.drained + self.frames.len()
    }

    /// Free the writer queue so the cursor can admit its next batch.
    fn drain_frames(&mut self) {
        let queued = self.frames.len();
        while self.frames.try_recv().is_ok() {}
        self.drained += queued;
    }

    /// A member is streaming while it owns an incomplete stream, has admitted
    /// work, and can make progress; a capacity-blocked member has released its
    /// slot.
    fn streaming(&self) -> bool {
        self.shared_cursor() && self.delivered() > 0 && self.room() > 0
    }
}

/// A cohort of real members sharing one published stream and one window.
struct WindowCohort {
    shared: Arc<rustbgpd_rib::SharedGroupEncode>,
    announce: Arc<Vec<Route>>,
    members: Vec<WindowMember>,
}

impl WindowCohort {
    /// Members start with empty writer queues; nothing has advanced yet.
    fn new(width: usize, writer_capacities: &[usize]) -> Self {
        let window = Arc::new(Semaphore::new(width));
        let mut members = Vec::with_capacity(writer_capacities.len());
        for &capacity in writer_capacities {
            let (session, frames) = window_member(capacity, &window);
            members.push(WindowMember {
                session,
                frames,
                drained: 0,
            });
        }
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let announce = publish_window_stream(&members[0].session, &shared);
        Self {
            shared,
            announce,
            members,
        }
    }

    /// Install one envelope and run its first admission step.
    async fn feed(&mut self, index: usize) {
        let update = window_envelope(&self.members[index].session, &self.shared, &self.announce);
        self.members[index]
            .session
            .handle_outbound_route_update(update)
            .await;
    }

    async fn feed_all(&mut self) {
        for index in 0..self.members.len() {
            self.feed(index).await;
        }
    }

    /// One poll-driven admission step for a live cursor.
    async fn step_member(&mut self, index: usize) {
        if self.members[index].shared_cursor() {
            let _ = self.members[index]
                .session
                .advance_ready_pending_outbound()
                .await;
        }
    }

    async fn step_all(&mut self) {
        for index in 0..self.members.len() {
            self.step_member(index).await;
        }
    }

    /// Distinct members that have delivered at least one shared frame.
    fn admitted(&self) -> usize {
        self.members
            .iter()
            .filter(|member| member.delivered() > 0)
            .count()
    }

    /// Members holding an incomplete stream they can still advance.
    fn streaming(&self) -> usize {
        self.members
            .iter()
            .filter(|member| member.streaming())
            .count()
    }
}

#[tokio::test]
async fn eight_members_share_one_stream_window() {
    assert_stream_window(8).await;
}

#[tokio::test]
async fn thirty_two_members_share_one_stream_window() {
    assert_stream_window(32).await;
}

async fn assert_stream_window(member_count: usize) {
    let capacities = vec![ROOMY_WRITER; member_count];
    let mut cohort = WindowCohort::new(TEST_WINDOW, &capacities);
    for member in &cohort.members {
        assert!(!member.shared_cursor());
        assert_eq!(member.room(), ROOMY_WRITER);
    }

    cohort.feed_all().await;

    assert_eq!(
        cohort.admitted(),
        TEST_WINDOW,
        "members={member_count}: exactly the window admits before any completes"
    );
    for member in &cohort.members {
        if member.delivered() == 0 {
            assert!(
                member.shared_cursor() && member.room() == ROOMY_WRITER,
                "a member denied the window waits without being capacity-blocked"
            );
        } else {
            assert_eq!(
                member.frames.len(),
                super::shared_group::PROGRESSIVE_SLICE_ROUTES,
                "an admitted member delivers one full slice and stays incomplete"
            );
            assert!(member.room() > 0, "an admitted member is streaming");
        }
    }

    let mut rounds = 0;
    while cohort.members.iter().any(WindowMember::shared_cursor) {
        cohort.step_all().await;
        assert!(
            cohort.streaming() <= TEST_WINDOW,
            "members={member_count}, round {rounds}: the window bounds live streamers"
        );
        rounds += 1;
        assert!(
            rounds < 4 * member_count + 8,
            "members={member_count}: progress must not stall"
        );
    }

    for member in &cohort.members {
        assert_eq!(
            member.delivered(),
            window_stream_len(),
            "members={member_count}: every member delivers the whole stream"
        );
    }
}

/// The producer of a different cell cannot admit its own copy outside the
/// fleet window. Publication cannot wait for its own admission either.
///
/// The stream is table-sized on purpose: a small envelope may skip the
/// window, so only a stream that outlives one slice proves the producer's
/// publication and its own admission stay independent.
#[tokio::test]
async fn elected_member_publishes_without_a_free_stream_slot() {
    let window = Arc::new(Semaphore::new(1));
    let held = Arc::clone(&window).try_acquire_owned().unwrap();
    let (mut member, mut frames) = window_member(ROOMY_WRITER, &window);
    let cell = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = Arc::new(window_routes(window_stream_len()));
    let update = shared_group_envelope(&member, &cell, EXCLUDED_SOURCE, &routes);
    tokio::select! {
        biased;
        () = member.handle_outbound_route_update(update) => {}
        () = std::future::ready(()) => panic!("publication waited for the member's slot"),
    }
    let published = cell
        .cell
        .get()
        .unwrap()
        .downcast_ref::<ProgressiveGroupEncode>()
        .unwrap();
    assert_eq!(
        published.test_snapshot(),
        (window_stream_len(), Some(StreamTerminal::Complete))
    );
    assert_eq!(frames.len(), 0, "election is not a consumer permit");
    drop(held);
    let mut delivered = Vec::new();
    let mut rounds = 0;
    while member
        .pending_outbound
        .as_ref()
        .is_some_and(|pending| pending.shared.is_some())
    {
        member.advance_ready_pending_outbound().await;
        while let Ok(frame) = frames.try_recv() {
            let message = parse_frame(&frame, false);
            delivered.extend(message.announced.iter().map(|row| Prefix::V4(row.prefix)));
        }
        rounds += 1;
        assert!(rounds < 4, "the released stream must complete");
    }
    delivered.sort_unstable();
    assert_eq!(
        delivered,
        routes.iter().map(|route| route.prefix).collect::<Vec<_>>()
    );
}

/// While every fleet slot is held, an elected producer delivers its own copy
/// of a one-row steady-state envelope. Such an envelope cannot sustain a
/// stream, so it must not park behind the fleet FIFO.
///
/// Pinned at publication: a consumer cursor could admit the copy later, which
/// would not prove the elected path.
#[tokio::test]
async fn elected_member_admits_a_one_row_envelope_without_a_free_stream_slot() {
    let (window, _held) = held_window();
    let (mut member, mut frames) = window_member(ROOMY_WRITER, &window);
    let cell = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = Arc::new(window_routes(1));
    let update = shared_group_envelope(&member, &cell, EXCLUDED_SOURCE, &routes);
    let (encode, next) = member
        .prepare_shared_group(&update)
        .await
        .expect("the empty cell elects this member");
    assert_eq!(next, 1, "the elected producer sends its own one-row copy");
    assert_eq!(encode.test_snapshot(), (1, Some(StreamTerminal::Complete)));
    assert_eq!(
        window.available_permits(),
        0,
        "no fleet slot was granted to the elected copy"
    );
    assert_one_row_frame(&mut frames, routes[0].prefix);
}

/// While every fleet slot is held, a follower delivers its own copy of a
/// one-row steady-state envelope. The follower path owns the fleet FIFO for
/// real streams; a small envelope must not enter it.
#[tokio::test]
async fn follower_admits_a_one_row_envelope_without_a_free_stream_slot() {
    let (window, _held) = held_window();
    let (mut member, mut frames) = window_member(ROOMY_WRITER, &window);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let announce = publish_stream(&member, &shared, Arc::new(window_routes(1)));
    let update = window_envelope(&member, &shared, &announce);
    admit_envelope(&mut member, update).await;
    assert_eq!(
        window.available_permits(),
        0,
        "no fleet slot was granted to the one-row copy"
    );
    assert_one_row_frame(&mut frames, announce[0].prefix);
}

/// The small-envelope exemption must not widen the window: a matched
/// steady-state stream that outlives one slice still waits for a free slot,
/// and takes its first slice only after one returns.
#[tokio::test]
async fn follower_holds_a_large_stream_while_the_window_is_exhausted() {
    let (window, held) = held_window();
    let (mut member, frames) = window_member(ROOMY_WRITER, &window);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let announce = publish_stream(
        &member,
        &shared,
        Arc::new(window_routes(window_stream_len())),
    );
    let update = window_envelope(&member, &shared, &announce);
    member.handle_outbound_route_update(update).await;
    assert_eq!(
        frames.len(),
        0,
        "a stream that outlives a slice still waits for the fleet window"
    );
    assert!(member.pending_outbound.is_some());
    drop(held);
    assert!(member.advance_ready_pending_outbound().await);
    assert_eq!(
        frames.len(),
        super::shared_group::PROGRESSIVE_SLICE_ROUTES,
        "the released stream admits one bounded slice"
    );
}

/// A latched one-row envelope is an initial-replay page, not steady state.
/// Pinned at publication: the elected producer sends nothing and returns no
/// own-copy progress while every slot is held, even though it encodes and
/// publishes the whole page for followers.
#[tokio::test]
async fn elected_member_gates_a_latched_one_row_envelope_behind_the_window() {
    let (window, _held) = held_window();
    let (mut member, frames) = window_member(ROOMY_WRITER, &window);
    let cell = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = Arc::new(window_routes(1));
    let update = latched(shared_group_envelope(
        &member,
        &cell,
        EXCLUDED_SOURCE,
        &routes,
    ));
    let (encode, next) = member
        .prepare_shared_group(&update)
        .await
        .expect("the empty cell elects this member");
    assert_eq!(
        next, 0,
        "a latched page cannot take its own copy past the window"
    );
    assert_eq!(
        encode.test_snapshot(),
        (1, Some(StreamTerminal::Complete)),
        "the page is still published for followers"
    );
    assert!(
        frames.is_empty(),
        "the elected producer admits nothing while every slot is held"
    );
}

/// The follower role gates a latched one-row envelope the same way: the
/// small-envelope exemption is for unlatched steady state only.
#[tokio::test]
async fn follower_gates_a_latched_one_row_envelope_behind_the_window() {
    let (window, held) = held_window();
    let (mut member, mut frames) = window_member(ROOMY_WRITER, &window);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let announce = publish_stream(&member, &shared, Arc::new(window_routes(1)));
    let update = latched(window_envelope(&member, &shared, &announce));
    admit_envelope(&mut member, update).await;
    assert!(
        frames.is_empty(),
        "a latched initial-replay page still waits for the fleet window"
    );
    assert!(
        member.pending_outbound.is_some(),
        "the latched page is gated, not discarded"
    );
    drop(held);
    member.advance_ready_pending_outbound().await;
    assert_one_row_frame(&mut frames, announce[0].prefix);
}

/// A small follower whose stream is not published yet waits for publication
/// without taking or releasing a slot and without becoming ready, then
/// admits the one-row stream once it exists.
#[tokio::test]
async fn unpublished_small_follower_waits_for_publication_without_a_slot() {
    let window = Arc::new(Semaphore::new(1));
    let held = Arc::clone(&window).try_acquire_owned().unwrap();
    let (mut member, frames) = window_member(ROOMY_WRITER, &window);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let announce = Arc::new(window_routes(1));
    let profile = (*member.publish_export_profile()).clone();
    let update = shared_group_envelope(&member, &shared, EXCLUDED_SOURCE, &announce);
    let typed = Arc::new(ProgressiveGroupEncode::test_new(profile.clone(), &update));
    assert!(
        shared
            .cell
            .set(Arc::clone(&typed) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok()
    );
    member.handle_outbound_route_update(update).await;
    assert!(member.pending_outbound.is_some());
    assert_eq!(frames.len(), 0, "nothing is published yet");
    assert!(
        !member.advance_ready_pending_outbound().await,
        "an unpublished follower is not ready and must not spin"
    );
    assert_eq!(
        window.available_permits(),
        0,
        "it takes no slot before publication"
    );
    let chunks = encode_window_chunks(&profile, &announce);
    assert_eq!(chunks.len(), 1);
    typed.test_publish(chunks);
    typed.test_finish(StreamTerminal::Complete);
    assert!(member.advance_ready_pending_outbound().await);
    assert_eq!(
        frames.len(),
        1,
        "a published one-row stream is admitted without the window"
    );
    drop(held);
}

/// A slow writer releases its slot: with a one-slot window, a member blocked
/// on a full writer queue must not keep others from finishing, and it
/// re-acquires once its queue drains.
#[tokio::test]
async fn shared_group_window_slow_writer_releases_its_slot() {
    const SLOW_WRITER: usize = 64;
    let mut cohort = WindowCohort::new(1, &[SLOW_WRITER, ROOMY_WRITER, ROOMY_WRITER]);

    // The slow member fills its small queue and is capacity-blocked while
    // still incomplete. Its frames stay queued while the cohort progresses.
    cohort.feed(0).await;
    assert_eq!(cohort.members[0].frames.len(), SLOW_WRITER);
    assert_eq!(cohort.members[0].room(), 0);
    assert!(cohort.members[0].shared_cursor());

    // A second member takes the released slot and is not capacity-blocked.
    cohort.feed(1).await;
    assert_eq!(
        cohort.members[1].frames.len(),
        super::shared_group::PROGRESSIVE_SLICE_ROUTES
    );
    assert!(cohort.members[1].room() > 0);

    // The third member cannot start while the second holds the only slot.
    cohort.feed(2).await;
    assert_eq!(
        cohort.members[2].delivered(),
        0,
        "a blocked writer must not widen the window"
    );
    assert!(cohort.members[2].shared_cursor());
    assert_eq!(cohort.streaming(), 1);

    // The live member finishes with room for its last chunk and hands its
    // slot on.
    cohort.step_member(1).await;
    assert!(!cohort.members[1].shared_cursor());
    assert_eq!(cohort.members[1].delivered(), window_stream_len());

    cohort.step_member(2).await;
    assert_eq!(
        cohort.members[2].frames.len(),
        super::shared_group::PROGRESSIVE_SLICE_ROUTES,
        "the next member starts only after the slot is free"
    );
    assert_eq!(cohort.streaming(), 1);

    // Draining the slow member while the only slot is still held re-queues
    // its cursor but admits nothing: it re-acquires only when a slot returns.
    cohort.members[0].drain_frames();
    cohort.step_member(0).await;
    assert!(
        cohort.members[0].frames.is_empty(),
        "a stalled writer must not resume under a private permit"
    );
    assert_eq!(cohort.members[0].delivered(), SLOW_WRITER);
    assert!(cohort.members[0].shared_cursor());

    // Finish the second healthy member before the slow queue is drained.
    cohort.step_member(2).await;
    assert!(!cohort.members[2].shared_cursor());
    assert_eq!(cohort.members[2].delivered(), window_stream_len());

    // The slow member is still parked where it blocked.
    assert_eq!(cohort.members[0].delivered(), SLOW_WRITER);

    // Draining its queue lets it re-acquire; it never joins a second streamer.
    let mut rounds = 0;
    while cohort.members[0].shared_cursor() {
        cohort.members[0].drain_frames();
        cohort.step_member(0).await;
        assert!(cohort.streaming() <= 1);
        rounds += 1;
        assert!(rounds < window_stream_len());
    }
    cohort.members[0].drain_frames();
    assert_eq!(cohort.members[0].delivered(), window_stream_len());
}

/// A member that released its slot on a writer stall rejoins the back of the
/// fleet queue. When the holder frees the only slot, the member that queued
/// first is admitted even if the later waiter is polled first; a non-FIFO
/// window lets the later waiter steal the slot.
#[tokio::test]
async fn stalled_members_rejoin_the_stream_queue_in_fifo_order() {
    const SLOW_WRITER: usize = 64;
    let mut cohort = WindowCohort::new(1, &[SLOW_WRITER, SLOW_WRITER, ROOMY_WRITER]);

    // Both small writers fill and release the only slot while incomplete.
    cohort.feed(0).await;
    assert_eq!(cohort.members[0].frames.len(), SLOW_WRITER);
    assert_eq!(cohort.members[0].room(), 0);
    assert!(cohort.members[0].shared_cursor());
    cohort.feed(1).await;
    assert_eq!(cohort.members[1].frames.len(), SLOW_WRITER);
    assert_eq!(cohort.members[1].room(), 0);
    assert!(cohort.members[1].shared_cursor());

    // A live member takes the released slot and holds it.
    cohort.feed(2).await;
    assert_eq!(
        cohort.members[2].frames.len(),
        super::shared_group::PROGRESSIVE_SLICE_ROUTES
    );
    assert!(cohort.members[2].room() > 0);

    // Draining them lets both rejoin the queue in feed order: member 0 first,
    // member 1 behind it. Neither admits anything while the slot is held.
    cohort.members[0].drain_frames();
    cohort.step_member(0).await;
    assert_eq!(cohort.members[0].delivered(), SLOW_WRITER);
    assert!(cohort.members[0].frames.is_empty());
    cohort.members[1].drain_frames();
    cohort.step_member(1).await;
    assert_eq!(cohort.members[1].delivered(), SLOW_WRITER);
    assert!(cohort.members[1].frames.is_empty());

    // The holder completes and frees the only slot. Polling the later waiter
    // first must not let it overtake the earlier one.
    cohort.step_member(2).await;
    assert!(!cohort.members[2].shared_cursor());
    cohort.step_member(1).await;
    assert_eq!(
        cohort.members[1].delivered(),
        SLOW_WRITER,
        "a later waiter must not overtake an earlier one"
    );
    assert!(
        cohort.members[1].frames.is_empty(),
        "the later waiter admits nothing before the earlier one"
    );
    cohort.step_member(0).await;
    assert!(
        cohort.members[0].delivered() > SLOW_WRITER,
        "the earlier waiter is admitted when the slot frees"
    );
}

#[tokio::test(start_paused = true)]
async fn byte_blocked_member_releases_slot_and_leaves_writer_deadline_on_progress() {
    let mut cohort = WindowCohort::new(1, &[ROOMY_WRITER, ROOMY_WRITER]);
    let (done, watermark) = tokio::sync::watch::channel(0);
    let budget = crate::session::writer::WRITER_BYTE_BUDGET;
    // Model the previous envelope's admitted but not completed writes.
    let slow = &mut cohort.members[0].session;
    slow.config.peer.send_hold_time = 0;
    slow.writer_bulk_admitted = budget;
    slow.writer_completed = Some(watermark);
    cohort.feed_all().await;
    assert!(cohort.members[0].frames.is_empty());
    assert!(cohort.members[0].session.outbound_admission_timer.is_some());
    assert_eq!(cohort.members[1].frames.len(), window_stream_len() - 1);

    done.send_replace(budget);
    cohort.step_member(0).await;
    assert!(cohort.members[0].session.outbound_admission_timer.is_none());
    assert!(cohort.members[0].frames.is_empty());
    cohort.step_member(1).await;
    assert_eq!(cohort.members[1].delivered(), window_stream_len());
    cohort.step_member(0).await;
    assert!(!cohort.members[0].frames.is_empty());
}
