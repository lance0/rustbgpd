//! Explicit one-peer replay completion, with no retained route inventory.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rustbgpd_bmp::{BmpEvent, BmpPeerInfo, BmpReplay};
use rustbgpd_fsm::SessionState;
use rustbgpd_rib::{OutboundRouteUpdate, RibUpdate};
use rustbgpd_wire::{Afi, Message, Safi};
use tokio::sync::{oneshot, watch};

use super::PeerSession;
use crate::PeerCommandError;

/// Same bounded operation window as the daemon's RIB scheduling request.
const REPLAY_TIMEOUT: Duration = Duration::from_secs(5);

fn timed_out() -> PeerCommandError {
    PeerCommandError::TimedOut {
        operation: "replay_outbound",
        deadline: REPLAY_TIMEOUT,
    }
}

/// Cancel the failed `replay`, then name the collector consequence if BMP may
/// have cleared a view for it. The peer manager adds that text to a timeout,
/// so that its own deadline and this one read the same. Whatever ends a replay after its budget is spent is a timeout:
/// BMP and the RIB refuse an expired token as if it had been canceled.
fn cancel_and_explain(replay: &BmpReplay, error: PeerCommandError) -> PeerCommandError {
    let expired = replay.is_expired();
    let view_reset = replay.cancel_and_check_view_reset();
    if expired || matches!(error, PeerCommandError::TimedOut { .. }) {
        return timed_out();
    }
    if !view_reset {
        return error;
    }
    let message = format!(
        "{error}; the collector's view of this neighbor may be empty until a replay succeeds \
         or a new session starts; repeat the replay"
    );
    match error {
        PeerCommandError::ReplayUnavailable(_) => PeerCommandError::ReplayUnavailable(message),
        _ => PeerCommandError::CommandFailed(message),
    }
}

pub(super) enum Scheduling {
    Rib(oneshot::Receiver<Result<(), rustbgpd_rib::RibCommandError>>),
    Reset(tokio::sync::mpsc::Receiver<bool>),
}

impl Scheduling {
    async fn answer(&mut self) -> ReplayProgress {
        let result = match self {
            Self::Rib(admitted) => match admitted.await {
                Ok(Err(error)) => return ReplayProgress::RibRefused(error),
                Ok(Ok(())) => Ok(()),
                Err(_) => Err(PeerCommandError::ReplyDropped),
            },
            Self::Reset(reset) => match reset.recv().await {
                Some(true) => Ok(()),
                _ => Err(PeerCommandError::ReplayUnavailable(
                    "no eligible connected BMP collector survived the reset".into(),
                )),
            },
        };
        ReplayProgress::Scheduled(result)
    }
}

// The two empty UPDATE bodies our writer emits: classic IPv4 and unicast
// MP_UNREACH_NLRI. Replay terminals bypass the ordinary monitoring tap.
pub(super) fn ordinary_eor(pdu: &[u8]) -> bool {
    matches!(
        pdu.get(rustbgpd_wire::constants::HEADER_LEN..),
        Some([0, 0, 0, 0] | [0, 0, 0, 6, 0x80, 15, 3, 0, 1 | 2, 1])
    )
}

pub(super) struct PendingReplay {
    pub(super) replay: Arc<BmpReplay>,
    pub(super) target: Option<u64>,
    pub(super) deadline: tokio::time::Instant,
    pub(super) peer_info: BmpPeerInfo,
    pub(super) end_of_rib: Vec<Bytes>,
    pub(super) handed_off: bool,
    pub(super) scheduling: Option<Scheduling>,
    pub(super) mirrors: Vec<(tokio::sync::mpsc::OwnedPermit<BmpEvent>, BmpEvent)>,
    pub(super) reply: Option<oneshot::Sender<Result<(), PeerCommandError>>>,
}

impl PendingReplay {
    /// The terminal sets both fields together; only the writer reaching
    /// the fence clears the target while we still own the terminal.
    pub(super) fn terminal_written(&self) -> bool {
        self.target.is_none() && !self.end_of_rib.is_empty()
    }

    // Permits reserve capacity, not FIFO positions. Pre-reset copies follow
    // Reset; later live copies follow Complete. Cancellation releases either.
    fn release_mirrors(&mut self, include_eor: bool) {
        for (permit, event) in std::mem::take(&mut self.mirrors) {
            if !include_eor
                && matches!(&event, BmpEvent::RouteMonitoring { update_pdu, .. } if ordinary_eor(update_pdu))
            {
                continue;
            }
            permit.send(event);
        }
    }
}

impl Drop for PendingReplay {
    fn drop(&mut self) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(Err(cancel_and_explain(
                &self.replay,
                PeerCommandError::ReplayUnavailable("replay scheduling canceled".into()),
            )));
        }
        if !self.handed_off {
            self.replay.cancel();
        }
        self.release_mirrors(false);
    }
}

/// Only bulk bytes count toward this FIFO fence. Priority traffic cannot
/// certify a replay, and a failed/partial batch never advances the watermark.
pub(super) enum ReplayProgress {
    RibRefused(rustbgpd_rib::RibCommandError),
    Scheduled(Result<(), PeerCommandError>),
    Completed(bool),
}

pub(super) async fn poll_completion(
    pending: &mut Option<Box<PendingReplay>>,
    completed: &mut Option<watch::Receiver<u64>>,
) -> ReplayProgress {
    let Some(pending) = pending else {
        return std::future::pending().await;
    };
    if let Some(admitted) = pending.scheduling.as_mut() {
        let reply = pending
            .reply
            .as_mut()
            .expect("scheduling owns caller reply");
        // The manager may still be resetting the view when the writer
        // finishes. Wake the actor at the fence to resume BGP, not just
        // when the reset answers. The RIB answers before publishing.
        let reset = matches!(admitted, Scheduling::Reset(_));
        let answer = async {
            tokio::time::timeout_at(pending.deadline, async {
                tokio::select! {
                    result = admitted.answer() => result,
                    () = reply.closed() => ReplayProgress::Scheduled(Err(PeerCommandError::ReplayUnavailable("replay caller canceled before acknowledgement".into()))),
                }
            }).await.unwrap_or_else(|_| ReplayProgress::Scheduled(Err(timed_out())))
        };
        if reset
            && let Some(target) = pending.target
            && let Some(written) = completed
        {
            tokio::select! {
                result = answer => return result,
                result = written.wait_for(|&n| n >= target) => return ReplayProgress::Completed(result.is_ok()),
            }
        }
        return answer.await;
    }
    let Some(completed) = completed else {
        return ReplayProgress::Completed(false);
    };
    let wait = async {
        loop {
            if !pending.replay.is_valid() {
                return false;
            }
            if pending
                .target
                .is_some_and(|target| *completed.borrow_and_update() >= target)
            {
                return true;
            }
            if completed.changed().await.is_err() {
                return false;
            }
        }
    };
    ReplayProgress::Completed(
        tokio::time::timeout_at(pending.deadline, wait)
            .await
            .unwrap_or(false),
    )
}

impl PeerSession {
    pub(super) fn cancel_outbound_replay(&mut self) {
        // An unanswered submission may already have published replay rows.
        if matches!(
            self.pending_replay
                .as_ref()
                .and_then(|p| p.scheduling.as_ref()),
            Some(Scheduling::Rib(_))
        ) {
            self.replay_eor_suppressed = true;
        }
        self.pending_replay = None;
        if self
            .pending_outbound
            .as_ref()
            .is_some_and(|pending| pending.update.replay.is_some())
        {
            self.pending_outbound = None;
            self.outbound_admission_timer = None;
        }
    }

    /// Keep each admission future's queue position and the operation's original
    /// deadline while serving only snapshots and ROUTE-REFRESH requests, which
    /// cannot change replay state.
    /// Other commands queue for the run loop. A queued close, or a full
    /// queue, ends the wait and the replay, so a Stop is not hidden.
    async fn await_replay_admission<T>(
        &mut self,
        admission: impl std::future::Future<Output = T>,
        response: &mut oneshot::Sender<Result<(), PeerCommandError>>,
        deadline: tokio::time::Instant,
    ) -> Result<T, PeerCommandError> {
        let admission = tokio::time::timeout_at(deadline, admission);
        tokio::pin!(admission);
        let mut commands_open = true;
        // Snapshots earlier owned work queued behind this replay are due now.
        self.serve_deferred_reads();
        loop {
            if self.deferred_commands_stop().is_some() {
                return Err(PeerCommandError::ReplayUnavailable(
                    "a session close or a full command queue preempted replay admission; retry"
                        .into(),
                ));
            }
            tokio::select! {
                biased;
                () = response.closed() => return Err(PeerCommandError::ReplayUnavailable(
                    "replay caller canceled before acknowledgement".into(),
                )),
                result = &mut admission => return result.map_err(|_| timed_out()),
                // A queued snapshot's caller leaving lets the reads behind it
                // be served now rather than after admission.
                () = std::future::poll_fn(|cx| {
                    if self
                        .deferred_commands
                        .iter_mut()
                        .any(|held| held.poll_read_canceled(cx))
                    {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                }) => self.serve_deferred_reads(),
                command = self.commands.recv(), if commands_open => match command {
                    Some(command) => self.handle_read_during_wait(command),
                    None => commands_open = false,
                },
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "enrollment and bounded RIB admission retain one operation and caller reply under the same deadline"
    )]
    pub(super) async fn start_outbound_replay(
        &mut self,
        mut response: oneshot::Sender<Result<(), PeerCommandError>>,
    ) {
        if response.is_closed() {
            return;
        }
        if self.fsm.state() != SessionState::Established {
            let _ = response.send(Err(PeerCommandError::NotEstablished));
            return;
        }
        if self.pending_replay.is_some() {
            let _ = response.send(Err(PeerCommandError::ReplayUnavailable(
                "an outbound replay is already pending".into(),
            )));
            return;
        }
        let families = self.negotiated_families().to_vec();
        if families.is_empty()
            || families
                .iter()
                .any(|family| !matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast)))
        {
            let _ = response.send(Err(PeerCommandError::ReplayUnsupported(
                "outbound replay requires a nonempty IPv4/IPv6-unicast-only negotiated session"
                    .into(),
            )));
            return;
        }
        let Some(bmp_tx) = self.bmp_tx.clone().filter(|_| self.config.bmp_rib_out) else {
            let _ = response.send(Err(PeerCommandError::ReplayUnsupported(
                "outbound replay requires BMP rib_out_post and negotiated unicast".into(),
            )));
            return;
        };
        if self.bmp_peer_up_pending() {
            let _ = response.send(Err(PeerCommandError::ReplayUnavailable(
                "BMP Peer Up pending; retry after the monitoring queue drains".into(),
            )));
            return;
        }
        let (replay, enrolled) = BmpReplay::new(REPLAY_TIMEOUT);
        let deadline = tokio::time::Instant::now() + REPLAY_TIMEOUT;
        let mut peer_info = self.build_bmp_peer_info();
        peer_info.is_rib_out = true;
        peer_info.is_post_policy = true;
        self.pending_replay = Some(Box::new(PendingReplay {
            replay: Arc::clone(&replay),
            target: None,
            deadline,
            peer_info: peer_info.clone(),
            end_of_rib: Vec::new(),
            handed_off: false,
            scheduling: None,
            mirrors: Vec::new(),
            reply: None,
        }));
        let result = async {
            // Reserve the RIB slot first. Begin only pins eligible collector
            // generations; the RIB can still refuse without clearing a view.
            let (rib_reply, admitted) = oneshot::channel();
            let rib_tx = self.rib_tx.clone();
            let permit = self
                .await_replay_admission(rib_tx.reserve_owned(), &mut response, deadline)
                .await?
                .map_err(|_| {
                    PeerCommandError::ReplayUnavailable("RIB manager is unavailable".into())
                })?;
            self.await_replay_admission(
                bmp_tx.send(BmpEvent::OutboundReplayBegin {
                    peer_info,
                    replay: Arc::clone(&replay),
                }),
                &mut response,
                deadline,
            )
            .await?
            .map_err(|_| {
                PeerCommandError::ReplayUnavailable("BMP manager is unavailable".into())
            })?;
            if !self
                .await_replay_admission(enrolled, &mut response, deadline)
                .await?
                .unwrap_or(false)
            {
                return Err(PeerCommandError::ReplayUnavailable(
                    "no eligible connected BMP collector or replay enrollment refused".into(),
                ));
            }
            if !replay.is_valid() {
                return Err(PeerCommandError::ReplayUnavailable(
                    "replay scheduling canceled".into(),
                ));
            }
            // A permit outlives its receiver: sending into a closed queue
            // succeeds and would leave the caller waiting for the deadline.
            if self.rib_tx.is_closed() {
                return Err(PeerCommandError::ReplayUnavailable(
                    "RIB manager is unavailable".into(),
                ));
            }
            permit.send(RibUpdate::ReplayPeerOutbound {
                peer: self.rib_peer(),
                session_id: self.session_identity.id,
                families,
                replay: Arc::clone(&replay),
                reply: rib_reply,
            });
            Ok(admitted)
        }
        .await;
        match result {
            Ok(admitted) => {
                if let Some(pending) = &mut self.pending_replay {
                    pending.scheduling = Some(Scheduling::Rib(admitted));
                    pending.reply = Some(response);
                }
            }
            Err(error) => {
                let _ = response.send(Err(cancel_and_explain(&replay, error)));
                self.cancel_outbound_replay();
            }
        }
    }

    pub(super) fn enqueue_replay_terminal_slice(
        &mut self,
        update: &OutboundRouteUpdate,
        offset: &mut usize,
        budget: usize,
    ) -> bool {
        let Some(token) = update.replay.as_ref() else {
            return true;
        };
        if !token.is_valid()
            || !self
                .pending_replay
                .as_ref()
                .is_some_and(|pending| Arc::ptr_eq(&pending.replay, token))
        {
            return true;
        }
        let export = self.export_encoder.snapshot();
        let max_len = usize::from(self.outbound_max_message_len());
        let initial_offset = *offset;
        let mut terminal = Vec::with_capacity(update.end_of_rib.len());
        for (index, &(afi, safi)) in update.end_of_rib.iter().enumerate() {
            if index >= initial_offset {
                if index - initial_offset >= budget {
                    return false;
                }
                match self.writer_frame_room(max_len) {
                    Ok(true) => {}
                    Ok(false) => return false,
                    Err(()) => {
                        self.cancel_outbound_replay();
                        return true;
                    }
                }
            }
            let pdu = if let Ok(pdu) = export.build_end_of_rib(afi, safi).and_then(|update| {
                rustbgpd_wire::encode_message_with_limit(
                    &Message::Update(update),
                    self.outbound_max_message_len(),
                )
            }) {
                Bytes::from(pdu)
            } else {
                self.cancel_outbound_replay();
                return true;
            };
            if index >= initial_offset {
                // The terminal BMP tap waits until all preceding bytes and
                // these EoRs have completed local writing.
                if self.enqueue_bulk_encoded(pdu.clone(), false).is_err() {
                    self.cancel_outbound_replay();
                    return true;
                }
                *offset += 1;
                self.config.neighbor_counters.record_update_sent();
                self.metrics.record_message_sent(&self.peer_label, "update");
            }
            terminal.push(pdu);
        }
        if let Some(pending) = &mut self.pending_replay {
            pending.target = Some(self.writer_bulk_admitted);
            pending.end_of_rib = terminal;
        }
        true
    }

    fn finish_rib_refusal(&mut self, error: &rustbgpd_rib::RibCommandError) {
        let Some(pending) = &mut self.pending_replay else {
            return;
        };
        // Only a timely negative answer proves that nothing was published.
        // Never undo an earlier replay's suppression.
        let error =
            if tokio::time::Instant::now() >= pending.deadline || pending.replay.is_expired() {
                timed_out()
            } else {
                pending.scheduling = None;
                pending.release_mirrors(true);
                PeerCommandError::ReplayUnavailable(error.to_string())
            };
        if let Some(reply) = pending.reply.take() {
            let _ = reply.send(Err(cancel_and_explain(&pending.replay, error)));
        }
        self.cancel_outbound_replay();
    }

    pub(super) fn finish_outbound_replay(&mut self, progress: ReplayProgress) {
        let completed = match progress {
            ReplayProgress::RibRefused(error) => return self.finish_rib_refusal(&error),
            ReplayProgress::Scheduled(mut result) => {
                if let Some(pending) = &mut self.pending_replay {
                    if matches!(pending.scheduling, Some(Scheduling::Rib(_))) {
                        self.replay_eor_suppressed = true;
                    }
                    if tokio::time::Instant::now() >= pending.deadline {
                        result = Err(timed_out());
                    } else if result.is_ok() && !pending.replay.is_valid() {
                        result = Err(PeerCommandError::ReplayUnavailable(
                            "replay was canceled before acknowledgement".into(),
                        ));
                    }
                    if result.is_ok() && matches!(pending.scheduling, Some(Scheduling::Rib(_))) {
                        if pending
                            .reply
                            .as_ref()
                            .is_none_or(oneshot::Sender::is_closed)
                        {
                            self.cancel_outbound_replay();
                            return;
                        }
                        let (reply, reset) = tokio::sync::mpsc::channel(1);
                        let event = BmpEvent::OutboundReplayReset {
                            peer_info: pending.peer_info.clone(),
                            replay: Arc::clone(&pending.replay),
                            reply,
                        };
                        if self
                            .bmp_tx
                            .as_ref()
                            .is_some_and(|tx| tx.try_send(event).is_ok())
                        {
                            // The manager processes Reset before these copies
                            // or any later mirrors from this session.
                            pending.release_mirrors(false);
                            pending.scheduling = Some(Scheduling::Reset(reset));
                            return;
                        }
                        result = Err(PeerCommandError::ReplayUnavailable(
                            "BMP manager unavailable for replay reset".into(),
                        ));
                    }
                    result = result.map_err(|error| cancel_and_explain(&pending.replay, error));
                    pending.scheduling = None;
                    let failed = result.is_err();
                    let delivered = pending
                        .reply
                        .take()
                        .is_some_and(|reply| reply.send(result).is_ok());
                    if failed || !delivered {
                        self.cancel_outbound_replay();
                        return;
                    }
                }
                // If the writer won the race, certify now, before Drop
                // releases the copies of later live UPDATEs.
                if !self
                    .pending_replay
                    .as_deref()
                    .is_some_and(PendingReplay::terminal_written)
                {
                    return;
                }
                true
            }
            ReplayProgress::Completed(completed) => {
                if completed
                    && let Some(pending) = &mut self.pending_replay
                    && matches!(pending.scheduling, Some(Scheduling::Reset(_)))
                {
                    pending.target = None;
                    return;
                }
                completed
            }
        };
        let Some(mut pending) = self.pending_replay.take() else {
            return;
        };
        // Expiry can win while only part of a paced terminal is admitted.
        // Never let its remaining markers certify an abandoned replay.
        self.cancel_outbound_replay();
        if !completed || !pending.replay.is_valid() || pending.end_of_rib.is_empty() {
            return;
        }
        let Some(tx) = self.bmp_tx.as_ref() else {
            return;
        };
        pending.peer_info.timestamp = std::time::SystemTime::now();
        let event = BmpEvent::OutboundReplayComplete {
            peer_info: pending.peer_info.clone(),
            replay: Arc::clone(&pending.replay),
            end_of_rib: std::mem::take(&mut pending.end_of_rib),
        };
        if tx.try_send(event).is_ok() {
            pending.handed_off = true;
            // Queue admission is not manager acceptance: the token may expire
            // while this event waits. Keep ordinary EoRs suppressed for this
            // writer generation so they cannot certify a rejected completion.
        }
        // On a full/closed source queue there is no successful completion.
        // Dropping the pending operation invalidates even a repaired stream.
    }
}
