use super::inbound::{InboundWarningClass, MarkerLog};
use super::{
    BmpEvent, Bytes, ConnectFailureEpisode, ConnectFailureSource, Event, Message, NotificationCode,
    OwnedReadHalf, PeerDownReason, PeerSession, RibUpdate, RouteRefreshSubtype,
    SessionNotificationDirection, SessionState, TcpStream, TransportError, cease_subcode, debug,
    info, warn,
};
use crate::config::TransportConfig;
use rustbgpd_wire::{AddressPrefixOrf, OrfAction, OrfEntries, OrfMatch, OrfType, WhenToRefresh};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinError;
use tracing::Instrument;

impl PeerSession {
    pub(super) fn record_connect_failure(&mut self, error: &impl std::fmt::Display) {
        let error = error.to_string();
        self.record_connect_failure_with_source(error, None, ConnectFailureSource::Socket);
    }

    /// A dial that failed. A refusal, RST or unreachable route is a prompt
    /// miss for the FSM's fast-retry curve. A timeout (the connect timeout,
    /// or the kernel giving up on SYNs) is an unanswered dial: the session
    /// stays in Connect until the running `ConnectRetry` timer expires and
    /// counts the miss, so the doubled interval is not cut short.
    pub(super) async fn handle_connect_error(&mut self, error: &std::io::Error) {
        self.record_connect_failure(error);
        if error.kind() == std::io::ErrorKind::TimedOut && self.timers.connect_retry.is_some() {
            return;
        }
        self.drive_fsm(rustbgpd_fsm::Event::TcpConnectionFails)
            .await;
    }

    pub(super) fn record_connect_task_failure(&mut self, error: &JoinError) {
        let log_error = if error.is_cancelled() {
            "connect task cancelled"
        } else {
            "connect task panicked"
        };
        self.record_connect_failure_with_source(
            error.to_string(),
            Some(log_error),
            ConnectFailureSource::Task,
        );
    }

    fn record_connect_failure_with_source(
        &mut self,
        last_error: String,
        bounded_log_error: Option<&str>,
        source: ConnectFailureSource,
    ) {
        let log_error = bounded_log_error.unwrap_or(&last_error);
        let previously_established = self.flap_count > 0;
        if self.connect_failure_episode.mark_reported(source) {
            match source {
                ConnectFailureSource::Socket if previously_established => warn!(
                    peer = %self.peer_label,
                    error = log_error,
                    failure_source = "socket",
                    previously_established,
                    "TCP connect failed"
                ),
                ConnectFailureSource::Socket => info!(
                    peer = %self.peer_label,
                    error = log_error,
                    failure_source = "socket",
                    previously_established,
                    "TCP connect failed"
                ),
                ConnectFailureSource::Task => warn!(
                    peer = %self.peer_label,
                    error = log_error,
                    failure_source = "task",
                    previously_established,
                    "TCP connect task failed"
                ),
            }
        } else {
            match source {
                ConnectFailureSource::Socket => debug!(
                    peer = %self.peer_label,
                    error = log_error,
                    failure_source = "socket",
                    previously_established,
                    "TCP connect failed"
                ),
                ConnectFailureSource::Task => debug!(
                    peer = %self.peer_label,
                    error = log_error,
                    failure_source = "task",
                    previously_established,
                    "TCP connect task failed"
                ),
            }
        }
        self.set_last_error(last_error);
    }

    pub(super) fn reset_connect_failure_episode(&mut self) {
        self.connect_failure_episode = ConnectFailureEpisode::default();
    }

    /// Handle the ORF section of an inbound ROUTE-REFRESH (RFC 5291/5292).
    ///
    /// Returns `true` when no plain refresh should follow: a negotiated ORF
    /// was submitted or queued, or all groups were ignored under DEFER.
    /// The RIB owns the filter, gate, resync and End-of-RIB.
    /// The session does not wait for the outcome, which the RIB logs: the
    /// update spends the session's ingest budget, so no further input is
    /// processed until the RIB has finished it, while commands keep running.
    pub(super) fn process_inbound_orf(
        &mut self,
        afi: rustbgpd_wire::Afi,
        safi: rustbgpd_wire::Safi,
        rr: &rustbgpd_wire::RouteRefreshMessage,
    ) -> bool {
        let Some(orf) = &rr.orf else {
            return false;
        };
        // RFC 5291 §6: ignoring every type does not cancel DEFER. A plain
        // refresh would release the initial-advertisement gate.
        let deferred = orf.when_to_refresh == WhenToRefresh::Defer;
        let negotiated = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.negotiated_orf_recv.contains(&(afi, safi)));
        if !negotiated {
            let (warn, warning_messages) =
                self.inbound_warning_due(InboundWarningClass::OrfNotNegotiated);
            if warn {
                warn!(
                    warning_messages,
                    peer = %self.peer_label,
                    ?afi, ?safi,
                    "ignoring ORF entries — ORF not negotiated for this family"
                );
            }
            return deferred;
        }
        // One message is one RIB command: its negotiated-type groups travel
        // together in wire order, so a peer cannot multiply RIB work by
        // splitting entries across groups. Groups are not capped at decode;
        // the message length already bounds them.
        let mut groups = Vec::new();
        for group in &orf.groups {
            // rustbgpd only negotiates/advertises the standard type 64.
            if group.orf_type != OrfType::AddressPrefix {
                continue;
            }
            groups.push(match &group.entries {
                OrfEntries::AddressPrefix(entries) => entries.clone(),
                // RFC 5291 §6: a malformed entry of a negotiated type removes
                // the previously installed list of that type — emit a reset.
                OrfEntries::Malformed(_) => vec![AddressPrefixOrf {
                    action: OrfAction::RemoveAll,
                    match_: OrfMatch::Permit,
                    sequence: 0,
                    min_len: 0,
                    max_len: 0,
                    prefix: None,
                }],
                // Raw un-negotiated types — and, `OrfEntries` being
                // non-exhaustive, entry kinds this build does not model —
                // are ignored (only type 64 is negotiated above).
                _ => continue,
            });
        }
        if groups.is_empty() {
            return deferred;
        }
        if self
            .deliver_routes_to_rib(RibUpdate::PeerOrfUpdate {
                peer: self.rib_peer(),
                session_id: self.session_identity.id,
                afi,
                safi,
                when: orf.when_to_refresh,
                groups,
                reply: oneshot::channel().0,
            })
            .is_err()
        {
            // Nothing was submitted. The ordinary refresh path cannot
            // enqueue work either once the RIB channel has closed.
            warn!(peer = %self.peer_label, "RIB manager unavailable — ORF update dropped");
            return false;
        }
        // A refresh queued ahead of this filter was replayed, or will be,
        // without it, so it cannot answer one the peer sends from here on.
        self.route_refresh_queued.remove(&(afi, safi));
        true
    }

    /// Encode `msg` and enqueue it on the writer's **priority** channel
    /// (OPEN, KEEPALIVE, NOTIFICATION, normal ROUTE-REFRESH request,
    /// collision-dump Cease, saturation Cease/8). The priority channel
    /// is unbounded so this only ever reports `WriterClosed` when the
    /// session has no active TCP connection — same effect as today's
    /// "no stream" branch, just at a different layer.
    pub(super) fn enqueue_priority(&mut self, msg: &Message) -> Result<(), TransportError> {
        let max_len = self.outbound_max_message_len();
        let encoded = rustbgpd_wire::encode_message_with_limit(msg, max_len)?.freeze();
        // Preserve the initiating cause on a best-effort enqueue failure.
        if self.bmp_tx.is_some() && matches!(msg, Message::Notification(_)) {
            self.last_down_reason = Some(PeerDownReason::LocalNotification(encoded.clone()));
        }
        self.enqueue_priority_encoded(msg, encoded)
    }

    /// Enqueue bytes prepared before a teardown action clears negotiation.
    pub(super) fn enqueue_priority_encoded(
        &mut self,
        msg: &Message,
        encoded: Bytes,
    ) -> Result<(), TransportError> {
        let Some(tx) = self.writer_priority_tx.as_ref() else {
            debug!(
                peer = %self.peer_label,
                msg_type = %msg.message_type(),
                "cannot send — not connected (priority)"
            );
            return Err(TransportError::WriterClosed);
        };
        tx.send(encoded).map_err(|_| TransportError::WriterClosed)
    }

    /// Encoded bulk bytes admitted to the writer and not yet written.
    pub(super) fn writer_bytes_held(&self) -> u64 {
        self.writer_completed.as_ref().map_or(0, |completed| {
            self.writer_bulk_admitted
                .saturating_sub(*completed.borrow())
        })
    }

    pub(super) fn writer_bytes_available(&self) -> usize {
        usize::try_from(super::writer::WRITER_BYTE_BUDGET.saturating_sub(self.writer_bytes_held()))
            .unwrap_or(usize::MAX)
    }

    pub(super) fn writer_frame_room(&self, max_len: usize) -> Result<bool, ()> {
        let Some(writer) = &self.writer_bulk_tx else {
            return Err(());
        };
        if writer.is_closed() {
            return Err(());
        }
        Ok(writer.capacity() > 0 && max_len <= self.writer_bytes_available())
    }

    /// Encode `msg` and enqueue it on the writer's **bulk** channel
    /// (`UPDATE`, `RouteRefresh` `BoRR`/`EoRR` markers, `EoR` markers). Returns
    /// `OutboundChannelFull` when the writer hasn't drained the bounded
    /// queue — callers should pair this with [`Self::trigger_outbound_saturation_teardown`]
    /// rather than just logging and continuing. `WriterClosed` if there
    /// is no active TCP connection.
    pub(super) fn enqueue_bulk(&mut self, msg: &Message) -> Result<(), TransportError> {
        let max_len = self.outbound_max_message_len();
        let encoded =
            rustbgpd_wire::encode_message_with_limit(msg, max_len).inspect_err(|error| {
                self.fail_committed_export(format_args!("bulk {}: {error}", msg.message_type()));
            })?;
        if self.writer_bulk_tx.is_none() {
            debug!(
                peer = %self.peer_label,
                msg_type = %msg.message_type(),
                "cannot send — not connected (bulk)"
            );
            return Err(TransportError::WriterClosed);
        }
        self.enqueue_bulk_encoded(Bytes::from(encoded), matches!(msg, Message::Update(_)))
    }

    /// Enqueue an already-encoded wire message on the writer's **bulk**
    /// channel. Byte-level seam shared by [`Self::enqueue_bulk`] and the
    /// update-group shared-encode path, so pre-encoded group chunks keep the
    /// identical BMP rib-out tap and saturation-teardown semantics.
    pub(super) fn enqueue_bulk_encoded(
        &mut self,
        encoded: Bytes,
        is_update: bool,
    ) -> Result<(), TransportError> {
        #[cfg(test)]
        super::outbound::probe_slice(super::outbound::SliceProbePoint::Frame);
        // Clone the sender so the caller's mutable borrow of self is
        // free for the saturation handler if try_send returns Full.
        let Some(tx) = self.writer_bulk_tx.clone() else {
            debug!(
                peer = %self.peer_label,
                "cannot send — not connected (bulk)"
            );
            return Err(TransportError::WriterClosed);
        };
        // RFC 8671 post-policy Adj-RIB-Out tap: every outbound UPDATE
        // (announcements, withdraws, EoR markers — all families) funnels
        // through here as final wire bytes, so the BMP mirror is
        // byte-exact post-policy. Non-UPDATE bulk traffic (BoRR/EoRR
        // ROUTE-REFRESH markers) is not route monitoring and is skipped.
        //
        // Loss semantics under saturation (both directions are covered):
        // - writer channel Full → the UPDATE never reaches the wire, so
        //   NOT mirroring it is correct (RFC 8671 mirrors what was
        //   sent); the saturation teardown below ends in a reliable BMP
        //   PeerDown ordered after the last mirrored UPDATE, and the
        //   re-established session re-floods the view.
        // - wire send Ok but the BMP channel Full → `emit_bmp_event`
        //   latches `bmp_stream_diverged` and forces a PeerDown/PeerUp
        //   peer-state reset once the channel drains, so collectors
        //   never keep a silently incomplete rib-out view.
        let bmp_rib_out_pdu = (self.config.bmp_rib_out
            && self.bmp_tx.is_some()
            && is_update
            && !(self.replay_eor_suppressed && super::replay::ordinary_eor(&encoded)))
        .then(|| encoded.clone());
        let Some(admitted) = self.writer_bulk_admitted.checked_add(encoded.len() as u64) else {
            let error = std::io::Error::other("bulk admission counter exhausted");
            self.fail_committed_export(format_args!("{error}"));
            return Err(TransportError::Io(error));
        };
        match tx.try_send(encoded) {
            Ok(()) => {
                self.writer_bulk_admitted = admitted;
                if let Some(bytes) = &self.writer_bytes {
                    bytes.admitted(admitted);
                }
                if let Some(update_pdu) = bmp_rib_out_pdu {
                    // Peer identity stays the REMOTE peer's; only the
                    // direction flips (O=1), and L=1 marks post-policy.
                    // Timestamp inside is the advertise time (now).
                    let mut peer_info = self.build_bmp_peer_info();
                    peer_info.is_rib_out = true;
                    peer_info.is_post_policy = true;
                    self.emit_bmp_event(BmpEvent::RouteMonitoring {
                        peer_info,
                        update_pdu,
                    });
                }
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Centralize the saturation policy here so all 13+
                // bulk callers in `outbound.rs` get the same behavior:
                // send `Cease/Out-of-Resources`, drop writer senders,
                // let the run-loop's writer-exit arm drive teardown.
                // Caller still receives `Err(OutboundChannelFull)` so
                // it knows to abort the rest of the batch.
                self.trigger_outbound_saturation_teardown();
                Err(TransportError::OutboundChannelFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(TransportError::WriterClosed),
        }
    }

    /// Sample this peer's outbound bulk-queue depth (coalesced update
    /// frames buffered for its writer) after each bounded admission step,
    /// including while an envelope remains pending, as the growth-side
    /// counterpart to the writer loop's drain-side sample: a slow or
    /// wedged peer whose writer is parked mid-write still shows its
    /// climbing backlog here. Both `max_capacity` and `capacity` are cheap
    /// atomic reads. No-op while disconnected.
    pub(super) fn sample_outbound_queue_depth(&mut self) {
        if let (Some(tx), Some((_, depth))) = (
            &self.writer_bulk_tx,
            &self.session_telemetry_metric_lease.outbound,
        ) {
            if let Some(bytes) = &self.writer_bytes {
                bytes.sample_depth(tx, depth);
            } else {
                depth.set(i64::try_from(tx.max_capacity() - tx.capacity()).unwrap_or(i64::MAX));
            }
        }
        if let Some(bytes) = &self.writer_bytes {
            bytes.publish();
        }
        self.evaluate_slow_peer();
    }

    /// Slow-peer detector (LAN-470): flag a peer that is Established and
    /// alive (keepalives flowing, so RFC 9687 send-hold never fires) but
    /// persistently not draining its outbound queue — the client that
    /// drags its update-group's shared staging pass on a route
    /// reflector / route server.
    ///
    /// Semantics: the peer is flagged slow once its buffered outbound
    /// bulk frames, or its unwritten bytes, have stayed at or above
    /// `slow_peer_threshold_pct`% of the writer's bulk-buffer capacity or of
    /// its byte admission ceiling (the budget less one maximum-size frame,
    /// plus one byte) for `slow_peer_duration` seconds, and the flag clears
    /// at the first evaluation that sees the backlog below both thresholds.
    /// The byte budget usually holds admission long before the frame queue
    /// fills, so a lagging peer is seen by its bytes.
    /// Evaluated after each bounded outbound admission step
    /// (piggybacked on [`Self::sample_outbound_queue_depth`]) plus a
    /// 1s re-check timer that is armed only while an episode is in
    /// progress — never per message, the same cost discipline as the
    /// queue-depth gauge itself. Both transitions refresh the
    /// `bgp_peer_slow` gauge and emit a warn log; a flag that never
    /// cleared would be a false-alarm generator.
    pub(super) fn evaluate_slow_peer(&mut self) {
        if self.config.slow_peer_duration == 0 {
            return; // detection disabled
        }
        let held = self.writer_bytes_held();
        let Some(tx) = &self.writer_bulk_tx else {
            // No live connection — the flag cannot outlive its session.
            self.reset_slow_peer_state();
            return;
        };
        let capacity = tx.max_capacity();
        let depth = capacity.saturating_sub(tx.capacity());
        let pct = self.config.slow_peer_threshold_pct;
        let threshold = (capacity * usize::from(pct)).div_ceil(100);
        // Admission stops once the next maximum-size frame cannot fit, so
        // held bytes reach this ceiling, not the budget: 100% means blocked.
        let byte_ceiling =
            super::writer::WRITER_BYTE_BUDGET + 1 - u64::from(self.outbound_max_message_len());
        let byte_threshold = (byte_ceiling * u64::from(pct)).div_ceil(100);
        if depth >= threshold.max(1) || held >= byte_threshold.max(1) {
            let since = *self
                .slow_peer_backlog_since
                .get_or_insert_with(std::time::Instant::now);
            if !self.slow_peer
                && since.elapsed()
                    >= std::time::Duration::from_secs(u64::from(self.config.slow_peer_duration))
            {
                self.slow_peer = true;
                self.session_telemetry_metric_lease.set_slow(true);
                warn!(
                    peer = %self.peer_label,
                    depth,
                    capacity,
                    held_bytes = held,
                    backlog_for = ?since.elapsed(),
                    "peer flagged slow: session alive but outbound queue \
                     persistently backlogged"
                );
            }
        } else {
            self.slow_peer_backlog_since = None;
            if self.slow_peer {
                self.slow_peer = false;
                self.session_telemetry_metric_lease.set_slow(false);
                warn!(
                    peer = %self.peer_label,
                    depth,
                    "slow-peer flag cleared: outbound queue drained below threshold"
                );
            }
        }
        self.sync_slow_peer_isolation();
        // Keep re-evaluating while an episode is in progress (or an
        // isolation signal is still undelivered) so the detector fires
        // and clears without depending on further outbound envelopes.
        // Disarmed when healthy: zero steady-state cost.
        let episode_live = self.slow_peer_backlog_since.is_some()
            || self.slow_peer
            || (self.config.slow_peer_isolation && self.slow_peer_isolation_sent != self.slow_peer);
        self.slow_peer_timer =
            episode_live.then(|| Box::pin(tokio::time::sleep(std::time::Duration::from_secs(1))));
    }

    /// Deliver the current slow flag to the RIB manager for update-group
    /// isolation, exactly-once per transition. `try_send` keeps the
    /// (sync) evaluation path non-blocking; a send that hits RIB
    /// backpressure leaves `slow_peer_isolation_sent` stale, and the
    /// detector's re-check timer retries until delivered.
    fn sync_slow_peer_isolation(&mut self) {
        if !self.config.slow_peer_isolation || self.slow_peer_isolation_sent == self.slow_peer {
            return;
        }
        let update = RibUpdate::PeerSlowState {
            peer: self.rib_peer(),
            session_id: self.session_identity.id,
            slow: self.slow_peer,
        };
        // Never overtake held messages; the re-check timer retries.
        if self.rib_backlog.is_empty() && self.rib_tx.try_send(update).is_ok() {
            self.slow_peer_isolation_sent = self.slow_peer;
        }
    }

    /// Drop all slow-peer detector state (TCP teardown). No isolation
    /// signal or transition log: the session's `PeerDown` clears the
    /// RIB-side isolation state, and the teardown itself is already
    /// logged. The gauge is still refreshed so a down peer can never
    /// keep reading slow.
    pub(super) fn reset_slow_peer_state(&mut self) {
        self.slow_peer_backlog_since = None;
        self.slow_peer_timer = None;
        self.slow_peer_isolation_sent = false;
        if self.slow_peer {
            self.slow_peer = false;
            self.session_telemetry_metric_lease.set_slow(false);
        }
    }

    /// What a start leads to when there is nothing to dial: the connection
    /// that the neighbor opened, or the end of a dynamic member without one.
    pub(super) fn start_without_dialing(&mut self) -> Option<Event> {
        if self.read_half.is_some() {
            debug!(peer = %self.peer_label, "already connected (inbound)");
            return Some(Event::TcpConnectionConfirmed);
        }
        // A neighbor accepted from a range is never dialed. Return to Idle in
        // this turn: that cancels ConnectRetry and publishes the BackToIdle on
        // which PeerManager removes the neighbor.
        self.config.accepted_dynamic_range.as_ref()?;
        self.stop_requested = true;
        Some(Event::ManualStop { reason: None })
    }

    /// Start an outbound TCP connection in the background so the main session
    /// loop can continue servicing commands while connect is in flight.
    pub(super) fn start_connect_attempt(&mut self) {
        if self.read_half.is_some() || self.connect_task.is_some() {
            return;
        }
        // A dial starts only after the session left the state that waited for
        // the Cease/8 writer exit (from Start, the retry timer or the
        // reconnect timer), so the saved reason belongs to an earlier
        // connection and cannot explain a failure of this attempt, whether the
        // old writer exits late (and is discarded) or its join is replaced unseen.
        self.pending_outbound_teardown_cause = None;
        self.writer_superseded = true;
        // No longer the accepted connection.
        self.config.quiet_connection = false;
        // Static peers follow a new index. Learned peers must wait for the
        // manager to retire the old binding and learn a new endpoint.
        match self.config.refresh_link_local_scope() {
            Ok(false) => {}
            Ok(true) => {
                self.link_local_next_hop_scope =
                    Self::link_local_next_hop_scope_from_config(&self.config);
                self.publish_export_profile();
                info!(
                    peer = %self.peer_label,
                    addr = %self.config.remote_addr,
                    "link-local peer interface has a new index; dialing it"
                );
            }
            Err(interface) => {
                let addr = self.config.remote_addr;
                let reason = if self.config.interface_only {
                    "unavailable for the learned endpoint"
                } else {
                    "absent or awaiting BFD"
                };
                self.connect_task = Some(tokio::spawn(async move {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("interface {interface:?} for link-local peer {addr} is {reason}"),
                    ))
                }));
                return;
            }
        }

        let config = self.config.clone();
        let peer_label = self.peer_label.clone();
        // A session that has been up had a source address the peer accepts.
        let advise_source = self.flap_count == 0;
        debug!(peer = %peer_label, addr = %config.remote_addr, "connecting");
        let connect = async move {
            match tokio::time::timeout(
                config.connect_timeout,
                create_and_connect(config.clone(), peer_label.clone(), advise_source),
            )
            .await
            {
                Ok(result) => result,
                Err(_elapsed) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("TCP connect to {} timed out", config.remote_addr),
                )),
            }
        };
        // Keep the peer span on connect-path events (TCP-AO and socket setup).
        self.connect_task = Some(tokio::spawn(connect.in_current_span()));
    }

    /// Tear the session down because the writer's bulk channel
    /// saturated — the peer hasn't drained `OUTBOUND_BUFFER` BGP
    /// messages, so we send a `Cease` / `Out of Resources` (RFC 4486
    /// §4 subcode 8) NOTIFICATION on the priority channel, signal the
    /// writer's hard-teardown watch, then drop the writer channels.
    ///
    /// The teardown signal makes the writer **discard the queued bulk
    /// backlog instead of draining it** — the Cease must be the final
    /// frame the peer ever sees, and flushing a saturated queue would
    /// delay the close indefinitely — flush the Cease best-effort
    /// within a short bound (a saturated TCP window may never accept
    /// it), and exit with `WriterExit::TornDown`. The session's
    /// writer-exit arm observes that exit and drives the FSM through
    /// `TcpConnectionFails` (→ `SessionDown` → RIB `PeerDown` /
    /// deregistration) exactly as a real TCP failure would — no need
    /// to await an FSM transition synchronously here, which keeps the
    /// bulk caller chain (`send_route_update_slice`) sync.
    pub(super) fn trigger_outbound_saturation_teardown(&mut self) {
        warn!(
            peer = %self.peer_label,
            "outbound writer channel saturated — sending Cease/Out-of-Resources and tearing down"
        );
        self.trigger_outbound_out_of_resources_teardown(
            crate::handle::SessionFailureCause::OutboundSaturation,
        );
    }

    /// An omitted committed row invalidates even a later envelope's marker.
    #[cold]
    pub(super) fn fail_committed_export(&mut self, reason: std::fmt::Arguments<'_>) {
        warn!(
            peer = %self.peer_label,
            %reason,
            "cannot send committed export; sending Cease/Out-of-Resources to rebuild Adj-RIB-Out"
        );
        self.trigger_outbound_out_of_resources_teardown(
            crate::handle::SessionFailureCause::PostCommitInvariant,
        );
    }

    /// Emit Cease/8, record its bounded cause, and hard-close the writer.
    /// Callers must log their own truthful cause before entering this common
    /// primitive (writer saturation, exact-snapshot invariant breach, etc.).
    pub(super) fn trigger_outbound_out_of_resources_teardown(
        &mut self,
        cause: crate::handle::SessionFailureCause,
    ) {
        // `handle_tcp_disconnect` clears the priority sender on the first
        // trigger. A second failure can already be in the synchronous caller
        // stack; do not emit another notification event/counter for a writer
        // that can no longer receive the NOTIFICATION.
        if self.writer_priority_tx.is_none() {
            return;
        }
        self.pending_outbound_teardown_cause = Some(cause);
        self.local_notification_teardown = true;
        // The session now ends after a NOTIFICATION we sent: without the N
        // bit the peer's routes are purged (RFC 4724 §4); with it they are
        // retained unless it is a Hard Reset (RFC 8538 §4). The teardown
        // completes through the writer-exit `TcpConnectionFails`, which
        // emits the `SessionDown` that reads and clears this latch only
        // from Established; set earlier, the latch would outlive this
        // connection.
        if self.fsm.state() == SessionState::Established {
            self.notification_teardown = true;
        }
        self.session_telemetry_metric_lease.latch_down_reason(
            rustbgpd_telemetry::reason_labels::SessionDownReason::LocalNotification,
        );
        let notification_gr = self
            .negotiated
            .as_deref()
            .or(self.fsm.negotiated())
            .is_some_and(|negotiated| negotiated.peer_notification_gr);
        let notif = if self.hard_reset_teardown && notification_gr {
            self.sent_hard_reset = true;
            rustbgpd_wire::NotificationMessage::new(
                NotificationCode::Cease,
                cease_subcode::HARD_RESET,
                bytes::Bytes::from(vec![
                    NotificationCode::Cease.as_u8(),
                    cease_subcode::OUT_OF_RESOURCES,
                ]),
            )
        } else {
            rustbgpd_wire::NotificationMessage::new(
                NotificationCode::Cease,
                cease_subcode::OUT_OF_RESOURCES,
                bytes::Bytes::new(),
            )
        };
        self.log_notification(SessionNotificationDirection::Sent, &notif, None);
        self.record_notification_cause(SessionNotificationDirection::Sent, &notif, None);
        self.set_last_error(cause.to_string());
        if let Some(teardown_cause) = &mut self.teardown_cause {
            use std::fmt::Write as _;
            let _ = write!(teardown_cause, "; {cause}");
        }
        // Best-effort: the writer's priority channel is unbounded, so
        // this only fails if we already dropped the writer (e.g. a
        // double-trigger race). Either way, proceed with teardown.
        let msg = Message::Notification(notif);
        if self.enqueue_priority(&msg).is_ok() {
            self.record_queued_notification(&msg, None);
        }
        // Signal the hard close BEFORE dropping the senders: the writer
        // races this watch against any in-flight (wedged) write, so the
        // teardown is never gated on the peer draining its window.
        if let Some(tx) = &self.writer_teardown_tx {
            let _ = tx.send(true);
        }
        self.handle_tcp_disconnect();
    }

    /// Drop the TCP read half + writer channels and reset the read
    /// buffer storage. Dropping the writer's `Sender` halves causes the writer
    /// task's biased `select!` to fall through to its `else` arm and
    /// exit cleanly; the `JoinHandle` then resolves and the session's
    /// own select observes it via the writer-exit arm.
    pub(super) fn close_tcp(&mut self) {
        self.cancel_outbound_replay();
        self.retire_pending_outbound();
        self.outbound_admission_timer = None;
        self.writer_completed = None;
        if let Some(bytes) = self.writer_bytes.take() {
            bytes.retire();
        }
        if let Some(task) = self.connect_task.take() {
            task.abort();
        }
        if self.read_half.take().is_some() {
            debug!(peer = %self.peer_label, "TCP connection closed");
        }
        self.start_writer_close();
        // Dropping these signals the writer task to exit. The
        // JoinHandle is intentionally not cleared here — the session's
        // writer-exit select arm needs it to observe the exit.
        self.writer_bulk_tx = None;
        self.writer_priority_tx = None;
        self.writer_refresh_pending = None;
        self.writer_keepalive_tx = None;
        self.writer_teardown_tx = None;
        self.read_buf.reset_storage();
        self.tcp_ao_info = None;
        self.tcp_ao_stream_was_accepted = false;
        self.tcp_ao_selected_owner = None;
        self.tcp_ao_successor_baseline = None;
        self.tcp_ao_selection_observed = false;
        self.clear_gtsm_open_ack_gate();
        self.clear_bmp_stream_repair();
        self.reset_slow_peer_state();
        self.evpn_discard_warned.fill(false);
        self.inbound_warning_updates.fill(0);
        self.marker_logs.clear();
    }

    /// Wake a stalled write before dropping the channels. A pre-close drain
    /// may have started this same budget; do not restart it on disconnect.
    fn start_writer_close(&mut self) {
        if let Some(close_started) = self.writer_close_started.take() {
            close_started.start(tokio::time::Instant::now());
        }
    }

    /// Join after `close_tcp` so the session cannot finish before its writer
    /// releases the socket. The close budget bounds a stalled write; dropping
    /// the session also aborts the [`super::writer::WriterJoin`].
    pub(super) async fn join_closed_writer(&mut self) {
        debug_assert!(
            self.writer_priority_tx.is_none() && self.writer_bulk_tx.is_none(),
            "join the writer only after its senders are dropped"
        );
        if let Some(join) = self.writer_join.take()
            && let Err(error) = join.await
        {
            warn!(peer = %self.peer_label, %error, "writer task failed during session close");
        }
    }

    /// Clear TCP state after disconnect or error. Same writer-channel
    /// drop pattern as `close_tcp`.
    pub(super) fn handle_tcp_disconnect(&mut self) {
        self.cancel_outbound_replay();
        self.retire_pending_outbound();
        self.outbound_admission_timer = None;
        self.writer_completed = None;
        if let Some(bytes) = self.writer_bytes.take() {
            bytes.retire();
        }
        debug!(peer = %self.peer_label, "TCP disconnected");
        if let Some(task) = self.connect_task.take() {
            task.abort();
        }
        self.read_half = None;
        self.start_writer_close();
        self.writer_bulk_tx = None;
        self.writer_priority_tx = None;
        self.writer_refresh_pending = None;
        self.writer_keepalive_tx = None;
        self.writer_teardown_tx = None;
        self.read_buf.reset_storage();
        self.tcp_ao_info = None;
        self.tcp_ao_stream_was_accepted = false;
        self.tcp_ao_selected_owner = None;
        self.tcp_ao_successor_baseline = None;
        self.tcp_ao_selection_observed = false;
        self.clear_gtsm_open_ack_gate();
        self.clear_bmp_stream_repair();
        self.reset_slow_peer_state();
        self.evpn_discard_warned.fill(false);
        self.inbound_warning_updates.fill(0);
        self.marker_logs.clear();
    }

    /// Disarm on successful repair or teardown. A pending Up that never
    /// made it to the channel is a drop; merely delaying one is not.
    pub(super) fn clear_bmp_stream_repair(&mut self) {
        // A losing collision candidate shares the primary's peer label.
        // Only the session that raised the gauge may clear it.
        if !self.bmp_stream_diverged {
            return;
        }
        if self.bmp_peer_up_pending() {
            let reason = if self
                .bmp_tx
                .as_ref()
                .is_some_and(tokio::sync::mpsc::Sender::is_closed)
            {
                "channel_closed"
            } else {
                "channel_full"
            };
            self.metrics
                .record_bmp_source_drop(&self.peer_label, reason);
        }
        self.bmp_stream_diverged = false;
        self.metrics
            .set_bmp_stream_diverged(&self.peer_label, false);
        self.bmp_repair_timer = None;
    }

    /// Queue a plain ROUTE-REFRESH replay for one family, coalescing it into
    /// a request for the same family that the RIB has not started yet. That
    /// replay reads the Loc-RIB when it starts, so it answers this request
    /// too (RFC 2918 re-advertisement; with RFC 7313 one BoRR/EoRR bracket).
    fn queue_route_refresh_request(&mut self, afi: rustbgpd_wire::Afi, safi: rustbgpd_wire::Safi) {
        let queued =
            std::sync::Arc::clone(self.route_refresh_queued.entry((afi, safi)).or_default());
        if queued.swap(true, std::sync::atomic::Ordering::AcqRel) {
            debug!(
                peer = %self.peer_label,
                ?afi, ?safi,
                "coalesced ROUTE-REFRESH into the replay already queued for this family"
            );
            return;
        }
        if self
            .send_to_rib(RibUpdate::RouteRefreshRequest {
                peer: self.rib_peer(),
                session_id: self.session_identity.id,
                afi,
                safi,
                queued: std::sync::Arc::clone(&queued),
            })
            .is_err()
        {
            queued.store(false, std::sync::atomic::Ordering::Release);
            warn!(
                peer = %self.peer_label,
                "RIB manager unavailable — route refresh request dropped"
            );
        }
    }

    /// Drain complete messages from the read buffer and feed to FSM.
    pub(super) async fn process_read_buffer(&mut self) {
        self.process_buffered_input(Admit::Parked).await;
    }

    /// [`Self::process_read_buffer`], with how far it goes past parked
    /// input; see [`Admit`].
    #[expect(
        clippy::too_many_lines,
        reason = "message ingestion keeps decode, BMP accounting, FSM dispatch, and buffer ordering explicit"
    )]
    pub(super) async fn process_buffered_input(&mut self, mut admit: Admit) {
        // Nothing more will arrive on a closed connection, so nothing is
        // gained by pacing what it already delivered: every complete frame
        // is processed, its RIB messages joining any held ones in order.
        let all = admit == Admit::All;
        loop {
            // A hold expiry behind a fleet-only hold admits one frame past
            // the held messages, as past a closed gate: its RIB messages
            // queue behind them in order.
            let past_hold = admit == Admit::OnePastGate && self.held_for_fleet_only();
            // The OPEN just processed may have parked a collision candidate;
            // input behind it waits for the verdict. Input behind a message
            // held for the RIB waits until the run loop delivers it.
            if self.collision_verdict_pending()
                || (!all && !past_hold && !self.rib_backlog.is_empty())
            {
                return;
            }
            // Input behind a spent ingest budget waits until the run loop
            // sees the RIB return it. The pass is spent on the first frame
            // considered, gate closed or not, so it cannot outlive a gate
            // that closes later in this buffer.
            let admitted = std::mem::replace(&mut admit, Admit::Parked) != Admit::Parked;
            if self.ingest_gate_closed && !admitted && !all {
                return;
            }
            // Reconcile a due refresh window before *each* buffered PDU, not
            // merely once per socket read. One read can contain several UPDATEs
            // and the first may park on RIB backpressure until after the shared
            // deadline; the next one must see the corrected max-prefix count.
            // The last frames of a closed connection see it too, even behind
            // held messages.
            let expired = if all {
                self.settle_refresh_windows_for_closed_drain()
            } else {
                self.expire_refresh_accounting_windows()
            };
            if expired.is_err() {
                return;
            }
            // A timeout held behind a full channel sweeps its window only
            // once admitted; the next PDU waits for that correction.
            if !all && !self.rib_backlog.is_empty() && !past_hold {
                return;
            }
            // Past a fleet-only hold the expiry still admits a liveness
            // frame (KEEPALIVE, NOTIFICATION), which touches no route
            // accounting. Any other frame waits in the read buffer while a
            // timed-out window's correction or a held refresh boundary
            // (BoRR/EoRR) is queued, so its prefixes are counted only
            // after the boundary's local effect applies in RIB order,
            // exactly as in stream order.
            if past_hold
                && (self.refresh_correction_held() || self.refresh_boundary_held())
                && !matches!(
                    self.read_buf.next_frame_type(),
                    Some(
                        rustbgpd_wire::constants::message_type::NOTIFICATION
                            | rustbgpd_wire::constants::message_type::KEEPALIVE
                    )
                )
            {
                return;
            }
            let raw_pdu = match self.read_buf.try_frame() {
                Ok(Some(raw)) => {
                    // A processed peer PDU restores the parked hold budget.
                    self.parked_hold_renewals = 0;
                    raw
                }
                Ok(None) => break,
                Err(error) => {
                    connection_log!(
                        self,
                        error,
                        peer = %self.peer_label,
                        %error,
                        "BGP decode error"
                    );
                    self.drive_fsm(Event::DecodeError(error)).await;
                    break;
                }
            };
            // RFC 4271 §8.2.2: UPDATE and ROUTE-REFRESH are valid only in
            // Established. Earlier, the decoded message only labels the FSM
            // event, which answers it with an FSM Error NOTIFICATION; nothing
            // from it reaches BMP, inbound processing or the RIB.
            let established = self.fsm.state() == SessionState::Established;
            // RFC 7313 §5 applies only when the peer advertised ERR. Inspect
            // identifiable subtypes before the normal decoder interprets ORF.
            if established
                && self
                    .negotiated
                    .as_ref()
                    .is_some_and(|n| n.peer_enhanced_route_refresh)
                && raw_pdu[18] == rustbgpd_wire::constants::message_type::ROUTE_REFRESH
                && let Some(&subtype) = raw_pdu.get(21)
            {
                if subtype > 2 {
                    self.metrics
                        .record_message_received(&self.peer_label, "route_refresh");
                    let afi_raw = u16::from_be_bytes([raw_pdu[19], raw_pdu[20]]);
                    let safi_raw = raw_pdu.get(22).copied();
                    let (warn, warning_messages) =
                        self.inbound_warning_due(InboundWarningClass::RefreshUnknownSubtype);
                    if warn {
                        warn!(
                            warning_messages,
                            peer = %self.peer_label, subtype, afi_raw, ?safi_raw,
                            "ignoring ROUTE-REFRESH with unknown subtype"
                        );
                    }
                    // Preserve the established hold-timer behavior of ignored
                    // subtypes with a complete, negotiated AFI/SAFI header.
                    // A three-byte body has no SAFI and cannot identify one.
                    if let (Some(afi), Some(safi)) = (
                        rustbgpd_wire::Afi::from_u16(afi_raw),
                        safi_raw.and_then(rustbgpd_wire::Safi::from_u8),
                    ) && self.negotiated_families().contains(&(afi, safi))
                    {
                        self.drive_fsm(Event::RouteRefreshReceived { afi, safi })
                            .await;
                    }
                    continue;
                }
                if subtype != 0 && raw_pdu.len() != 23 {
                    let received_length =
                        u16::try_from(raw_pdu.len()).expect("validated BGP frame length fits u16");
                    let limit = self.outbound_max_message_len();
                    let (notification, omitted) = super::fsm::fit_notification(
                        rustbgpd_wire::NotificationMessage::new(
                            NotificationCode::RouteRefreshMessage,
                            rustbgpd_wire::notification::route_refresh_subcode::INVALID_MESSAGE_LENGTH,
                            raw_pdu,
                        ),
                        limit,
                    );
                    if omitted > 0 {
                        // RFC 8654's receive limit prevents including the whole
                        // PDU required by RFC 7313; never send a truncated PDU.
                        warn!(peer = %self.peer_label, received_length, limit, omitted,
                            "ROUTE-REFRESH error PDU exceeds notification data budget; omitting data");
                    }
                    self.drive_fsm_with_notification(
                        Event::DecodeError(rustbgpd_wire::DecodeError::InvalidTypeLength {
                            message_type: rustbgpd_wire::MessageType::RouteRefresh,
                            length: received_length,
                            expected: "23",
                        }),
                        Some(notification),
                    )
                    .await;
                    break;
                }
            }
            match self.read_buf.decode_frame(raw_pdu.clone()) {
                Ok(msg) => {
                    let event = match msg {
                        Message::Open(open) => {
                            // Keep the OPEN for a BMP Peer Up. Copy it: a slice
                            // would hold the whole read buffer for the session.
                            self.remote_open_pdu = Some(Bytes::copy_from_slice(&raw_pdu));
                            self.metrics
                                .record_message_received(&self.peer_label, "open");
                            let gr_cap_count = open
                                .capabilities
                                .iter()
                                .filter(|c| {
                                    matches!(c, rustbgpd_wire::Capability::GracefulRestart { .. })
                                })
                                .count();
                            if gr_cap_count > 1 {
                                connection_log!(
                                    self,
                                    warn,
                                    peer = %self.peer_label,
                                    count = gr_cap_count,
                                    "peer sent multiple Graceful Restart capabilities, using the last"
                                );
                            }
                            Event::OpenReceived(open)
                        }
                        Message::Keepalive => {
                            self.metrics
                                .record_message_received(&self.peer_label, "keepalive");
                            Event::KeepaliveReceived
                        }
                        Message::Notification(notif) => {
                            let shutdown_reason =
                                match rustbgpd_wire::notification::extract_shutdown_communication(
                                    &notif,
                                ) {
                                    Ok(reason) => reason.map(str::to_owned),
                                    Err(error) => {
                                        connection_log!(
                                            self,
                                            warn,
                                            peer = %self.peer_label,
                                            direction = "received",
                                            code = notif.code.as_u8(),
                                            subcode = notif.subcode,
                                            error_category = error.category(),
                                            "ignored malformed BGP shutdown communication"
                                        );
                                        None
                                    }
                                };
                            self.log_notification(
                                SessionNotificationDirection::Received,
                                &notif,
                                shutdown_reason.as_deref(),
                            );
                            // Cache raw NOTIFICATION PDU for BMP Peer Down (reason 3: remote sent NOTIFICATION)
                            if self.bmp_tx.is_some() {
                                self.last_down_reason =
                                    Some(PeerDownReason::RemoteNotification(raw_pdu.clone()));
                            }
                            self.record_notification_cause(
                                SessionNotificationDirection::Received,
                                &notif,
                                shutdown_reason.as_deref(),
                            );
                            self.config.neighbor_counters.record_notification_received();
                            self.metrics.record_notification_received(
                                &self.peer_label,
                                notif.code.as_u8(),
                                notif.subcode,
                            );
                            self.metrics
                                .record_message_received(&self.peer_label, "notification");
                            self.emit_notification_event(
                                SessionNotificationDirection::Received,
                                &notif,
                                shutdown_reason,
                            );
                            // RFC 8538: detect Cease/Hard Reset to bypass GR
                            if notif.code == NotificationCode::Cease
                                && notif.subcode == cease_subcode::HARD_RESET
                            {
                                self.received_hard_reset = true;
                            }
                            Event::NotificationReceived(notif)
                        }
                        Message::Update(_) if !established => {
                            self.metrics
                                .record_message_received(&self.peer_label, "update");
                            connection_log!(
                                self,
                                warn,
                                peer = %self.peer_label,
                                state = %self.fsm.state(),
                                "UPDATE received before Established"
                            );
                            Event::UpdateReceived
                        }
                        Message::RouteRefresh(rr) if !established => {
                            self.metrics
                                .record_message_received(&self.peer_label, "route_refresh");
                            connection_log!(
                                self,
                                warn,
                                peer = %self.peer_label,
                                state = %self.fsm.state(),
                                afi_raw = rr.afi_raw,
                                safi_raw = rr.safi_raw,
                                "ROUTE-REFRESH received before Established"
                            );
                            // Outside Established the FSM ignores the family.
                            Event::RouteRefreshReceived {
                                afi: rr.afi().unwrap_or(rustbgpd_wire::Afi::Ipv4),
                                safi: rr.safi().unwrap_or(rustbgpd_wire::Safi::Unicast),
                            }
                        }
                        Message::Update(update) => {
                            self.config.neighbor_counters.record_update_received();
                            self.metrics
                                .record_message_received(&self.peer_label, "update");
                            // Emit BMP RouteMonitoring with raw UPDATE PDU
                            if self.bmp_tx.is_some() && self.config.bmp_rib_in_pre {
                                self.emit_bmp_event(BmpEvent::RouteMonitoring {
                                    peer_info: self.build_bmp_peer_info(),
                                    update_pdu: raw_pdu,
                                });
                            }
                            self.process_update(update).await;
                            continue;
                        }
                        Message::RouteRefresh(rr) => {
                            self.metrics
                                .record_message_received(&self.peer_label, "route_refresh");
                            // Resolve typed AFI/SAFI — ignore unknown families
                            let (Some(afi), Some(safi)) = (rr.afi(), rr.safi()) else {
                                let (warn, warning_messages) = self
                                    .inbound_warning_due(InboundWarningClass::RefreshUnknownFamily);
                                if warn {
                                    warn!(
                                        warning_messages,
                                        peer = %self.peer_label,
                                        afi_raw = rr.afi_raw,
                                        safi_raw = rr.safi_raw,
                                        "ignoring ROUTE-REFRESH for unknown AFI/SAFI"
                                    );
                                }
                                continue;
                            };
                            // Ignore requests for unnegotiated families
                            if !self.negotiated_families().contains(&(afi, safi)) {
                                let (warn, warning_messages) = self.inbound_warning_due(
                                    InboundWarningClass::RefreshUnnegotiatedFamily,
                                );
                                if warn {
                                    warn!(
                                        warning_messages,
                                        peer = %self.peer_label,
                                        ?afi, ?safi,
                                        "ignoring ROUTE-REFRESH for unnegotiated family"
                                    );
                                }
                                continue;
                            }
                            match rr.subtype() {
                                RouteRefreshSubtype::Normal => {
                                    if let Some(suppressed) =
                                        self.marker_log_due(afi, safi, MarkerLog::RefreshReceived)
                                    {
                                        info!(
                                            peer = %self.peer_label,
                                            ?afi, ?safi,
                                            has_orf = rr.orf.is_some(),
                                            suppressed,
                                            "received ROUTE-REFRESH"
                                        );
                                    }
                                    if !self.process_inbound_orf(afi, safi, &rr) {
                                        self.queue_route_refresh_request(afi, safi);
                                    }
                                }
                                RouteRefreshSubtype::BoRR => {
                                    let peer_err_capable = self
                                        .negotiated
                                        .as_ref()
                                        .is_some_and(|n| n.peer_enhanced_route_refresh);
                                    if !peer_err_capable {
                                        let (warn, warning_messages) = self.inbound_warning_due(
                                            InboundWarningClass::BorrNotNegotiated,
                                        );
                                        if warn {
                                            warn!(
                                                warning_messages,
                                                peer = %self.peer_label,
                                                ?afi, ?safi,
                                                "ignoring BoRR from peer without Enhanced Route Refresh"
                                            );
                                        }
                                    } else if self.negotiated.as_ref().is_some_and(|n| {
                                        n.peer_capabilities.iter().any(|capability| {
                                            matches!(
                                                capability,
                                                rustbgpd_wire::Capability::GracefulRestart { .. }
                                            )
                                        })
                                    }) && !self
                                        .received_eor_families
                                        .contains(&(afi, safi))
                                    {
                                        let (warn, warning_messages) = self.inbound_warning_due(
                                            InboundWarningClass::BorrBeforeEor,
                                        );
                                        if warn {
                                            warn!(
                                                warning_messages,
                                                peer = %self.peer_label,
                                                ?afi, ?safi,
                                                "ignoring BoRR before End-of-RIB from Graceful Restart peer"
                                            );
                                        }
                                    } else if self
                                        .send_to_rib_then(
                                            RibUpdate::BeginRouteRefresh {
                                                peer: self.rib_peer(),
                                                session_id: self.session_identity.id,
                                                afi,
                                                safi,
                                            },
                                            // The channel acceptance orders the RIB's
                                            // snapshot ahead of all later UPDATEs from
                                            // this session. Only then mirror that
                                            // window in transport-owned max-prefix
                                            // state.
                                            super::inbound::OnRibAdmission::BeginRefreshAccounting(
                                                afi, safi,
                                            ),
                                        )
                                        .is_err()
                                    {
                                        warn!(
                                            peer = %self.peer_label,
                                            "RIB manager unavailable — BeginRouteRefresh dropped"
                                        );
                                    } else if let Some(suppressed) =
                                        self.marker_log_due(afi, safi, MarkerLog::BorrReceived)
                                    {
                                        info!(
                                            peer = %self.peer_label,
                                            ?afi, ?safi,
                                            suppressed,
                                            "received Beginning-of-RIB-Refresh"
                                        );
                                    }
                                }
                                RouteRefreshSubtype::EoRR => {
                                    let peer_err_capable = self
                                        .negotiated
                                        .as_ref()
                                        .is_some_and(|n| n.peer_enhanced_route_refresh);
                                    if !peer_err_capable {
                                        let (warn, warning_messages) = self.inbound_warning_due(
                                            InboundWarningClass::EorrNotNegotiated,
                                        );
                                        if warn {
                                            warn!(
                                                warning_messages,
                                                peer = %self.peer_label,
                                                ?afi, ?safi,
                                                "ignoring EoRR from peer without Enhanced Route Refresh"
                                            );
                                        }
                                    } else if self
                                        .send_to_rib_then(
                                            RibUpdate::EndRouteRefresh {
                                                peer: self.rib_peer(),
                                                session_id: self.session_identity.id,
                                                afi,
                                                safi,
                                            },
                                            // Sweep only what the RIB sweeps.
                                            super::inbound::OnRibAdmission::EndRefreshAccounting(
                                                afi, safi,
                                            ),
                                        )
                                        .is_err()
                                    {
                                        warn!(
                                            peer = %self.peer_label,
                                            "RIB manager unavailable — EndRouteRefresh dropped"
                                        );
                                    } else if let Some(suppressed) =
                                        self.marker_log_due(afi, safi, MarkerLog::EorrReceived)
                                    {
                                        info!(
                                            peer = %self.peer_label,
                                            ?afi, ?safi,
                                            suppressed,
                                            "received End-of-RIB-Refresh"
                                        );
                                    }
                                }
                                RouteRefreshSubtype::Unknown(subtype) => {
                                    let (warn, warning_messages) = self.inbound_warning_due(
                                        InboundWarningClass::RefreshUnknownSubtype,
                                    );
                                    if warn {
                                        warn!(
                                            warning_messages,
                                            peer = %self.peer_label,
                                            ?afi,
                                            ?safi,
                                            subtype,
                                            "ignoring ROUTE-REFRESH with unknown subtype"
                                        );
                                    }
                                }
                                // Non-exhaustive: subtypes this build does not
                                // implement are ignored like unrecognized wire
                                // values above.
                                _ => {
                                    let (warn, warning_messages) = self.inbound_warning_due(
                                        InboundWarningClass::RefreshUnknownSubtype,
                                    );
                                    if warn {
                                        warn!(
                                            warning_messages,
                                            peer = %self.peer_label,
                                            ?afi,
                                            ?safi,
                                            "ignoring ROUTE-REFRESH with unsupported subtype"
                                        );
                                    }
                                }
                            }
                            Event::RouteRefreshReceived { afi, safi }
                        }
                        // `Message` is non-exhaustive: a message kind this
                        // build does not handle cannot be silently accepted
                        // on a live session. Route it through the FSM
                        // decode-error path (NOTIFICATION + teardown), the
                        // RFC 4271 §6.1 treatment of an unsupported type.
                        _ => {
                            self.metrics
                                .record_message_received(&self.peer_label, "unknown");
                            Event::DecodeError(rustbgpd_wire::DecodeError::UnknownMessageType(
                                raw_pdu.get(18).copied().unwrap_or(0),
                            ))
                        }
                    };
                    self.drive_fsm(event).await;
                }
                Err(e) => {
                    connection_log!(
                        self,
                        error,
                        peer = %self.peer_label,
                        error = %e,
                        "decode error"
                    );
                    if established
                        && matches!(e, rustbgpd_wire::DecodeError::UpdateLengthMismatch { .. })
                    {
                        self.record_update_length_reset(&e);
                    }
                    self.drive_fsm(Event::DecodeError(e)).await;
                    break;
                }
            }
        }
    }
}

pub(super) async fn poll_connect(
    connect_task: &mut Option<super::ConnectTask>,
) -> Result<super::ConnectResult, JoinError> {
    let Some(task) = connect_task.as_mut() else {
        unreachable!("poll_connect called without an active connect task");
    };
    task.await
}

fn install_active_tcp_ao_with<F>(
    socket: &socket2::Socket,
    remote_addr: SocketAddr,
    tcp_ao: Option<&crate::TcpAoKeyring>,
    peer_label: &str,
    mut install_key: F,
) -> std::io::Result<Option<crate::socket_opts::TcpAoMktReceipt>>
where
    F: FnMut(
        &socket2::Socket,
        IpAddr,
        u8,
        &crate::TcpAoConfig,
        crate::socket_opts::TcpAoSocketRole,
    ) -> std::io::Result<()>,
{
    let Some(tcp_ao) = tcp_ao else {
        return Ok(None);
    };
    tcp_ao.selected().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO keyring has no selectable non-deprecated key",
        )
    })?;
    let prefix_len = if remote_addr.is_ipv4() { 32 } else { 128 };
    for (index, key) in tcp_ao.startup_order().into_iter().enumerate() {
        let role = if index == 0 {
            crate::socket_opts::TcpAoSocketRole::ActiveOpen
        } else {
            crate::socket_opts::TcpAoSocketRole::Listener
        };
        install_key(
            socket,
            remote_addr.ip(),
            prefix_len,
            key,
            role,
        )
        .map_err(|err| {
            warn!(
                peer = %peer_label,
                addr = %remote_addr,
                send_id = key.send_id,
                recv_id = key.recv_id,
                algorithm = key.algorithm.linux_name(),
                error = %err,
                "failed to configure TCP-AO authentication before active connect; protected session will retry without unauthenticated fallback"
            );
            std::io::Error::new(
                err.kind(),
                format!(
                    "failed to install TCP-AO key for peer {peer_label} at {} \
                     (send_id={}, recv_id={}, algorithm={}): {err}",
                    remote_addr,
                    key.send_id,
                    key.recv_id,
                    key.algorithm.linux_name()
                ),
            )
        })?;
    }
    let receipt = crate::socket_opts::capture_tcp_ao_keyring_receipt(
        socket,
        remote_addr.ip(),
        prefix_len,
        tcp_ao,
    )
    .map_err(|err| {
        warn!(
            peer = %peer_label,
            addr = %remote_addr,
            error = %err,
            "failed to capture TCP-AO pre-connect kernel receipt; protected session will retry without unauthenticated fallback"
        );
        err
    })?;
    debug!(peer = %peer_label, "TCP-AO authentication configured");
    Ok(Some(receipt))
}

fn prepare_active_socket_with<I, C>(
    socket: socket2::Socket,
    config: &TransportConfig,
    peer_label: &str,
    install_key: I,
    connect_socket: C,
) -> std::io::Result<(socket2::Socket, Option<crate::socket_opts::TcpAoMktReceipt>)>
where
    I: FnMut(
        &socket2::Socket,
        IpAddr,
        u8,
        &crate::TcpAoConfig,
        crate::socket_opts::TcpAoSocketRole,
    ) -> std::io::Result<()>,
    C: FnOnce(&socket2::Socket, &socket2::SockAddr) -> std::io::Result<()>,
{
    // Before bind(): the kernel looks for the local address in the VRF too.
    if let Some(device) = &config.vrf_device {
        crate::socket_opts::bind_to_vrf_device(&socket, device)?;
    }
    if let Some(local_address) = config.local_address {
        if local_address.is_ipv4() != config.remote_addr.is_ipv4() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "local and remote BGP transport addresses use different families",
            ));
        }
        socket
            .bind(&socket2::SockAddr::from(SocketAddr::new(local_address, 0)))
            .map_err(|err| {
                std::io::Error::new(
                    err.kind(),
                    format!("failed to bind local_address {local_address}: {err}"),
                )
            })?;
    }

    crate::socket_opts::set_network_control(&socket, config.remote_addr);

    if let Some(ref password) = config.md5_password {
        crate::socket_opts::set_tcp_md5sig(&socket, config.remote_addr, password.as_ref())?;
        debug!(peer = %peer_label, "TCP MD5 authentication configured");
    }

    // Install the selected exact MKT as Current/RNext, then every remaining
    // key in declaration order before connect. This helper owns the fresh
    // socket, so any partial installation failure closes it before returning
    // and cannot reach the connect operation or fall back to plaintext.
    let tcp_ao_receipt = install_active_tcp_ao_with(
        &socket,
        config.remote_addr,
        config.tcp_ao.as_ref(),
        peer_label,
        install_key,
    )?;

    if let Some(hops) = config.ttl_security_hops {
        crate::socket_opts::set_gtsm(&socket, config.remote_addr, hops)?;
        debug!(peer = %peer_label, hops = hops.get(), "GTSM / TTL security configured");
    }

    // The clamp must be on the socket before the SYN carries our MSS option.
    if let Some(mss) = config.tcp_mss {
        socket.set_tcp_mss(u32::from(mss))?;
        debug!(peer = %peer_label, mss, "TCP MSS clamp configured");
    }

    socket.set_nonblocking(true)?;
    let addr = socket2::SockAddr::from(config.remote_addr);
    connect_socket(&socket, &addr)?;
    Ok((socket, tcp_ao_receipt))
}

#[cfg(test)]
pub(super) fn prepare_active_socket_for_test<I, C>(
    socket: socket2::Socket,
    config: &TransportConfig,
    peer_label: &str,
    install_key: I,
    connect_socket: C,
) -> std::io::Result<(socket2::Socket, Option<crate::socket_opts::TcpAoMktReceipt>)>
where
    I: FnMut(
        &socket2::Socket,
        IpAddr,
        u8,
        &crate::TcpAoConfig,
        crate::socket_opts::TcpAoSocketRole,
    ) -> std::io::Result<()>,
    C: FnOnce(&socket2::Socket, &socket2::SockAddr) -> std::io::Result<()>,
{
    prepare_active_socket_with(socket, config, peer_label, install_key, connect_socket)
}

/// Build an unconnected socket for `remote` with `md5_password` (RFC 2385)
/// and/or `tcp_ao` (RFC 5925) installed. Any option the kernel refuses is
/// returned as the error; the socket never reaches the caller half-armed.
fn prepare_authenticated_socket(
    remote: SocketAddr,
    md5_password: Option<&crate::TransportAuthSecret>,
    tcp_ao: Option<&crate::TcpAoKeyring>,
    label: &str,
) -> std::io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Type};

    let domain = if remote.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if let Some(password) = md5_password {
        crate::socket_opts::set_tcp_md5sig(&socket, remote, password.as_ref())?;
        debug!(peer = %label, "TCP MD5 authentication configured");
    }
    install_active_tcp_ao_with(
        &socket,
        remote,
        tcp_ao,
        label,
        crate::socket_opts::set_tcp_ao_config,
    )?;
    Ok(socket)
}

/// Prove the kernel accepts `md5_password` / `tcp_ao` for `remote` without
/// connecting: the options are installed on a throwaway socket exactly as
/// [`connect_authenticated`] would install them. Lets a daemon turn a refused
/// key into a startup error instead of an endless reconnect loop.
///
/// # Errors
///
/// Returns the socket creation or `setsockopt` error.
pub fn preflight_authenticated_dial(
    remote: SocketAddr,
    md5_password: Option<&crate::TransportAuthSecret>,
    tcp_ao: Option<&crate::TcpAoKeyring>,
    label: &str,
) -> std::io::Result<()> {
    prepare_authenticated_socket(remote, md5_password, tcp_ao, label).map(drop)
}

/// Connect to `remote` with `md5_password` and/or `tcp_ao` installed before
/// the SYN leaves, for authenticated non-BGP clients such as RTR. A refused
/// option or a failed handshake is the error; there is no plaintext fallback.
///
/// A peer holding a different key drops the signed SYN silently, which is
/// indistinguishable from a black hole, so the handshake is bounded by
/// `handshake_timeout` and the timeout error names the key mismatch.
///
/// # Errors
///
/// Returns the socket option, connect, or handshake error; `TimedOut` when
/// the handshake does not complete within `handshake_timeout`.
pub async fn connect_authenticated(
    remote: SocketAddr,
    md5_password: Option<&crate::TransportAuthSecret>,
    tcp_ao: Option<&crate::TcpAoKeyring>,
    label: &str,
    handshake_timeout: Duration,
) -> std::io::Result<TcpStream> {
    let socket = prepare_authenticated_socket(remote, md5_password, tcp_ao, label)?;
    socket.set_nonblocking(true)?;
    match socket.connect(&socket2::SockAddr::from(remote)) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Err(e),
    }
    let stream = TcpStream::from_std(socket.into())?;
    let Ok(ready) = tokio::time::timeout(handshake_timeout, stream.writable()).await else {
        let hint = if md5_password.is_some() || tcp_ao.is_some() {
            "; the peer is unreachable or does not hold the same TCP MD5 / TCP-AO key"
        } else {
            ""
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "TCP handshake with {remote} did not complete within {}s{hint}",
                handshake_timeout.as_secs_f64()
            ),
        ));
    };
    ready?;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}

async fn create_and_connect(
    config: TransportConfig,
    peer_label: String,
    advise_source: bool,
) -> std::io::Result<(TcpStream, Option<crate::TcpAoInfoSnapshot>)> {
    use socket2::{Domain, Protocol, Type};

    let domain = if config.remote_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    let socket = socket2::Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    let (socket, tcp_ao_receipt) = prepare_active_socket_with(
        socket,
        &config,
        &peer_label,
        crate::socket_opts::set_tcp_ao_config,
        |socket, addr| match socket.connect(addr) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => Ok(()),
            Err(e) => Err(e),
        },
    )?;

    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream)?;
    // Read before the answer: a refused socket may no longer have an address.
    let source = stream.local_addr();
    stream.writable().await?;

    if let Some(err) = stream.take_error()? {
        if advise_source
            && err.kind() == std::io::ErrorKind::ConnectionRefused
            && let Ok(source) = source
            && let Some(hint) = config.source_hint(source.ip())
        {
            return Err(std::io::Error::new(err.kind(), format!("{err}{hint}")));
        }
        return Err(err);
    }

    let tcp_ao_info =
        inspect_active_tcp_ao(&stream, &config, &peer_label, tcp_ao_receipt.as_ref())?;

    Ok((stream, tcp_ao_info))
}

fn inspect_active_tcp_ao(
    stream: &TcpStream,
    config: &TransportConfig,
    peer_label: &str,
    receipt: Option<&crate::socket_opts::TcpAoMktReceipt>,
) -> std::io::Result<Option<crate::TcpAoInfoSnapshot>> {
    if config.tcp_ao.is_none() {
        return Ok(None);
    }
    let receipt = receipt.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "TCP-AO active-open inspection lacks its pre-connect kernel receipt",
        )
    })?;
    match crate::socket_opts::get_tcp_ao_info_for_receipt(stream, receipt, config.remote_addr.ip())
    {
        Ok(info) => {
            info!(
                peer = %peer_label,
                addr = %config.remote_addr,
                current_key = info.current_key,
                rnext_key = info.rnext_key,
                has_current_key = info.has_current_key,
                has_rnext_key = info.has_rnext_key,
                ao_required = info.ao_required,
                accept_icmps = info.accept_icmps,
                pkt_good = info.pkt_good,
                pkt_bad = info.pkt_bad,
                pkt_key_not_found = info.pkt_key_not_found,
                pkt_ao_required = info.pkt_ao_required,
                pkt_dropped_icmp = info.pkt_dropped_icmp,
                "TCP-AO active-open socket inspected"
            );
            Ok(Some(info))
        }
        Err(err) => {
            warn!(
                peer = %peer_label,
                addr = %config.remote_addr,
                error = %err,
                "failed to inspect TCP-AO active-open socket"
            );
            Err(std::io::Error::new(
                err.kind(),
                format!(
                    "failed to reconcile TCP-AO post-connect inventory for peer {peer_label} at {}: {err}",
                    config.remote_addr
                ),
            ))
        }
    }
}

/// Read from the TCP read half into the buffer. Extracted as a
/// freestanding async fn so that `tokio::select!` can borrow the read
/// half and buffer independently from other `self` fields.
pub(super) async fn read_tcp(
    read_half: &mut Option<OwnedReadHalf>,
    buf: &mut bytes::BytesMut,
) -> std::io::Result<usize> {
    use tokio::io::AsyncReadExt;
    let read_half = read_half
        .as_mut()
        .expect("read_tcp called without read_half");
    read_half.read_buf(buf).await
}

/// How far [`PeerSession::process_buffered_input`] goes past input that is
/// waiting for the RIB.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Admit {
    /// Stop at a message held for the RIB or a closed ingest gate.
    Parked,
    /// One PDU past a closed ingest gate, for a hold expiry behind it.
    OnePastGate,
    /// Every complete frame, for a connection the peer has closed.
    All,
}

/// Awaitable view of the writer task's `JoinHandle`. The select arm
/// that drives this is guarded by `self.writer_join.is_some()`, so the
/// `expect` only fires on a programming error (guard out of sync).
/// After the `JoinHandle` resolves once, the session must clear
/// `writer_join = None` before the next select iteration — polling a
/// completed `JoinHandle` a second time panics per tokio semantics.
pub(super) async fn await_writer_join(
    handle: &mut Option<super::writer::WriterJoin>,
) -> Result<Result<(), super::writer::WriterExit>, JoinError> {
    let join = handle
        .as_mut()
        .expect("await_writer_join called without handle");
    join.await
}
