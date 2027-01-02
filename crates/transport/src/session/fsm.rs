use super::{
    Action, Afi, Arc, Bytes, Duration, Event, IpAddr, Ipv4Addr, MAX_GATE_HOLD_ADMISSIONS,
    MAX_PARKED_HOLD_RENEWALS, Message, NotificationCode, Ordering, PARKED_HOLD_PROBE,
    PeerDownReason, PeerSession, RibUpdate, Safi, SessionDownReason, SessionLifecycleNotification,
    SessionNotification, SessionNotificationDirection, SessionRole, SessionState, cease_subcode,
    debug, info, mpsc, warn,
};
use crate::link::{LinkDown, LinkSnapshot};
use rustbgpd_rib::update::ExactExportErrorCode;
use rustbgpd_telemetry::reason_labels::ExactExportReason;

/// RFC 8538 §3.2 wraps exactly one cause. A short envelope has no cause.
fn hard_reset_cause(
    notification: &rustbgpd_wire::NotificationMessage,
) -> Option<(NotificationCode, u8)> {
    if notification.code == NotificationCode::Cease
        && notification.subcode == cease_subcode::HARD_RESET
        && let [code, subcode, ..] = notification.data.as_ref()
    {
        return Some((NotificationCode::from_u8(*code), *subcode));
    }
    None
}

pub(super) fn notification_description(
    notification: &rustbgpd_wire::NotificationMessage,
) -> String {
    let describe = |code: NotificationCode, subcode| match rustbgpd_wire::notification::description(
        code, subcode,
    ) {
        "Unknown" | "Unknown Error Code" => {
            let raw = code.as_u8();
            let status = if raw == 0 || (matches!(raw, 6 | 7) && subcode == 0) {
                "reserved"
            } else {
                "unassigned"
            };
            format!("{status}({raw}/{subcode})")
        }
        description => description.to_string(),
    };
    if let Some((code, subcode)) = hard_reset_cause(notification) {
        return format!("Hard Reset: {}", describe(code, subcode));
    }
    describe(notification.code, notification.subcode)
}

fn sanitized_notification_reason(reason: &str) -> String {
    let mut sanitized = String::with_capacity(reason.len().min(512));
    for character in reason.chars() {
        for escaped in character.escape_default() {
            if sanitized.len() == 512 {
                return sanitized;
            }
            sanitized.push(escaped);
        }
    }
    sanitized
}

/// Matches the FSM's Connect/Active retry cap.
const MAX_IDLE_BACKOFF_SECS: u32 = 300;
/// RFC 4486 §4 recommends damping even when the peer is being configured.
const MAX_ADMIN_BACKOFF_SECS: u32 = 60;

/// Only an error advances the streak that can hold inbound connections.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reconnect {
    Base,
    Error,
    TcpLoss,
    Reset,
    Shutdown,
    Rejected,
}

impl Reconnect {
    fn received(notification: &rustbgpd_wire::NotificationMessage) -> Self {
        let (code, subcode) =
            hard_reset_cause(notification).unwrap_or((notification.code, notification.subcode));
        if code != NotificationCode::Cease {
            return Self::Error;
        }
        match subcode {
            cease_subcode::ADMINISTRATIVE_RESET | cease_subcode::OTHER_CONFIGURATION_CHANGE => {
                Self::Reset
            }
            cease_subcode::ADMINISTRATIVE_SHUTDOWN | cease_subcode::PEER_DECONFIGURED => {
                Self::Shutdown
            }
            cease_subcode::CONNECTION_REJECTED => Self::Rejected,
            cease_subcode::CONNECTION_COLLISION_RESOLUTION | cease_subcode::BFD_DOWN => Self::Base,
            // Prefix limit, resource exhaustion, unknown or malformed cause.
            _ => Self::Error,
        }
    }
}

/// An Established session that lasts this long clears the NOTIFICATION
/// failure streak. It equals the longest escalated wait, so a peer that stays
/// up for at least as long as the damping it could earn starts its next
/// streak from the configured interval, while a peer that flaps inside that
/// window keeps escalating. It also exceeds the default 90 s hold time, so a
/// peer that only ever survives until hold-timer expiry still backs off.
pub(super) const HEALTHY_ESTABLISHED: Duration = Duration::from_secs(300);

/// How long an unpromoted inbound collision candidate waits in `OpenConfirm`
/// for `PeerManager`'s verdict. The manager normally answers within one
/// bounded state query; this only reclaims a candidate whose verdict was lost,
/// which would otherwise block every later inbound connection from the peer.
pub(super) const COLLISION_VERDICT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection that we opened keeps its claim against the peer's own
/// connection without the peer's OPEN. The answer to our OPEN takes one round
/// trip, or about 3 s more when TCP has to send a segment three times.
const OPEN_ANSWER_WAIT: Duration = Duration::from_secs(5);

/// RFC 4271 §6.8 decides a collision when the OPEN arrives, before the
/// KEEPALIVE that leads to Established. An inbound candidate runs as its own
/// task and asks `PeerManager` for that decision, so it holds its KEEPALIVE
/// (and any peer input) until promotion, as FRR resolves inline before its
/// KEEPALIVE. A loser is then closed from `OpenConfirm` and never reports
/// Established, registers with the RIB, or flaps toward the peer.
pub(super) enum CollisionHold {
    /// A primary, or a promoted candidate: the FSM runs unmodified.
    Released,
    /// An unpromoted candidate that has not yet received the peer's OPEN.
    Armed,
    /// Claimed for promotion before the peer's OPEN. The OPEN still holds the
    /// KEEPALIVE until activation, entering [`Self::Claimed`].
    Reserved,
    /// An unpromoted candidate in `OpenConfirm` waiting for the verdict. Holds
    /// the deferred KEEPALIVE and keepalive-timer actions.
    Waiting(Vec<Action>),
    /// Reserved while the manager retires the primary. If activation is lost,
    /// the verdict timer releases only a candidate whose promotion was committed.
    Claimed(Vec<Action>),
}

/// Fit a NOTIFICATION to the peer's advertised receive limit. RFC 8654 §5:
/// to a peer that did not advertise Extended Messages, a NOTIFICATION MUST
/// NOT exceed 4,096 octets. Keep the code and subcode; drop the diagnostic
/// data when it does not fit.
pub(super) fn fit_notification(
    mut notification: rustbgpd_wire::NotificationMessage,
    max_message_len: u16,
) -> (rustbgpd_wire::NotificationMessage, usize) {
    if notification.encoded_len() > usize::from(max_message_len) {
        let omitted = std::mem::take(&mut notification.data).len();
        (notification, omitted)
    } else {
        (notification, 0)
    }
}

/// A number that no other BGP connection of this process has in BMP.
fn next_bmp_connection() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl PeerSession {
    pub(super) fn collision_verdict_pending(&self) -> bool {
        matches!(
            self.collision_hold,
            CollisionHold::Waiting(_) | CollisionHold::Claimed(_)
        )
    }

    /// Reserve this candidate for promotion. The reply is what `PeerManager`
    /// commits on: `false` means the candidate has fallen to Idle since it
    /// was accepted (for example its verdict timer fired after the manager's
    /// last notification drain), even if its reconnect timer has since dialed
    /// a new connection, so the manager keeps the primary instead of retiring
    /// it for that session. A candidate still on its accepted connection,
    /// before or after the peer's OPEN, is claimed.
    pub(super) fn claim_collision_promotion(&mut self) -> bool {
        if self.collision_candidate_lost {
            return false;
        }
        match std::mem::replace(&mut self.collision_hold, CollisionHold::Released) {
            CollisionHold::Waiting(deferred) => {
                self.collision_hold = CollisionHold::Claimed(deferred);
                self.collision_verdict_timer =
                    Some(Box::pin(tokio::time::sleep(COLLISION_VERDICT_TIMEOUT)));
                true
            }
            CollisionHold::Armed | CollisionHold::Reserved => {
                self.collision_hold = CollisionHold::Reserved;
                true
            }
            other => {
                let claimed = matches!(other, CollisionHold::Claimed(_));
                self.collision_hold = other;
                claimed
            }
        }
    }

    /// Withhold the KEEPALIVE from an unpromoted candidate's transition to
    /// `OpenConfirm`. The transition itself still runs, so `PeerManager`
    /// receives `OpenReceived` and can decide.
    fn hold_keepalive_for_collision_verdict(&mut self, actions: Vec<Action>) -> Vec<Action> {
        let enters_open_confirm = actions.iter().any(|action| {
            matches!(
                action,
                Action::StateChanged {
                    new: SessionState::OpenConfirm,
                    ..
                }
            )
        });
        let reserved = match self.collision_hold {
            CollisionHold::Armed => false,
            CollisionHold::Reserved => true,
            _ => return actions,
        };
        if !enters_open_confirm {
            return actions;
        }
        let (deferred, now) = actions.into_iter().partition(|action| {
            matches!(
                action,
                Action::SendKeepalive | Action::StartTimer(rustbgpd_fsm::TimerType::Keepalive, _)
            )
        });
        debug!(peer = %self.peer_label, "inbound collision candidate holding KEEPALIVE for verdict");
        self.collision_hold = if reserved {
            CollisionHold::Claimed(deferred)
        } else {
            CollisionHold::Waiting(deferred)
        };
        self.collision_verdict_timer =
            Some(Box::pin(tokio::time::sleep(COLLISION_VERDICT_TIMEOUT)));
        now
    }

    /// Promotion: send the held KEEPALIVE and resume the peer's input, which
    /// may already hold the KEEPALIVE that completes the handshake.
    pub(super) async fn release_collision_hold(&mut self) {
        let held = std::mem::replace(&mut self.collision_hold, CollisionHold::Released);
        // Activation can precede OPEN, or OPEN can already have announced
        // OpenConfirm as primary between commit and activation.
        if !matches!(held, CollisionHold::Released)
            && !self.primary_state_reported
            && self.event_role() == SessionRole::Primary
        {
            self.primary_state_reported =
                self.try_send_lifecycle_state_changed(None, self.fsm.state(), None);
        }
        let (CollisionHold::Waiting(deferred) | CollisionHold::Claimed(deferred)) = held else {
            return;
        };
        self.collision_verdict_timer = None;
        for event in self.execute_actions(deferred).await {
            self.drive_fsm(event).await;
        }
        if self.read_half.is_some() {
            self.process_read_buffer().await;
        }
    }

    /// No verdict arrived: end the `OpenConfirm` wait as its hold timer would.
    /// The candidate falls to Idle and `PeerManager` drops it on `BackToIdle`.
    /// A reservation alone does not retire the primary. Only a committed
    /// successor may complete its handshake without an activation command.
    pub(super) async fn expire_collision_verdict_wait(&mut self) {
        self.collision_verdict_timer = None;
        if matches!(self.collision_hold, CollisionHold::Claimed(_))
            && self.established.registration().promotion_committed()
        {
            warn!(
                peer = %self.peer_label,
                timeout_secs = COLLISION_VERDICT_TIMEOUT.as_secs(),
                "promoted collision candidate received no activation; releasing it"
            );
            self.release_collision_hold().await;
            return;
        }
        warn!(
            peer = %self.peer_label,
            timeout_secs = COLLISION_VERDICT_TIMEOUT.as_secs(),
            "inbound collision candidate received no verdict; closing it"
        );
        self.drive_fsm(Event::HoldTimerExpires).await;
    }

    /// Whether our OPEN has gone without the peer's for [`OPEN_ANSWER_WAIT`].
    /// The hold timer runs since the OPEN was sent (RFC 4271 §8.2.2).
    pub(super) fn open_unanswered(&self) -> bool {
        self.fsm.state() == SessionState::OpenSent
            && self
                .timers
                .hold_running_for()
                .is_some_and(|waited| waited >= OPEN_ANSWER_WAIT)
    }

    /// Classify once, before the actions run. The outer NOTIFICATION still
    /// determines GR retention, the down reason and the operator's last error.
    fn reconnect_for_batch(
        &mut self,
        event: &Event,
        reason: Option<SessionDownReason>,
    ) -> Reconnect {
        let local = reason.is_some() && std::mem::take(&mut self.local_notification_teardown);
        let tcp_loss = reason.is_some() && std::mem::take(&mut self.peer_tcp_loss);
        match event {
            Event::ManualStop { .. } => Reconnect::Base,
            // Automated recovery also drives AdministrativeReset, but latches
            // a local NOTIFICATION. Only an operator reset clears the streak.
            Event::AdministrativeReset { .. } if !local => {
                self.clear_reconnect_streak();
                Reconnect::Base
            }
            Event::NotificationReceived(notification) => Reconnect::received(notification),
            // A local Cease/8 outside the FSM wins over a simultaneous TCP loss.
            _ if local || reason == Some(SessionDownReason::LocalNotification) => Reconnect::Error,
            _ if tcp_loss => Reconnect::TcpLoss,
            _ => Reconnect::Base,
        }
    }

    /// Both counts lengthen our next dial delay. The cap depends on the
    /// current failure, not the earlier ones. The caller jitters the wait.
    fn idle_reconnect_delay_secs(&mut self) -> u32 {
        let base = self.config.peer.connect_retry_secs;
        let cap = match self.batch_reconnect {
            Reconnect::Base => return base,
            Reconnect::Reset => {
                self.clear_reconnect_streak();
                return base;
            }
            Reconnect::Shutdown => {
                self.notification_idle_failures = 0;
                MAX_ADMIN_BACKOFF_SECS
            }
            Reconnect::Rejected => MAX_ADMIN_BACKOFF_SECS,
            Reconnect::Error | Reconnect::TcpLoss => MAX_IDLE_BACKOFF_SECS,
        };
        let shift = self
            .notification_idle_failures
            .saturating_add(self.outbound_only_failures)
            .min(31);
        let count = if self.batch_reconnect == Reconnect::Error {
            &mut self.notification_idle_failures
        } else {
            &mut self.outbound_only_failures
        };
        *count = count.saturating_add(1);
        base.saturating_mul(1u32 << shift).min(cap).max(base)
    }

    /// Forget the reconnect backoff streak, both counts.
    pub(super) fn clear_reconnect_streak(&mut self) {
        self.notification_idle_failures = 0;
        self.outbound_only_failures = 0;
    }

    pub(super) fn log_notification(
        &self,
        direction: SessionNotificationDirection,
        notification: &rustbgpd_wire::NotificationMessage,
        reason: Option<&str>,
    ) {
        let direction = match direction {
            SessionNotificationDirection::Sent => "sent",
            SessionNotificationDirection::Received => "received",
        };
        let description = notification_description(notification);
        // Cease/7 is logged directly by collision_dump before changing the
        // owning FSM or closing TCP. Other notification actions may run after
        // the FSM already entered Idle, so do not expose that as close evidence.
        let collision_state = (direction == "sent"
            && notification.code == NotificationCode::Cease
            && notification.subcode == cease_subcode::CONNECTION_COLLISION_RESOLUTION)
            .then(|| self.fsm.state().as_str());
        if let Some(reason) = reason {
            let reason = sanitized_notification_reason(reason);
            connection_log!(
                self,
                info,
                peer = %self.peer_label,
                session_id = self.session_identity.id,
                tcp_local = self.connection.map(|c| tracing::field::display(c.local)),
                tcp_remote = self.connection.map(|c| tracing::field::display(c.remote)),
                collision_state,
                direction,
                code = notification.code.as_u8(),
                subcode = notification.subcode,
                description,
                reason,
                "BGP NOTIFICATION"
            );
        } else {
            connection_log!(
                self,
                info,
                peer = %self.peer_label,
                session_id = self.session_identity.id,
                tcp_local = self.connection.map(|c| tracing::field::display(c.local)),
                tcp_remote = self.connection.map(|c| tracing::field::display(c.remote)),
                collision_state,
                direction,
                code = notification.code.as_u8(),
                subcode = notification.subcode,
                description,
                "BGP NOTIFICATION"
            );
        }
    }
}

impl PeerSession {
    // SessionDown already cleared both stores. Sample once, before this
    // connection can process an UPDATE, never on a running session.
    fn adopt_diagnostic_settings(&mut self) {
        let Some(settings) = self.config.diagnostic_updates.take_changed() else {
            return;
        };
        self.import_explain_enabled = settings.explain_enabled;
        self.import_decision_cache =
            super::import_decision_cache::ImportDecisionCache::with_capacity(
                settings.explain_cache_size,
            );
        self.reject_retention_enabled = settings.reject_retention_enabled;
        self.rejected_routes = super::rejected_routes::RejectedRouteStore::with_capacity(
            settings.reject_retention_capacity,
        );
    }

    /// Whether this session must withhold negotiated IPv6 unicast from
    /// export: eBGP (not a route-server client) with no usable IPv6 next
    /// hop from `local_ipv6_nexthop`, the local socket, or a cap-77
    /// link-local address. Decided at establishment and re-checked when a
    /// runtime `local_ipv6_nexthop` change may unlock the family.
    pub(super) fn withholds_ipv6_unicast_export(
        &self,
        neg: &rustbgpd_fsm::NegotiatedSession,
    ) -> bool {
        if neg.peer_asn == self.config.peer.local_asn
            || self.config.route_server_client
            || !neg
                .negotiated_families
                .contains(&(Afi::Ipv6, Safi::Unicast))
        {
            return false;
        }
        let local_ipv6 = self
            .read_half
            .as_ref()
            .and_then(|h| h.local_addr().ok())
            .and_then(|a| match a.ip() {
                IpAddr::V6(v6) => Some(v6),
                IpAddr::V4(_) => None,
            });
        super::SessionExportProfile::usable_ipv6_unicast_next_hop(
            self.config.local_ipv6_nexthop.or(local_ipv6),
            neg.link_local_next_hop && self.is_scoped_link_local_peer(),
        )
        .is_none()
    }

    /// Retain a bounded, secret-free reset cause for snapshots, without
    /// replacing an actionable error during intentional local maintenance.
    /// The teardown cause always records the NOTIFICATION, plus any valid
    /// RFC 9003 shutdown communication in sanitized form.
    pub(super) fn record_notification_cause(
        &mut self,
        direction: SessionNotificationDirection,
        notification: &rustbgpd_wire::NotificationMessage,
        shutdown_reason: Option<&str>,
    ) {
        self.record_notification_cause_with_detail(direction, notification, shutdown_reason, None);
    }

    /// Record the notification cause, appending a local diagnostic detail to
    /// `last_error` when present (for example rejected OPEN identifiers).
    pub(super) fn record_notification_cause_with_detail(
        &mut self,
        direction: SessionNotificationDirection,
        notification: &rustbgpd_wire::NotificationMessage,
        shutdown_reason: Option<&str>,
        detail: Option<&str>,
    ) {
        let local_maintenance = direction == SessionNotificationDirection::Sent
            && matches!(
                hard_reset_cause(notification).unwrap_or((notification.code, notification.subcode)),
                (
                    NotificationCode::Cease,
                    cease_subcode::ADMINISTRATIVE_SHUTDOWN
                        | cease_subcode::ADMINISTRATIVE_RESET
                        | cease_subcode::PEER_DECONFIGURED
                        | cease_subcode::OTHER_CONFIGURATION_CHANGE
                )
            );
        let direction = match direction {
            SessionNotificationDirection::Sent => "sent",
            SessionNotificationDirection::Received => "received",
        };
        let cause = format!(
            "{direction} NOTIFICATION {}/{} ({})",
            notification.code.as_u8(),
            notification.subcode,
            notification_description(notification)
        );
        let last_error_cause = match detail {
            Some(detail) => format!("{cause}: {}", sanitized_notification_reason(detail)),
            None => cause.clone(),
        };
        self.teardown_cause = Some(match shutdown_reason {
            Some(reason) => format!("{cause}: \"{}\"", sanitized_notification_reason(reason)),
            None => cause.clone(),
        });
        self.notification_ended_connection = true;
        if !local_maintenance {
            self.set_last_error(last_error_cause);
        }
    }

    /// Keep the spawn identity for collision control. Observations instead
    /// follow the promotion commit, even if activation is delayed.
    pub(super) fn event_role(&self) -> SessionRole {
        if self.session_identity.role == SessionRole::InboundCandidate
            && self.established.registration().promotion_committed()
        {
            SessionRole::Primary
        } else {
            self.session_identity.role
        }
    }

    /// Set `last_error` and stamp when it was recorded.
    pub(super) fn set_last_error(&mut self, error: String) {
        self.last_error = error;
        self.last_error_unix_ms = rustbgpd_rib::event::unix_time_ms_now();
    }

    /// Record a transport-level teardown cause for snapshots and for the
    /// loss lifecycle event.
    pub(super) fn record_transport_cause(&mut self, cause: String) {
        self.teardown_cause = Some(cause.clone());
        if !self.notification_ended_connection {
            self.set_last_error(cause);
        }
    }

    /// The peer's ASN as far as this session knows it (negotiated OPEN first,
    /// then a non-zero configured value) differs from the local ASN. An
    /// accept-any child whose OPEN has not arrived is not provably eBGP.
    fn peer_is_ebgp(&self) -> bool {
        self.negotiated
            .as_deref()
            .or(self.fsm.negotiated())
            .map(|negotiated| negotiated.peer_asn)
            .or(Some(self.config.peer.remote_asn).filter(|asn| *asn != 0))
            .is_some_and(|asn| asn != self.config.peer.local_asn)
    }

    /// Fast external failover, level-triggered: judge this session's own
    /// connections against the *current* link snapshot. An invalid snapshot
    /// proves nothing. Routes retained from a lost connection are purged if
    /// its interface is down now, independently of any replacement socket
    /// (closing a replacement before Established emits no `SessionDown`). The
    /// live connection closes locally, without a NOTIFICATION and without
    /// GR/LLGR retention, if its interface is down now and the peer is eBGP.
    /// A link that went down and came back before this check leaves a
    /// surviving connection alone. The session is not stop-requested, so the
    /// ordinary reconnect path brings it back.
    pub(super) async fn handle_check_links(&mut self) {
        let Some(snapshot) = self.valid_link_snapshot() else {
            return;
        };
        self.remember_link_carriers(&snapshot);
        self.purge_retained_if_link_down(&snapshot);
        let Some(down) = self.live_link_down(&snapshot) else {
            return;
        };
        warn!(
            peer = %self.peer_label,
            interface = %down.ifname,
            ifindex = down.ifindex,
            reason = down.cause.as_str(),
            state = %self.fsm.state(),
            "fast external failover: interface down, closing session without NOTIFICATION"
        );
        self.suppress_gr_retention = true;
        self.fail_connection_locally(down.teardown_cause()).await;
        // Only an Established teardown reaches `SessionDown`, which clears
        // the latch; a pre-Established close must not leak it forward.
        self.suppress_gr_retention = false;
    }

    /// What a `CheckLinks` read during owned work would do now, judged
    /// without acting: `None` when nothing, else whether it closes the
    /// session. It remembers the carriers it proves, as the handler does, so
    /// dropping a check with nothing to do loses nothing. Link checks are
    /// level-triggered: every later link change sends another.
    pub(super) fn check_links_effect(&mut self) -> Option<bool> {
        let snapshot = self.valid_link_snapshot()?;
        self.remember_link_carriers(&snapshot);
        if self.live_link_down(&snapshot).is_some() {
            return Some(true);
        }
        self.retained_link_down(&snapshot).map(|_| false)
    }

    /// A held `CheckLinks` closes the session if it ran now.
    pub(super) fn check_links_closes(&self) -> bool {
        self.valid_link_snapshot()
            .is_some_and(|snapshot| self.live_link_down(&snapshot).is_some())
    }

    /// The current link snapshot, when fast external failover is on and the
    /// snapshot is valid. An invalid snapshot proves nothing.
    fn valid_link_snapshot(&self) -> Option<Arc<LinkSnapshot>> {
        if !self.config.link_state.enabled() {
            return None;
        }
        let snapshot = self.config.link_state.current();
        snapshot.valid.then_some(snapshot)
    }

    /// Remember each connection's carrier once a valid snapshot proves it,
    /// so a later address or interface removal still maps to it.
    fn remember_link_carriers(&mut self, snapshot: &LinkSnapshot) {
        if let Some(mut retained) = self.gr_retained_connection.get().filter(|r| r.ebgp) {
            if let Some(connection) = retained.connection.as_mut()
                && let Some(carrier) =
                    snapshot.carrier(connection.local, connection.remote, connection.vrf)
            {
                connection.carrier = Some(carrier);
            }
            self.gr_retained_connection.set(Some(retained));
        }
        if self.read_half.is_some()
            && let Some(connection) = self.connection.as_mut()
            && let Some(carrier) =
                snapshot.carrier(connection.local, connection.remote, connection.vrf)
        {
            connection.carrier = Some(carrier);
        }
    }

    /// The live connection's interface is down in `snapshot` and the peer is
    /// eBGP, so the session closes. No side effects.
    fn live_link_down(&self, snapshot: &LinkSnapshot) -> Option<LinkDown> {
        self.read_half.as_ref()?;
        let connection = self.connection.as_ref()?;
        if !self.peer_is_ebgp() {
            return None;
        }
        snapshot.connection_down(
            connection.local,
            connection.remote,
            connection.vrf,
            connection.carrier,
        )
    }

    /// The eBGP connection whose routes are retained under GR/LLGR, when its
    /// interface is down in `snapshot`. No side effects.
    fn retained_link_down(
        &self,
        snapshot: &LinkSnapshot,
    ) -> Option<(super::RetainedConnection, LinkDown)> {
        let retained = self.gr_retained_connection.get().filter(|r| r.ebgp)?;
        let connection = retained.connection?;
        let down = snapshot.connection_down(
            connection.local,
            connection.remote,
            connection.vrf,
            connection.carrier,
        )?;
        Some((retained, down))
    }

    /// Close the connection from this side without a NOTIFICATION and give
    /// the FSM the transport failure, so the session leaves its state at
    /// once: an Established one goes down through `SessionDown` (`PeerDown`,
    /// or Graceful Restart retention as for any transport loss) and then
    /// reconnects. Closing the socket alone would leave the FSM where it was,
    /// with the read arm disabled and a cleanly exited writer, until the hold
    /// timer; with a hold time of zero, for good. The writer is aborted and
    /// joined, so no later writer exit can refer to this connection.
    pub(super) async fn fail_connection_locally(&mut self, cause: String) {
        if self.fsm.state() == SessionState::Established {
            self.latch_local_no_notification();
        }
        self.record_transport_cause(cause);
        self.abort_connection().await;
        self.handle_tcp_disconnect();
        self.drive_fsm(Event::TcpConnectionFails).await;
    }

    /// This side ends an Established session without a NOTIFICATION.
    pub(super) fn latch_local_no_notification(&mut self) {
        self.last_down_reason = Some(PeerDownReason::LocalNoNotification(
            super::AUTOMATIC_STOP_FSM_EVENT,
        ));
        self.session_telemetry_metric_lease
            .latch_down_reason(SessionDownReason::LocalNoNotification);
    }

    /// Run the check the FSM asked for when the peer's ASN became known.
    pub(super) async fn run_due_link_check(&mut self) {
        if std::mem::take(&mut self.link_check_due) {
            self.handle_check_links().await;
        }
    }

    /// Discard everything still queued toward the dead link. Unlike ordinary
    /// closes, which let the writer drain so a NOTIFICATION or final UPDATE
    /// reaches the peer, the writer is aborted and joined here, and the
    /// socket is closed with a zero linger (RST), so no backlog can leave on
    /// the old connection when carrier returns.
    async fn abort_connection(&mut self) {
        if let Some(read_half) = self.read_half.as_ref() {
            let _ = socket2::SockRef::from(read_half.as_ref()).set_linger(Some(Duration::ZERO));
        }
        if let Some(join) = self.writer_join.take() {
            join.abort();
            let _ = join.await;
        }
    }

    /// An earlier TCP connection failed first and its routes are held under
    /// GR/LLGR: if that connection's interface is down now, purge them rather
    /// than wait for retention to expire.
    fn purge_retained_if_link_down(&mut self, snapshot: &LinkSnapshot) {
        let Some((retained, down)) = self.retained_link_down(snapshot) else {
            return;
        };
        warn!(
            peer = %self.peer_label,
            interface = %down.ifname,
            ifindex = down.ifindex,
            reason = down.cause.as_str(),
            "fast external failover: interface down, purging routes retained from the lost connection"
        );
        self.gr_retained_connection.set(None);
        self.set_last_error(down.teardown_cause());
        let _ = self.send_to_rib(RibUpdate::PeerDown {
            peer: self.rib_peer(),
            session_id: retained.session_id,
        });
    }

    /// Handle a hold-timer expiry observed by the select loop.
    ///
    /// ADR-0078 rule 3: pending unprocessed input counts as peer
    /// liveness. A session task that parked on a blocking RIB delivery
    /// resumes with its hold deadline possibly in the past while the
    /// peer's KEEPALIVEs sit unread in the socket — expiring then would
    /// blame the peer for our own backpressure. If at least one
    /// complete BGP frame is pending (in the read buffer, or readable
    /// from the socket right now), process the buffer — the FSM re-arms
    /// the hold timer per message — and re-arm manually if processing
    /// left the timer stopped.
    ///
    /// Liveness is counted in complete frames, not raw bytes. RFC 4271
    /// §4.4/§8 resets the hold timer on receipt of a complete message;
    /// a received-but-unprocessed complete frame is therefore liveness
    /// under our own backpressure stall, but a permanently incomplete
    /// frame is not — counting raw bytes would let a peer that hangs
    /// mid-frame while its kernel keeps acknowledging (half a BGP header, then
    /// silence) re-arm forever and hold a zombie session open. FRR's
    /// equivalent rule likewise counts parsed packets. Only a peer with
    /// no complete frame outstanding expires.
    ///
    /// While RIB-bound messages are held for a full channel, input is
    /// deliberately left unprocessed, so liveness cannot be proven from it;
    /// see [`Self::renew_parked_hold`] for the bounded policy used then.
    ///
    /// A spent ingest budget alone also leaves input unprocessed, but the
    /// channel has room, so liveness is judged from the input itself: the
    /// expiry admits one complete pending frame past the gate and the FSM
    /// re-arms from it as from any received message. The overdraft is one
    /// PDU per hold time. With no complete frame pending the peer has been
    /// silent and the hold timer expires.
    ///
    /// Frames already received say nothing about a peer that has since gone
    /// away, so those admissions are bounded too: after
    /// [`MAX_GATE_HOLD_ADMISSIONS`] consecutive ones with the gate never
    /// reopening, the wait continues under the bounded full-channel policy.
    pub(super) async fn handle_hold_timer_expiry(&mut self) {
        // An inbound GTSM session whose read arm is gated awaiting a
        // hop-count-verified ACK for our outbound OPEN must never inspect or
        // admit pipelined bytes from the receive buffer on hold expiry.
        if self.gtsm_read_gated() {
            debug!(
                peer = %self.peer_label,
                "hold timer expired while awaiting GTSM-filtered ACK for outbound OPEN; tearing down without reading pipelined input"
            );
            self.drive_fsm(Event::HoldTimerExpires).await;
            return;
        }
        // Held only for the fleet-wide bound, with channel room, the session
        // waits for the RIB's pace like one behind its own spent budget, and
        // takes the gate's rule below; only a full channel is the bounded
        // overload policy.
        let fleet_only = self.held_for_fleet_only();
        if !self.rib_backlog.is_empty() && !fleet_only {
            self.renew_parked_hold_or_close().await;
            return;
        }
        let pending = match self.take_pending_input() {
            SocketInput::Bytes(_) => true,
            SocketInput::Empty => false,
            // The peer closed the connection, or it failed, behind input
            // this session left unread. That is a TCP failure, not a silent
            // peer: RFC 4724 retains a restarting peer's routes for it,
            // where a hold expiry without the RFC 8538 N bit flushes them.
            SocketInput::Closed(result) => {
                self.end_unread_connection(result).await;
                return;
            }
        };
        if pending {
            let read_before = self.read_buf.buf.len();
            if self.ingest_gate_closed || fleet_only {
                // The live budget, not the stored gate: a budget the RIB has
                // just returned is not a stall.
                if self.gate_hold_admissions >= MAX_GATE_HOLD_ADMISSIONS
                    && (fleet_only
                        || self
                            .ingest_budget
                            .as_ref()
                            .is_some_and(|budget| budget.gate_closed(true)))
                {
                    self.renew_parked_hold_or_close().await;
                    return;
                }
                self.gate_hold_admissions = self.gate_hold_admissions.saturating_add(1);
            }
            self.process_buffered_input(super::io::Admit::OnePastGate)
                .await;
            // Past a fleet-only hold, an expiry that admitted nothing (the
            // next frame waits for a queued refresh correction) proves no
            // liveness and spends no admission: it takes the bounded
            // full-channel policy instead.
            if fleet_only && self.read_buf.buf.len() == read_before && self.read_half.is_some() {
                self.gate_hold_admissions = self.gate_hold_admissions.saturating_sub(1);
                self.renew_parked_hold_or_close().await;
                return;
            }
            // Processing may have torn the session down (the pending
            // frame was a NOTIFICATION, or failed decode): the FSM has
            // already stopped the hold timer and closed the connection
            // (read half dropped). Re-arming then would plant a hold
            // timer on the dead session; when it fired in Idle, the
            // FSM would flag it as a stale-timer daemon bug and log a
            // spurious warning. Take the silent path instead.
            if self.read_half.is_none() {
                debug!(
                    peer = %self.peer_label,
                    "session torn down while processing pending input; skipping hold re-arm"
                );
                return;
            }
            self.metrics
                .record_hold_timer_rearmed_pending_input(&self.peer_label);
            debug!(
                peer = %self.peer_label,
                "hold timer expired with unprocessed peer input pending; re-arming instead"
            );
            if self.timers.hold.is_none()
                && let Some(secs) = self.timers.last_hold_secs
            {
                self.timers.start(rustbgpd_fsm::TimerType::Hold, secs);
            }
            return;
        }
        self.drive_fsm(Event::HoldTimerExpires).await;
    }

    /// A hold expiry while peer input waits for the RIB under the bounded
    /// policy of [`Self::renew_parked_hold`]: re-arm the hold timer, or close
    /// the session with Cease/Out of Resources once the policy is spent. A
    /// probe that finds the connection closed or failed ends the session as
    /// that TCP failure instead, as the read arm would have.
    async fn renew_parked_hold_or_close(&mut self) {
        let renewed = match self.renew_parked_hold() {
            Ok(renewed) => renewed,
            Err(result) => {
                self.end_unread_connection(result).await;
                return;
            }
        };
        if renewed {
            self.metrics
                .record_hold_timer_rearmed_pending_input(&self.peer_label);
            debug!(
                peer = %self.peer_label,
                renewals = self.parked_hold_renewals,
                "hold timer expired while input waits for the RIB; re-arming instead"
            );
            if self.timers.hold.is_none()
                && let Some(secs) = self.timers.last_hold_secs
            {
                self.timers.start(rustbgpd_fsm::TimerType::Hold, secs);
            }
        } else {
            warn!(
                peer = %self.peer_label,
                renewals = self.parked_hold_renewals,
                "RIB admission stalled past local budget; sending Cease/Out-of-Resources and tearing down"
            );
            self.trigger_outbound_out_of_resources_teardown(
                crate::handle::SessionFailureCause::RibAdmissionStalled,
            );
        }
    }

    /// The one way a session ends when a hold expiry finds its connection
    /// closed or failed while input was left unread (held for a full RIB
    /// channel, or behind the ingest gate): as if the input had been read
    /// when it arrived. The read arm processes every complete frame before
    /// it sees the end of the stream, so the same happens here, in order and
    /// past the gate and any held messages, before the TCP failure:
    ///
    /// - a NOTIFICATION the peer sent before closing takes the received
    ///   NOTIFICATION path and ends the session itself. RFC 4724 retains a
    ///   restarting peer's routes on TCP failure only; after a NOTIFICATION
    ///   they are kept only with the RFC 8538 N bit, and never after a Hard
    ///   Reset;
    /// - UPDATEs ahead of it, or ahead of the close, reach the RIB first:
    ///   routes then retained as stale are the peer's last advertisements.
    ///
    /// The session end joins the RIB messages those frames produced, behind
    /// any already held. What is processed past the gate is bounded by the
    /// read buffer, once per connection.
    async fn end_unread_connection(&mut self, result: std::io::Result<usize>) {
        self.process_buffered_input(super::io::Admit::All).await;
        // Still connected: no buffered frame ended the session.
        if self.read_half.is_some() {
            self.handle_tcp_read_result(result).await;
        }
    }

    /// Local-overload policy for a hold expiry while RIB-bound messages are
    /// held, or after [`MAX_GATE_HOLD_ADMISSIONS`] behind the ingest gate.
    /// Input is deliberately left unprocessed then, so it proves
    /// nothing about the peer's liveness; renewals are bounded instead,
    /// counted since the last peer PDU processed:
    ///
    /// - the first renewal is granted for the wait itself, even when only
    ///   part of a frame is buffered;
    /// - each later one needs newly read bytes from one bounded probe, or a
    ///   read buffer already full of unprocessed input. A socket read cannot
    ///   tell fresh arrivals from data already queued, which is acceptable
    ///   only because both the renewals and the bytes are bounded;
    /// - after [`MAX_PARKED_HOLD_RENEWALS`], the caller closes the session
    ///   with Cease/Out of Resources.
    ///
    /// Probes stop once the read buffer holds two maximum-size messages,
    /// whatever the wait, so repeated waits cannot grow it. Processing a
    /// peer PDU resets the count; a wait that our own message starts does
    /// not, so it cannot buy a silent peer more time.
    ///
    /// `Err` carries the read result of a probe that found the connection
    /// closed or failed. Every expiry after the first probes while the
    /// buffer has room, the one that would close the session included.
    fn renew_parked_hold(&mut self) -> Result<bool, std::io::Result<usize>> {
        let spent = self.parked_hold_renewals;
        if spent > 0 {
            let fresh = self.read_buf.buf.len() >= self.parked_input_cap()
                || match self.probe_parked_input() {
                    SocketInput::Bytes(_) => true,
                    SocketInput::Empty => false,
                    SocketInput::Closed(result) => return Err(result),
                };
            if spent >= MAX_PARKED_HOLD_RENEWALS || !fresh {
                return Ok(false);
            }
        }
        self.parked_hold_renewals += 1;
        Ok(true)
    }

    /// Unprocessed input the parked probes may accumulate: two maximum-size
    /// messages (8 KiB, or 128 KiB with RFC 8654).
    fn parked_input_cap(&self) -> usize {
        2 * usize::from(self.read_buf.max_message_len())
    }

    /// Read at most one [`PARKED_HOLD_PROBE`] from the socket into the read
    /// buffer, without taking it past [`Self::parked_input_cap`].
    fn probe_parked_input(&mut self) -> SocketInput {
        let room = self
            .parked_input_cap()
            .saturating_sub(self.read_buf.buf.len())
            .min(PARKED_HOLD_PROBE);
        let Some(read_half) = self.read_half.as_ref().filter(|_| room > 0) else {
            return SocketInput::Empty;
        };
        let mut probe = [0u8; PARKED_HOLD_PROBE];
        let found = SocketInput::of(read_half.try_read(&mut probe[..room]));
        if let SocketInput::Bytes(read) = found {
            self.read_buf.buf.extend_from_slice(&probe[..read]);
        }
        found
    }

    /// [`SocketInput::Bytes`] when at least one complete BGP frame is pending: in the
    /// read buffer, or completed by bytes readable from the socket
    /// right now (pulled into the buffer non-blockingly so the caller
    /// can process them).
    ///
    /// Completeness — `buf.len() >= length` for the header's declared
    /// length — is the only check; marker/length validation stays with
    /// the codec on the normal read path (a malformed header counts as
    /// processable: the parser resolves it as a NOTIFICATION once
    /// processing resumes). A partial frame is NOT liveness — see
    /// [`Self::handle_hold_timer_expiry`]. A connection found closed or
    /// failed before a frame completes is reported as such, not as silence.
    fn take_pending_input(&mut self) -> SocketInput {
        if self.read_buf.has_complete_frame() {
            return SocketInput::Bytes(0);
        }
        let Some(read_half) = self.read_half.as_ref() else {
            return SocketInput::Empty;
        };
        // Drain everything the kernel has buffered, not one probe's
        // worth: with Extended Messages (RFC 8654) a complete frame can
        // be up to 65535 bytes, so a single 4096-byte read could leave
        // a complete frame split between our buffer and the kernel's
        // and wrongly expire a live peer. Bounded by the kernel receive
        // buffer; stops early once a complete frame is found.
        let mut tmp = [0u8; 4096];
        loop {
            match SocketInput::of(read_half.try_read(&mut tmp)) {
                SocketInput::Bytes(n) => {
                    self.read_buf.buf.extend_from_slice(&tmp[..n]);
                    if self.read_buf.has_complete_frame() {
                        return SocketInput::Bytes(n);
                    }
                }
                // The kernel buffer is drained without a complete frame
                // (the hold expiry stands), or the connection is gone.
                other => return other,
            }
        }
    }

    /// Feed an event into the FSM and execute the resulting actions.
    ///
    /// Uses an iterative loop to avoid async recursion: actions that
    /// produce follow-up events (like TCP connect or send failure)
    /// queue them for the next iteration.
    pub(super) async fn drive_fsm(&mut self, initial_event: Event) {
        self.drive_fsm_with_notification(initial_event, None).await;
    }

    /// Preserve the FSM's teardown actions while supplying a transport-level
    /// diagnostic or a more specific configuration Cease.
    pub(super) async fn drive_fsm_with_notification(
        &mut self,
        initial_event: Event,
        mut notification: Option<rustbgpd_wire::NotificationMessage>,
    ) {
        let mut pending = vec![initial_event];

        while let Some(event) = pending.pop() {
            debug!(
                peer = %self.peer_label,
                session_id = self.session_identity.id,
                tcp_local = self.connection.map(|c| tracing::field::display(c.local)),
                tcp_remote = self.connection.map(|c| tracing::field::display(c.remote)),
                state = %self.fsm.state(),
                event = event.name(),
                "FSM event"
            );
            // RFC 8538 §5.1, §5.2: under the N bit, these Ceases end the
            // session for good, so they go out as a Hard Reset wrapping the
            // original code, subcode and data (with any shutdown
            // communication). A stop for a peer expected back stays plain.
            let hard_reset = (matches!(&event, Event::BfdDown | Event::AdministrativeReset { .. })
                || (matches!(&event, Event::ManualStop { .. }) && self.hard_reset_teardown))
                && self
                    .negotiated
                    .as_deref()
                    .or(self.fsm.negotiated())
                    .is_some_and(|negotiated| negotiated.peer_notification_gr);
            let actions = self.fsm.handle_event(event.clone());
            // The FSM changes state only here.
            self.established.publish(
                self.fsm.state() == SessionState::Established,
                self.fsm
                    .negotiated()
                    .is_some_and(|negotiated| self.restart_negotiated(negotiated)),
            );
            let mut actions = self.hold_keepalive_for_collision_verdict(actions);
            if let Some(replacement) = notification.take()
                && let Some(Action::SendNotification(original)) = actions
                    .iter_mut()
                    .find(|action| matches!(action, Action::SendNotification(_)))
            {
                *original = replacement;
            }
            if hard_reset {
                for action in &mut actions {
                    if let Action::SendNotification(notification) = action
                        && notification.code == NotificationCode::Cease
                    {
                        let mut hard_reset_data = Vec::with_capacity(notification.data.len() + 2);
                        hard_reset_data.push(NotificationCode::Cease.as_u8());
                        hard_reset_data.push(notification.subcode);
                        hard_reset_data.extend_from_slice(&notification.data);
                        *notification = rustbgpd_wire::NotificationMessage::new(
                            NotificationCode::Cease,
                            cease_subcode::HARD_RESET,
                            Bytes::from(hard_reset_data),
                        );
                    }
                }
            }
            if notification_teardown_event(&event, &actions) {
                self.notification_teardown = true;
            }
            if hard_reset_notification_in_actions(&actions) {
                self.sent_hard_reset = true;
            }
            let open_detail = open_rejection_detail_for_batch(&event, &actions, &self.config.peer);
            // Classify before executing the batch: some FSM paths publish
            // SessionDown before their SendNotification action. This observes
            // the batch without changing protocol action order.
            let down_reason = session_down_reason_for_batch(&event, &actions);
            if let Some(reason) = down_reason {
                self.session_telemetry_metric_lease
                    .latch_down_reason(reason);
            }
            self.batch_reconnect = self.reconnect_for_batch(&event, down_reason);
            let follow_up = self
                .execute_actions_with_open_detail(actions, open_detail.as_deref())
                .await;
            pending.extend(follow_up);
        }
    }

    /// Execute a batch of FSM actions, returning any follow-up events.
    pub(super) async fn execute_actions(&mut self, actions: Vec<Action>) -> Vec<Event> {
        self.execute_actions_with_open_detail(actions, None).await
    }

    /// Execute a batch of FSM actions, returning any follow-up events.
    ///
    /// Follow-up events arise from TCP connect results and send failures.
    #[expect(
        clippy::too_many_lines,
        reason = "central FSM action interpreter is kept together to preserve ordering invariants"
    )]
    async fn execute_actions_with_open_detail(
        &mut self,
        actions: Vec<Action>,
        open_detail: Option<&str>,
    ) -> Vec<Event> {
        let mut follow_up = Vec::new();
        // Decode-error batches can put SessionDown before SendNotification.
        // Prepare its final bytes while peer receive limits and BMP context
        // still exist, after drive_fsm has applied any notification wrapping.
        let notification_limit = self.outbound_max_message_len();
        let mut notification_pdu = actions.iter().find_map(|action| {
            if let Action::SendNotification(notification) = action {
                let (notification, _) = fit_notification(notification.clone(), notification_limit);
                Some(
                    rustbgpd_wire::encode_message_with_limit(
                        &Message::Notification(notification),
                        notification_limit,
                    )
                    .map(bytes::BytesMut::freeze),
                )
            } else {
                None
            }
        });
        if self.bmp_tx.is_some()
            && let Some(Ok(pdu)) = &notification_pdu
        {
            self.last_down_reason = Some(PeerDownReason::LocalNotification(pdu.clone()));
        }

        for action in actions {
            match action {
                Action::SendOpen(mut open) => {
                    self.apply_local_gr_restart_state(&mut open);
                    let msg = Message::Open(open);
                    let max_len = self.outbound_max_message_len();
                    let encoded = match rustbgpd_wire::encode_message_with_limit(&msg, max_len) {
                        Ok(buf) => buf.freeze(),
                        Err(e) => {
                            warn!(peer = %self.peer_label, error = %e, "failed to encode OPEN");
                            self.handle_tcp_disconnect();
                            follow_up.push(Event::TcpConnectionFails);
                            return follow_up;
                        }
                    };
                    // RFC 8654 §4: our OPEN advertises Extended Message
                    // unconditionally, so accept up to 65535 octets from the
                    // moment the OPEN is on the wire - including a large
                    // Cease while the peer is still in OpenConfirm. The
                    // buffer still grows only as bytes arrive.
                    self.read_buf
                        .set_max_message_len(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN);
                    // Cache raw OPEN PDU for BMP Peer Up
                    self.local_open_pdu = Some(encoded.clone());
                    let gtsm_baseline = if self.inbound_gtsm_gate_pending {
                        self.inbound_gtsm_gate_pending = false;
                        match self.prepare_inbound_gtsm_open_ack_baseline() {
                            Ok(baseline) => Some(baseline),
                            Err(e) => {
                                warn!(
                                    peer = %self.peer_label,
                                    error = %e,
                                    "failed to arm inbound GTSM OPEN-ACK gate; closing connection"
                                );
                                self.handle_tcp_disconnect();
                                follow_up.push(Event::TcpConnectionFails);
                                return follow_up;
                            }
                        }
                    } else {
                        None
                    };
                    let open_len = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
                    // Both passive opens (including collision candidates) and
                    // completed dials may have waited since scope admission.
                    if self.config.link_local_interface().is_some()
                        && !self
                            .config
                            .link_state
                            .bfd_permits_open(self.config.peer_scope_id)
                    {
                        debug!(peer = %self.peer_label, "BFD no longer permits OPEN");
                        self.handle_tcp_disconnect();
                        follow_up.push(Event::TcpConnectionFails);
                        return follow_up;
                    }
                    if let Err(e) = self.enqueue_priority_encoded(&msg, encoded) {
                        connection_log!(self, warn, peer = %self.peer_label, error = %e, "failed to send OPEN");
                        self.handle_tcp_disconnect();
                        follow_up.push(Event::TcpConnectionFails);
                        return follow_up;
                    }
                    if let Some(baseline_bytes_acked) = gtsm_baseline {
                        self.arm_gtsm_open_ack_gate(baseline_bytes_acked, open_len);
                    }
                    self.metrics.record_message_sent(&self.peer_label, "open");
                }
                Action::SendKeepalive => {
                    if let Err(e) = self.enqueue_priority(&Message::Keepalive) {
                        connection_log!(self, warn, peer = %self.peer_label, error = %e, "failed to send KEEPALIVE");
                        self.handle_tcp_disconnect();
                        follow_up.push(Event::TcpConnectionFails);
                        return follow_up;
                    }
                    self.metrics
                        .record_message_sent(&self.peer_label, "keepalive");
                }
                Action::SendNotification(notif) => {
                    let (notif, omitted) = fit_notification(notif, notification_limit);
                    if omitted > 0 {
                        warn!(
                            peer = %self.peer_label,
                            limit = notification_limit,
                            omitted,
                            "NOTIFICATION exceeds the peer's receive limit; omitting data"
                        );
                    }
                    let code = notif.code;
                    let subcode = notif.subcode;
                    let shutdown_reason =
                        match rustbgpd_wire::notification::extract_shutdown_communication(&notif) {
                            Ok(reason) => reason.map(str::to_owned),
                            Err(error) => {
                                warn!(
                                    peer = %self.peer_label,
                                    direction = "sent",
                                    code = code.as_u8(),
                                    subcode,
                                    error_category = error.category(),
                                    "ignored malformed BGP shutdown communication"
                                );
                                None
                            }
                        };
                    self.log_notification(
                        SessionNotificationDirection::Sent,
                        &notif,
                        shutdown_reason.as_deref().or(open_detail),
                    );
                    self.record_notification_cause_with_detail(
                        SessionNotificationDirection::Sent,
                        &notif,
                        shutdown_reason.as_deref(),
                        open_detail,
                    );
                    // RFC 8538: track outbound Hard Reset to bypass GR
                    if code == NotificationCode::Cease && subcode == cease_subcode::HARD_RESET {
                        self.sent_hard_reset = true;
                    }
                    let msg = Message::Notification(notif);
                    let encoded = notification_pdu.take().unwrap_or_else(|| {
                        rustbgpd_wire::encode_message_with_limit(&msg, notification_limit)
                            .map(bytes::BytesMut::freeze)
                    });
                    if let Err(e) = encoded
                        .map_err(crate::TransportError::from)
                        .and_then(|pdu| self.enqueue_priority_encoded(&msg, pdu))
                    {
                        connection_log!(self, warn, peer = %self.peer_label, error = %e, "failed to send NOTIFICATION");
                    } else {
                        self.record_queued_notification(&msg, shutdown_reason);
                    }
                }
                Action::StartTimer(timer_type, secs) => {
                    debug!(
                        peer = %self.peer_label,
                        timer = ?timer_type,
                        secs,
                        "start timer"
                    );
                    // ADR-0078: the keepalive cadence is owned by the
                    // writer task, not the session select loop — a session
                    // parked on a blocking RIB delivery must keep feeding
                    // the peer's hold timer. The FSM's timer semantics are
                    // unchanged; only the executor differs.
                    if timer_type == rustbgpd_fsm::TimerType::Keepalive {
                        if let Some(tx) = &self.writer_keepalive_tx {
                            let interval =
                                (secs > 0).then(|| std::time::Duration::from_secs(u64::from(secs)));
                            let _ = tx.send(interval);
                        }
                    } else {
                        self.timers.start(timer_type, secs);
                    }
                }
                Action::StopTimer(timer_type) => {
                    debug!(peer = %self.peer_label, timer = ?timer_type, "stop timer");
                    if timer_type == rustbgpd_fsm::TimerType::Keepalive {
                        if let Some(tx) = &self.writer_keepalive_tx {
                            let _ = tx.send(None);
                        }
                    } else {
                        self.timers.stop(timer_type);
                    }
                }
                Action::InitiateTcpConnection => {
                    if let Some(event) = self.start_without_dialing() {
                        follow_up.push(event);
                    } else {
                        self.start_connect_attempt();
                    }
                }
                Action::CloseTcpConnection => {
                    self.close_tcp();
                }
                Action::StateChanged { old, new } => {
                    // The start of a passive session, which asks for no dial.
                    if old == SessionState::Idle && new == SessionState::Active {
                        follow_up.extend(self.start_without_dialing());
                    }
                    // Only Established input reaches the per-session route
                    // tables, and every FSM exit from Established emits
                    // SessionDown first, which clears them and withdraws the
                    // routes. A non-empty table here would leave routes in
                    // the RIB with no PeerDown to remove them.
                    debug_assert!(
                        new != SessionState::Idle || self.known_prefix_count() == 0,
                        "session reached Idle holding imported routes without SessionDown"
                    );
                    // Negotiation stops the initial Hold timer here. Do not
                    // wait for Established: the remote KEEPALIVE may never arrive.
                    // A refused socket option fails closed after this
                    // transition's observers below, so OpenConfirm is still
                    // published; the connection is abandoned afterwards.
                    #[cfg(target_os = "linux")]
                    let mut tcp_liveness_failed = false;
                    #[cfg(target_os = "linux")]
                    if new == SessionState::OpenConfirm
                        && self
                            .fsm
                            .negotiated()
                            .is_some_and(|negotiated| negotiated.hold_time == 0)
                    {
                        let armed = self
                            .read_half
                            .as_ref()
                            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))
                            .and_then(|half| {
                                crate::socket_opts::arm_zero_hold_liveness(half.as_ref())
                            });
                        if let Err(error) = armed {
                            warn!(
                                peer = %self.peer_label,
                                error = %error,
                                "failed to configure TCP liveness for negotiated hold time zero"
                            );
                            self.record_transport_cause(format!(
                                "TCP liveness socket options failed with negotiated hold time 0: \
                                 {error}"
                            ));
                            tcp_liveness_failed = true;
                        }
                    }

                    if matches!(new, SessionState::Idle | SessionState::Active)
                        || old == SessionState::Idle
                    {
                        // Facts about how this connection ended. SessionDown
                        // consumes them before an Established exit reaches
                        // Idle; a pre-Established exit (to Idle, or to Active
                        // on a TCP failure in Connect or OpenSent) has no
                        // SessionDown, and they must not decide the next
                        // session's Graceful Restart retention or BMP Peer
                        // Down reason. A writer's send-hold expiry can still
                        // arrive in Idle, after this reset, so starting the
                        // next session (`old == Idle`) clears them again. The
                        // route tables are deliberately not cleared here:
                        // they are written only in Established, and clearing
                        // them without a PeerDown would hide a leak (see
                        // above).
                        self.last_down_reason = None;
                        self.notification_teardown = false;
                        self.received_hard_reset = false;
                        self.sent_hard_reset = false;
                        self.suppress_gr_retention = false;
                    }
                    self.session_telemetry_metric_lease.set_state(new);
                    if new != SessionState::OpenConfirm && self.collision_verdict_pending() {
                        // A claim outlives the connection: until activation,
                        // the claimed session may be the neighbor's only one.
                        self.collision_hold =
                            if matches!(self.collision_hold, CollisionHold::Claimed(_)) {
                                CollisionHold::Reserved
                            } else {
                                CollisionHold::Armed
                            };
                        self.collision_verdict_timer = None;
                    }
                    // An unpromoted candidate's accepted connection is gone for
                    // good; a reconnect would be a different connection.
                    if new == SessionState::Idle
                        && !matches!(self.collision_hold, CollisionHold::Released)
                    {
                        self.collision_candidate_lost = true;
                    }
                    if new == SessionState::Established {
                        self.config.quiet_connection = false;
                        if let Some(quiet) = &self.writer_quiet {
                            quiet.store(false, Ordering::Relaxed);
                        }
                    }
                    connection_log!(
                        self,
                        info,
                        peer = %self.peer_label,
                        session_id = self.session_identity.id,
                        tcp_local = self.connection.map(|c| tracing::field::display(c.local)),
                        tcp_remote = self.connection.map(|c| tracing::field::display(c.remote)),
                        from = old.as_str(),
                        to = new.as_str(),
                        "session state changed"
                    );
                    self.metrics.record_state_transition(
                        &self.peer_label,
                        old.as_str(),
                        new.as_str(),
                    );
                    if old == SessionState::Established {
                        self.config.neighbor_counters.record_flap();
                    }
                    // The peer's ASN is known from its OPEN now: judge the
                    // connection once against the current link state, so an
                    // accept-any eBGP peer whose interface went down while
                    // the manager could not yet classify it is still caught.
                    if matches!(new, SessionState::OpenConfirm | SessionState::Established) {
                        self.link_check_due = true;
                    }

                    // Publish operator-facing lifecycle state changes over one
                    // bounded channel per session so PeerManager can preserve
                    // per-session order. Constructors without that optional
                    // channel intentionally emit no lifecycle notification.
                    // The cause is captured by this transition, never re-read
                    // later from `last_error`: retries overwrite that slot and
                    // a local stop leaves an older cause in it.
                    let teardown_cause = self.teardown_cause.take();
                    let teardown_cause = (old == SessionState::Established
                        && new != SessionState::Established)
                        .then(|| {
                            teardown_cause
                                .unwrap_or_else(|| super::CLOSED_WITHOUT_NOTIFICATION.to_owned())
                        });
                    if let Some(cause) = &teardown_cause {
                        info!(peer = %self.peer_label, cause = cause.as_str(), "session down");
                    }
                    self.primary_state_reported =
                        self.try_send_lifecycle_state_changed(Some(old), new, teardown_cause);

                    // Notify PeerManager for lossless collision detection.
                    // Read from the FSM's negotiated (set at OpenConfirm),
                    // not self.negotiated (set later at SessionEstablished).
                    // Uses unbounded channel so notifications are never dropped
                    // and never block (avoids deadlock with QueryState).
                    if let Some(ref notify_tx) = self.session_notify_tx {
                        if new == SessionState::OpenConfirm
                            && let Some(neg) = self.fsm.negotiated()
                            && let Err(e) = notify_tx.send(SessionNotification::OpenReceived {
                                session_id: self.session_identity.id,
                                role: self.session_identity.role,
                                peer_addr: self.peer_ip,
                                remote_router_id: neg.peer_router_id,
                                peer_asn: neg.peer_asn,
                                graceful_restart: neg.peer_capabilities.iter().any(|capability| {
                                    matches!(
                                        capability,
                                        rustbgpd_wire::Capability::GracefulRestart { .. }
                                    )
                                }),
                            })
                        {
                            warn!(
                                peer = %self.peer_label,
                                error = %e,
                                "failed to send OpenReceived notification"
                            );
                        } else if new == SessionState::Idle
                            && let Err(e) = notify_tx.send(SessionNotification::BackToIdle {
                                session_id: self.session_identity.id,
                                role: self.session_identity.role,
                                peer_addr: self.peer_ip,
                            })
                        {
                            warn!(
                                peer = %self.peer_label,
                                error = %e,
                                "failed to send BackToIdle notification"
                            );
                        }
                    }

                    // The socket liveness options were refused. Fail the
                    // connection only now that OpenConfirm's observers have
                    // run, and emit no further state from this turn.
                    #[cfg(target_os = "linux")]
                    if tcp_liveness_failed {
                        self.abort_connection().await;
                        self.handle_tcp_disconnect();
                        follow_up.push(Event::TcpConnectionFails);
                        return follow_up;
                    }

                    // RFC 4271 sends OpenSent to Active on TCP loss. A dynamic
                    // member or an unclaimed collision candidate owns only this
                    // socket. Stop in the same turn to cancel ConnectRetry and
                    // publish BackToIdle before a claim can succeed. A claimed
                    // static candidate inherits the primary's retry duty.
                    if old == SessionState::OpenSent
                        && matches!(new, SessionState::Active | SessionState::Idle)
                        && (self.config.accepted_dynamic_range.is_some()
                            || matches!(self.collision_hold, CollisionHold::Armed))
                    {
                        self.stop_requested = true;
                        if new == SessionState::Active {
                            follow_up.push(Event::ManualStop { reason: None });
                        }
                    }

                    // Auto-restart: when the FSM falls back to Idle after
                    // a connection failure (not operator-initiated), start
                    // a deferred reconnect timer. This avoids a hot loop
                    // when the peer persistently fails (e.g., ASN mismatch).
                    // A neighbor accepted from a range is never dialed, so it
                    // has no reconnect to wait for.
                    if new == SessionState::Idle
                        && !self.stop_requested
                        && self.config.accepted_dynamic_range.is_none()
                    {
                        let delay = self.idle_reconnect_delay_secs();
                        debug!(
                            peer = %self.peer_label,
                            delay_secs = delay,
                            notification_failures = self.notification_idle_failures,
                            outbound_only_failures = self.outbound_only_failures,
                            "scheduling reconnect"
                        );
                        self.reconnect_timer = Some(Box::pin(tokio::time::sleep(
                            crate::timer::jittered(Duration::from_secs(u64::from(delay))),
                        )));
                    }
                }
                Action::SessionEstablished(legacy_negotiated) => {
                    if self.established.registration().promotion_committed() {
                        self.session_telemetry_metric_lease.claim_outbound();
                    }
                    self.adopt_diagnostic_settings();
                    // A replaced session may have left its series behind.
                    self.metrics
                        .set_import_retained_routes(&self.peer_label, None);
                    self.retained_routes_published = None;
                    // The new session takes over from any GR-retained one.
                    // During local restart the RIB may hold restored routes even
                    // without a predecessor session or a remote restart bit.
                    // A returning dynamic neighbor has no predecessor here:
                    // its RIB identity says whether routes were kept.
                    self.inherited_stale_replay =
                        self.config.rib_peer.take_stale_routes(self.rib_peer())
                            || self.gr_retained_connection.get().is_some()
                            || self.local_gr_restart_active();
                    let session_id = self.session_identity.id;
                    if let Some(boundary) = self.gr_retained_connection.establish(session_id) {
                        let _ = self.send_to_rib(RibUpdate::CaptureRetainedRedial {
                            peer: self.rib_peer(),
                            session_id,
                            boundary,
                        });
                    }
                    let negotiated = if let Some(shared) = self.fsm.negotiated_shared() {
                        debug_assert_eq!(shared.as_ref(), legacy_negotiated.as_ref());
                        drop(legacy_negotiated);
                        shared
                    } else {
                        Arc::from(legacy_negotiated)
                    };
                    let neg = negotiated.as_ref();
                    let peer_asn = neg.peer_asn;
                    info!(
                        peer = %self.peer_label,
                        peer_asn,
                        hold_time = neg.hold_time,
                        keepalive_interval = neg.keepalive_interval,
                        four_octet_as = neg.four_octet_as,
                        link_local_next_hop = neg.link_local_next_hop,
                        "session established"
                    );
                    self.add_path_receive_families = neg.add_path_receive_args().1;

                    // Compute sendable families: start from negotiated,
                    // then for eBGP remove IPv6 unicast if no valid
                    // IPv6 next-hop is available.
                    let is_ebgp = neg.peer_asn != self.config.peer.local_asn;
                    let unnumbered_ipv4_without_enhe = self.is_scoped_link_local_peer()
                        && !neg
                            .extended_nexthop_families
                            .get(&(Afi::Ipv4, Safi::Unicast))
                            .is_some_and(|afi| *afi == Afi::Ipv6);
                    // Negotiated families this session will not export, each
                    // with the reason export explain reports for it.
                    let mut withheld_families = Vec::new();
                    let mut sendable_families = if is_ebgp {
                        let withhold_v6 = self.withholds_ipv6_unicast_export(neg);
                        self.ipv6_unicast_withheld = withhold_v6;
                        if withhold_v6 {
                            // Once per session: the family is withheld before
                            // any route reaches the exact-export probe, so
                            // nothing per route would otherwise show it.
                            warn!(
                                peer = %self.peer_label,
                                family = "ipv6_unicast",
                                reason = ExactExportReason::MissingIpv6NextHop.as_str(),
                                "IPv6 unicast negotiated but withheld from export for this session: \
                                 no usable local IPv6 next hop; set local_ipv6_nexthop to export it"
                            );
                            self.metrics.record_export_family_suppressed(
                                &self.peer_label,
                                "ipv6_unicast",
                                ExactExportReason::MissingIpv6NextHop,
                            );
                            withheld_families.push((
                                (Afi::Ipv6, Safi::Unicast),
                                ExactExportErrorCode::MissingIpv6NextHop,
                            ));
                        }
                        neg.negotiated_families
                            .iter()
                            .filter(|f| !withhold_v6 || **f != (Afi::Ipv6, Safi::Unicast))
                            .copied()
                            .collect()
                    } else {
                        self.ipv6_unicast_withheld = false;
                        neg.negotiated_families.clone()
                    };
                    if unnumbered_ipv4_without_enhe
                        && sendable_families.contains(&(Afi::Ipv4, Safi::Unicast))
                    {
                        sendable_families.retain(|family| *family != (Afi::Ipv4, Safi::Unicast));
                        withheld_families.push((
                            (Afi::Ipv4, Safi::Unicast),
                            ExactExportErrorCode::Ipv4RequiresExtendedNextHop,
                        ));
                    }
                    // The families for which we may send Add-Path, each with
                    // its exact limit. They travel in `PeerUp`, so the first
                    // table already uses them, and a family the session
                    // withholds cannot lower another family's limit.
                    let add_path_send_families: Vec<((Afi, Safi), u32)> = neg
                        .effective_add_path_send_limits
                        .iter()
                        .filter(|(family, _)| {
                            self.config.peer.add_path_send && sendable_families.contains(family)
                        })
                        .map(|(family, limit)| (*family, *limit))
                        .collect();

                    let peer_restart_state = neg.peer_restart_state;
                    // Only a peer to which we advertised GR can help us.
                    // `peer_gr_capable` instead describes retention on *its*
                    // restart and is false for a helper-only OPEN (§3).
                    let peer_gr_helper = self.config.peer.graceful_restart
                        && neg.peer_capabilities.iter().any(|capability| {
                            matches!(
                                capability,
                                rustbgpd_wire::Capability::GracefulRestart { .. }
                            )
                        });
                    let peer_restart_time = neg.peer_restart_time;
                    let peer_gr_families = neg.peer_gr_families.clone();
                    let markers_only = neg.peer_enhanced_route_refresh && !neg.peer_route_refresh;
                    // This value only tells the RIB whether to wait for
                    // BoRR/EoRR after WE request a refresh; we request only
                    // from peers with basic Route Refresh, so an enhanced-only
                    // peer must carry false here.
                    let peer_enhanced_refresh =
                        neg.peer_route_refresh && neg.peer_enhanced_route_refresh;
                    // Rejoin checks the actual tuples, even those with a zero
                    // time that cannot start another retention period (§4.2).
                    let peer_llgr_families = neg.peer_llgr_families.clone();
                    self.negotiated = Some(negotiated);
                    // Sync with the manager's latest stored desired state so a
                    // reconnect (TCP flap or disable/enable) within this task
                    // applies a toggle whose live command timed out. The
                    // manager stores this before sending any command, so
                    // Established never overwrites a live command with an older
                    // value; an already-Established session never reads it.
                    self.advertise_graceful_shutdown =
                        self.desired_graceful_shutdown.load(Ordering::Acquire);
                    // A refresh owed before this connection is moot: every
                    // route is still to come.
                    let _ = self.owed_import_refresh.take();
                    let export_profile = self.publish_export_profile();
                    // Once per session, like the IPv6 family suppression
                    // above: the RIB logs each refused route at DEBUG only,
                    // and this refuses most of an IPv4 table.
                    if export_profile.refuses_local_ipv4_next_hop()
                        && sendable_families.contains(&(Afi::Ipv4, Safi::Unicast))
                    {
                        warn!(
                            peer = %self.peer_label,
                            family = "ipv4_unicast",
                            reason = ExactExportReason::MissingIpv4NextHop.as_str(),
                            "IPv4 unicast routes that need a local next hop are refused for this \
                             session: IPv6 transport without Extended Next Hop has no local IPv4 \
                             address; set the next hop with export policy set_next_hop, or \
                             negotiate Extended Next Hop"
                        );
                    }
                    self.established_at = Some(tokio::time::Instant::now());
                    // Publish the empty/current capacity snapshot only after
                    // this actor owns a live Established session. Collision
                    // candidates remain suppressed until manager promotion.
                    self.sync_max_prefix_capacity_metrics();

                    self.bmp_connection = next_bmp_connection();
                    // Defer monitoring, never RIB registration, on BMP backpressure.
                    self.start_bmp_stream();

                    // Stage the session-bound RFC 9234 role before `PeerUp`:
                    // `PeerUp` synchronously builds the initial Adj-RIB-Out,
                    // whose OTC gate must see the role from its first route.
                    let _ = self.send_to_rib(RibUpdate::SetPeerExportContext {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        local_role: self.config.peer.local_role,
                    });

                    // Stage RFC 7947 §2.3.2 control-community context before
                    // `PeerUp` for the same reason: the initial Adj-RIB-Out
                    // build must already honor the member's steering
                    // communities. Members tag control communities with the
                    // route server's published global ASN, even when a client
                    // peers using a per-neighbor `local_asn` override.
                    let _ = self.send_to_rib(RibUpdate::SetPeerRsControl {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        rs_control_asn: self
                            .config
                            .rs_control_communities
                            .then_some(self.config.peer.global_asn),
                    });

                    // Fence the exact encoder to this transport generation
                    // before `PeerUp` synchronously builds the initial
                    // Adj-RIB-Out. Every resulting envelope must carry a
                    // snapshot captured from this owner.
                    let _ = self.send_to_rib(RibUpdate::SetPeerExportEncoder {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        encoder: self.export_encoder.clone(),
                    });

                    // Hand over the neighbor's export-policy totals before
                    // `PeerUp` builds the initial Adj-RIB-Out, so every export
                    // evaluation for this session counts toward the neighbor.
                    let _ = self.send_to_rib(RibUpdate::SetPeerExportPolicyCounters {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        counters: self.config.neighbor_counters.export_policy().clone(),
                    });

                    // Stage immutable RFC 4724 OPEN context before `PeerUp`.
                    // The restarting-speaker selection gate consumes only the
                    // matching session, so a collision loser cannot satisfy or
                    // reclassify the winner's frozen EoR waiter.
                    let _ = self.send_to_rib(RibUpdate::SetPeerGracefulRestartContext {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        peer_restart_state,
                        peer_gr_helper,
                        peer_restart_time,
                        peer_gr_families,
                        peer_enhanced_refresh,
                        peer_llgr_families,
                        local_llgr_stale_time: self.config.llgr_stale_time,
                    });
                    if markers_only {
                        let _ = self.send_to_rib(RibUpdate::SetPeerEnhancedRouteRefresh {
                            peer: self.rib_peer(),
                            session_id: self.session_identity.id,
                        });
                    }

                    // Stage the peer-group policy context before `PeerUp`
                    // for the same reason as the contexts above: `PeerUp`
                    // builds the initial Adj-RIB-Out synchronously. Every
                    // export evaluation in that dump must already see the
                    // group a group-scoped export rule matches on — sent
                    // afterwards, this dump escaped the filter that every
                    // later update honored. The RIB manager also resolves
                    // this session's inherited outbound prefix maxima from
                    // it (ADR-0113); arriving late would leave a
                    // group-inheriting peer — every accepted dynamic child —
                    // flooding its initial feed unbounded.
                    let _ = self.send_to_rib(RibUpdate::SetPeerPolicyContext {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        peer_group: self.config.peer_group.clone(),
                    });

                    let _ = self.send_to_rib(RibUpdate::SetPeerSourceContext {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        context: std::sync::Arc::new(rustbgpd_rib::update::PeerSourceContext {
                            dampening_admission: self.config.dampening_admission.clone(),
                            peer_interface: self.config.peer_interface.clone(),
                            accepted_dynamic_range: self.config.accepted_dynamic_range.clone(),
                            route_server_client: self.config.route_server_client,
                            exact_export_families: self.config.peer.effective_families(),
                        }),
                    });

                    // Stage post-policy Adj-RIB-In BMP framing before `PeerUp`
                    // so the first table and live events use this session's
                    // negotiated AS4 and Add-Path receive capabilities.
                    if self.config.bmp_rib_in_post && self.bmp_tx.is_some() {
                        let _ = self.send_to_rib(RibUpdate::SetPeerBmpRibInPostContext {
                            peer: self.rib_peer(),
                            session_id: self.session_identity.id,
                            connection_id: self.bmp_connection,
                            four_octet_as: self
                                .negotiated
                                .as_ref()
                                .is_some_and(|n| n.four_octet_as),
                            add_path_receive_families: self.add_path_receive_families.clone(),
                            negotiated_families: self.negotiated_families().to_vec(),
                        });
                    }

                    // Negotiated families this session will not export
                    // still get an empty EoR with the initial dump (RFC 4724
                    // §4.1), so stage them before `PeerUp` builds it.
                    if !withheld_families.is_empty() {
                        let _ = self.send_to_rib(RibUpdate::SetPeerWithheldFamilies {
                            peer: self.rib_peer(),
                            session_id: self.session_identity.id,
                            families: withheld_families,
                        });
                    }

                    // Register with RIB manager for outbound updates
                    let peer_up = RibUpdate::PeerUp {
                        peer: self.rib_peer(),
                        session_id: self.session_identity.id,
                        supersedes: self
                            .established
                            .supersedes()
                            .and_then(std::num::NonZeroU64::new),
                        peer_asn,
                        peer_router_id: self
                            .negotiated
                            .as_ref()
                            .map_or(Ipv4Addr::UNSPECIFIED, |n| n.peer_router_id),
                        outbound_tx: self.outbound_tx.clone(),
                        export_policy: self.export_policy.clone(),
                        sendable_families,
                        is_ebgp,
                        route_reflector_client: self.config.route_reflector_client,
                        sole_neighbor: self.config.sole_neighbor,
                        orr_vantage: self.config.orr_vantage,
                        per_client_best: self.config.per_client_best,
                        interpret_rfc1997: self.config.interpret_rfc1997,
                        add_path_send_families,
                        negotiated_orf_recv: self
                            .negotiated
                            .as_ref()
                            .map(|n| n.negotiated_orf_recv.clone())
                            .unwrap_or_default(),
                        negotiated_llgr_families: export_profile.peer_llgr_families.to_vec(),
                    };
                    let registration = rustbgpd_rib::update::ExportRegistration::new(
                        self.rib_peer(),
                        self.session_identity.id,
                        &self.outbound_tx,
                    );
                    let _ = self.send_to_rib_then(
                        peer_up,
                        super::inbound::OnRibAdmission::Registered(registration),
                    );
                }
                Action::StaleTimerIgnored { state, timer } => {
                    let timer_label = match timer {
                        rustbgpd_fsm::TimerType::ConnectRetry => "connect_retry",
                        rustbgpd_fsm::TimerType::Hold => "hold",
                        rustbgpd_fsm::TimerType::Keepalive => "keepalive",
                        // Non-exhaustive: keep the metric label bounded.
                        _ => "unknown",
                    };
                    warn!(
                        peer = %self.peer_label,
                        state = state.as_str(),
                        timer = timer_label,
                        "ignoring stale timer event — timer should not be running in this state; \
                         daemon-side timer-management bug suspected, session left intact"
                    );
                    self.metrics.record_stale_timer_event(
                        &self.peer_label,
                        state.as_str(),
                        timer_label,
                    );
                }
                Action::RoleMismatchObserved {
                    local_role,
                    remote_role,
                } => {
                    // RFC 9234 OPEN-time Role-Mismatch (NOTIFICATION 2/11). The
                    // surrounding `SendNotification` action drives the wire-
                    // level rejection; here we only emit the bounded metric so
                    // operators can see mismatch rates per (peer, local, remote).
                    let remote_label = received_role_metric_label(&remote_role);
                    // Present only for an unrecognized Role, e.g. `[7]`.
                    let remote_role_raw = match &remote_role {
                        rustbgpd_fsm::ReceivedRole::Unrecognized(raw) => {
                            Some(tracing::field::debug(raw.as_ref()))
                        }
                        _ => None,
                    };
                    connection_log!(
                        self,
                        warn,
                        peer = %self.peer_label,
                        local_role = role_metric_label(local_role),
                        remote_role = remote_label,
                        remote_role_raw,
                        "RFC 9234 role mismatch — rejecting OPEN with NOTIFICATION 2/11"
                    );
                    self.metrics.record_role_mismatch(
                        &self.peer_label,
                        role_metric_label(local_role),
                        remote_label,
                    );
                }
                Action::SessionDown => {
                    // An Established exit logs at its state change below, where
                    // the cause is known: some batches order this action
                    // before the NOTIFICATION that explains it.
                    if self.negotiated.is_none() {
                        info!(peer = %self.peer_label, "session down");
                    }
                    self.session_telemetry_metric_lease.record_down();
                    // A BFD admission hold stopping an unestablished redial is
                    // not the predecessor's failure: leave its retained routes
                    // (and end-retention publication) for BFD Down or the GR
                    // timer to end.
                    let preserve_retention = self.preserve_retained_on_bfd_withhold
                        && self.negotiated.is_none()
                        && self.gr_retained_connection.get().is_some();

                    // Close only an epoch the collectors could have seen.
                    if self.bmp_tx.is_some() && self.established_at.is_some() {
                        let reason = self
                            .last_down_reason
                            .take()
                            .unwrap_or(PeerDownReason::RemoteNoNotification);
                        self.end_bmp_stream(reason);
                    }

                    // Check GR state before clearing negotiated info.
                    // RFC 4724 §4.2: retain routes if the peer previously
                    // advertised Graceful Restart capability and our config
                    // enables GR.  The R-bit is NOT checked here — it
                    // indicates restart state in the NEW OPEN, not the dying
                    // session. RFC 8538: Cease/Hard Reset bypasses GR.
                    // RFC 9494 §4.2: zero Restart Time skips GR even for
                    // listed families. Only a positive LLGR period remains.
                    let gr_update = self.negotiated.as_ref().and_then(|neg| {
                        let restart_time = neg
                            .peer_restart_time
                            .min(self.config.gr_peer_restart_time_max);
                        let listed: Vec<(Afi, Safi)> = neg
                            .peer_gr_families
                            .iter()
                            .map(|f| (f.afi, f.safi))
                            .collect();
                        let (gr_families, llgr_only) = rustbgpd_rib::update::retention_phases(
                            restart_time,
                            listed,
                            &neg.peer_llgr_families,
                            self.config.llgr_stale_time,
                        );
                        if (!gr_families.is_empty() || !llgr_only.is_empty())
                            && self.config.peer.graceful_restart
                            && (!self.notification_teardown || neg.peer_notification_gr)
                            && !self.received_hard_reset
                            && !self.sent_hard_reset
                            && !self.suppress_gr_retention
                        {
                            Some(RibUpdate::PeerGracefulRestart {
                                peer: self.rib_peer(),
                                session_id: self.session_identity.id,
                                restart_time,
                                stale_routes_time: self.config.gr_stale_routes_time,
                                gr_families,
                                peer_notification_gr: neg.peer_notification_gr,
                                peer_llgr_capable: neg.peer_llgr_capable,
                                peer_llgr_families: neg.peer_llgr_families.clone(),
                                llgr_stale_time: self.config.llgr_stale_time,
                            })
                        } else {
                            None
                        }
                    });
                    // A Hard Reset or a NOTIFICATION without the N bit makes
                    // the peer flush our routes (RFC 8538 §3).
                    let ours_for = self
                        .negotiated
                        .as_ref()
                        .filter(|neg| {
                            (!self.notification_teardown || neg.peer_notification_gr)
                                && !self.received_hard_reset
                                && !self.sent_hard_reset
                        })
                        .and_then(|neg| self.helper_keeps_ours_for(neg));
                    // Remember which connection the retained routes came
                    // from, so a confirmed interface-down that arrives after
                    // this transport loss can still purge them. The session
                    // id is published even when no connection stamp could be
                    // taken: the RIB retains the rows either way, and purge
                    // ownership must not depend on link identity.
                    let ebgp = self.peer_is_ebgp();
                    let would_retain = gr_update.is_some();
                    let retained = gr_update.as_ref().map(|_| super::RetainedConnection {
                        connection: self.connection,
                        ebgp,
                        session_id: self.session_identity.id,
                    });
                    // One locked decision. A committed chain that still owes
                    // its replay withholds GR/LLGR, and the `PeerDown` below
                    // withdraws the rows it may deny plus any retention an
                    // earlier connection left for the peer. A provisional
                    // install that has not committed keeps the retention and
                    // binds it for the enclosing commit. Deciding and writing
                    // together keeps a racing commit from claiming this end.
                    let gr_update = if preserve_retention {
                        None
                    } else {
                        let retain = self.gr_retained_connection.finish_connection(
                            retained,
                            &self.peer_label,
                            |afi, safi| self.has_routes_in_family(afi, safi),
                        );
                        gr_update.filter(|_| retain)
                    };
                    self.observing_basic_refresh = false;
                    if !preserve_retention {
                        self.established.publish_end_retention(
                            crate::handle::SessionEndRetention {
                                // A session goes down before Established too, by a
                                // reset or BFD in OpenSent or OpenConfirm; only an
                                // Established one has negotiated state here.
                                established: self.negotiated.is_some(),
                                theirs: gr_update.is_some(),
                                ours_for,
                            },
                        );
                    }

                    self.negotiated = None;
                    self.ipv6_unicast_withheld = false;
                    self.add_path_receive_families.clear();
                    self.route_refresh_queued.clear();
                    self.clear_known_routes();
                    // A disconnected session has no live capacity usage.
                    // Remove, rather than zero, so reconnect and GR-retained
                    // RIB rows cannot masquerade as current actor state.
                    self.reap_max_prefix_capacity_metrics();
                    self.local_open_pdu = None;
                    self.remote_open_pdu = None;
                    self.last_down_reason = None;
                    self.notification_teardown = false;
                    self.received_hard_reset = false;
                    self.sent_hard_reset = false;
                    self.suppress_gr_retention = false;
                    // The import-side policy totals are not reset here: they
                    // live in the neighbor's counter block for the daemon's
                    // lifetime. The per-session import-decision cache
                    // (ADR-0073) is per-session state: a decision recorded on
                    // the dying session must not answer an explain query on the
                    // reconnected one. Flush it so explain honours the
                    // "resets on peer session reset" contract rather than
                    // leaking a stale decision for any prefix the peer hasn't
                    // re-advertised yet. (import_policy_generation is NOT reset:
                    // it tracks policy reloads, which outlive a session flap.)
                    self.import_decision_cache.clear();
                    // Same per-session contract for the rejected-route
                    // retention store (LAN-472): a reject recorded on the
                    // dying session must not answer a filtered-route query
                    // on the reconnected one. The gauge follows the store.
                    self.rejected_routes.clear();
                    self.metrics
                        .set_rejected_routes_retained(&self.peer_label, 0);
                    // RFC 9324 retention is per-session input; the next
                    // session starts complete and refills from its UPDATEs.
                    if let Some(retention) = self.validation_retention.as_mut() {
                        retention.clear();
                        self.apply_configured_retention();
                    }
                    self.publish_retained_routes();
                    // Reset framing limit for the next session (RFC 8654 §4:
                    // extended messages are per-session, not persistent).
                    self.read_buf
                        .set_max_message_len(rustbgpd_wire::MAX_MESSAGE_LEN);
                    if let Some(established_at) = self.established_at.take() {
                        self.flap_count += 1;
                        // A session that held for the longest possible
                        // escalated wait has proven the peer; start the
                        // next NOTIFICATION streak from the base interval.
                        if established_at.elapsed() >= HEALTHY_ESTABLISHED {
                            self.clear_reconnect_streak();
                        }
                    }

                    // Recreate outbound channel to discard stale updates
                    // from the dying session. The RIB manager's sender to
                    // the old channel is invalidated by the PeerDown/PeerGR
                    // sent below. Envelopes still queued are discarded
                    // unsent, and their inventory is released off this turn.
                    self.retire_off_turn(None);

                    let rib_msg = if preserve_retention {
                        None
                    } else {
                        Some(gr_update.unwrap_or_else(|| {
                            let peer_down = RibUpdate::PeerDown {
                                peer: self.rib_peer(),
                                session_id: self.session_identity.id,
                            };
                            if would_retain {
                                // The replay debt converted a would-be-retaining
                                // end into a purge. Keep the late-end ownership
                                // check: once this actor is gone, the RIB must
                                // not withdraw another session's retention or a
                                // deleted neighbor's rows on this end's word.
                                super::inbound::late_session_end(peer_down)
                            } else {
                                // An ordinary non-retaining end is authoritative
                                // for this registration, as before.
                                peer_down
                            }
                        }))
                    };
                    if let Some(rib_msg) = rib_msg {
                        let _ = self.send_to_rib(rib_msg);
                    }
                }
                // `fsm::Action` is `#[non_exhaustive]`. A future action variant
                // this executor doesn't yet understand is treated as a no-op
                // rather than failing to compile or panicking.
                _ => {}
            }
        }

        follow_up
    }

    /// Returns true only if the queued event reported the primary's state.
    pub(super) fn try_send_lifecycle_state_changed(
        &self,
        old: Option<SessionState>,
        new: SessionState,
        teardown_cause: Option<String>,
    ) -> bool {
        if let Some(lifecycle_tx) = &self.session_lifecycle_tx {
            let role = self.event_role();
            let negotiated = self.fsm.negotiated().or(self.negotiated.as_deref());
            match lifecycle_tx.try_send(SessionLifecycleNotification::StateChanged {
                session_id: self.session_identity.id,
                role,
                peer_addr: self.peer_ip,
                peer_asn: negotiated.map(|n| n.peer_asn),
                old,
                new,
                teardown_cause,
            }) {
                Ok(()) => return role == SessionRole::Primary,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.metrics
                        .record_session_state_change_source_channel_full();
                    debug!(
                        peer = %self.peer_label,
                        "dropped StateChanged lifecycle event because channel is full"
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.metrics
                        .record_session_state_change_source_channel_closed();
                    debug!(
                        peer = %self.peer_label,
                        "dropped StateChanged lifecycle event because channel is closed"
                    );
                }
            }
        }
        false
    }
}

/// Describe a rejected OPEN action's identifying values for logs and the
/// neighbor's last-error text.
fn open_rejection_detail_for_batch(
    event: &Event,
    actions: &[Action],
    config: &rustbgpd_fsm::PeerConfig,
) -> Option<String> {
    let Event::OpenReceived(open) = event else {
        return None;
    };
    let notification = actions.iter().find_map(|action| match action {
        Action::SendNotification(notification) => Some(notification),
        _ => None,
    })?;
    if notification.code != NotificationCode::OpenMessage {
        return None;
    }
    let peer_asn = open.four_byte_as();
    match notification.subcode {
        rustbgpd_wire::notification::open_subcode::BAD_PEER_AS => {
            let expected = if config.remote_asn_external {
                if config.global_asn != 0 && config.global_asn != config.local_asn {
                    format!(
                        "any AS except local AS {} or global AS {}",
                        config.local_asn, config.global_asn
                    )
                } else {
                    format!("any AS except local AS {}", config.local_asn)
                }
            } else if config.remote_asn == 0 {
                "a nonzero AS".to_string()
            } else {
                format!("AS {}", config.remote_asn)
            };
            Some(if open.my_as == 0 && peer_asn != 0 {
                format!(
                    "peer sent AS 0 in the OPEN header and AS {peer_asn} in the 4-octet AS capability, expected {expected}"
                )
            } else if peer_asn == 0 {
                format!("peer sent AS {peer_asn} (AS 0 is invalid), expected {expected}")
            } else {
                format!("peer sent AS {peer_asn}, expected {expected}")
            })
        }
        rustbgpd_wire::notification::open_subcode::BAD_BGP_IDENTIFIER
            if open.bgp_identifier.is_unspecified() =>
        {
            Some("peer sent router ID 0.0.0.0, expected a nonzero router ID".to_string())
        }
        rustbgpd_wire::notification::open_subcode::BAD_BGP_IDENTIFIER
            if peer_asn == config.local_asn && open.bgp_identifier == config.local_router_id =>
        {
            Some(format!(
                "peer sent router ID {}, matching local router ID {}",
                open.bgp_identifier, config.local_router_id
            ))
        }
        _ => None,
    }
}

/// Derive the bounded Prometheus teardown reason from one unchanged FSM
/// event/action batch. A received NOTIFICATION wins, followed by a locally
/// initiated NOTIFICATION and then a transport failure. The action vector is
/// inspected without reordering it or requiring best-effort delivery to
/// succeed.
pub(super) fn session_down_reason_for_batch(
    event: &Event,
    actions: &[Action],
) -> Option<rustbgpd_telemetry::reason_labels::SessionDownReason> {
    use rustbgpd_telemetry::reason_labels::SessionDownReason;

    if matches!(event, Event::NotificationReceived(_)) {
        return Some(SessionDownReason::RemoteNotification);
    }
    if actions
        .iter()
        .any(|action| matches!(action, Action::SendNotification(_)))
    {
        return Some(SessionDownReason::LocalNotification);
    }
    if matches!(event, Event::TcpConnectionFails) {
        return Some(SessionDownReason::TransportError);
    }
    None
}

/// What a non-blocking read at a hold expiry found on the peer's socket,
/// which the run loop was not reading.
enum SocketInput {
    /// Bytes read (or, from `take_pending_input`, a complete frame pending).
    Bytes(usize),
    /// Nothing to read; the connection is open.
    Empty,
    /// End of stream or a read error, as the read arm would have seen it.
    Closed(std::io::Result<usize>),
}

impl SocketInput {
    /// Classify a `try_read` result as the read arm would act on it: zero
    /// bytes and any error but `WouldBlock` end the connection.
    fn of(read: std::io::Result<usize>) -> Self {
        match read {
            Ok(0) => Self::Closed(Ok(0)),
            Ok(read) => Self::Bytes(read),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Self::Empty,
            Err(error) => Self::Closed(Err(error)),
        }
    }
}

/// Return true when this event/action batch represents a
/// NOTIFICATION-triggered teardown path.
///
/// RFC 8538: when teardown is triggered by NOTIFICATION semantics, route
/// preservation requires negotiated Notification GR (N-bit).
pub(super) fn notification_teardown_event(event: &Event, actions: &[Action]) -> bool {
    let has_session_down = actions.iter().any(|a| matches!(a, Action::SessionDown));
    if !has_session_down {
        return false;
    }
    matches!(event, Event::NotificationReceived(_))
        || actions
            .iter()
            .any(|a| matches!(a, Action::SendNotification(_)))
}

/// Return true when this action batch contains Cease/Hard Reset (subcode 9).
///
/// Some FSM paths emit `SessionDown` before `SendNotification`, so this is
/// checked before action execution.
pub(super) fn hard_reset_notification_in_actions(actions: &[Action]) -> bool {
    actions.iter().any(|a| {
        matches!(
            a,
            Action::SendNotification(notif)
                if notif.code == NotificationCode::Cease
                    && notif.subcode == cease_subcode::HARD_RESET
        )
    })
}

/// Bounded label string for `bgp_role_mismatch_total{local_role, remote_role}`.
///
/// Returns a static `&'static str` so the metric cardinality stays bounded
/// (seven values: the five RFC 9234 roles, `"none"`, and `"unrecognized"`
/// for registry values this build does not model). An absent role
/// (peer did not advertise the Role capability, or we didn't configure one)
/// is reported as `"none"`.
const fn role_metric_label(role: Option<rustbgpd_wire::BgpRole>) -> &'static str {
    match role {
        Some(rustbgpd_wire::BgpRole::Provider) => "provider",
        Some(rustbgpd_wire::BgpRole::RouteServer) => "route_server",
        Some(rustbgpd_wire::BgpRole::RouteServerClient) => "route_server_client",
        Some(rustbgpd_wire::BgpRole::Customer) => "customer",
        Some(rustbgpd_wire::BgpRole::Peer) => "peer",
        Some(_) => "unrecognized",
        None => "none",
    }
}

/// `remote_role` label for `bgp_role_mismatch_total`: an OPEN whose Role
/// capabilities carry only unassigned or wrong-length values is
/// `"unrecognized"`, distinct from `"none"` for an OPEN with no Role.
const fn received_role_metric_label(role: &rustbgpd_fsm::ReceivedRole) -> &'static str {
    match role {
        rustbgpd_fsm::ReceivedRole::Absent => "none",
        rustbgpd_fsm::ReceivedRole::Assigned(role) => role_metric_label(Some(*role)),
        _ => "unrecognized",
    }
}
