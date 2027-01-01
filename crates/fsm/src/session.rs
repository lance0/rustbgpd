//! Core FSM session — `(State, Event) -> (State, Vec<Action>)`.

use bytes::Bytes;
use std::sync::Arc;

use rustbgpd_wire::constants::{capability_code, message_type};
use rustbgpd_wire::notification::{NotificationCode, cease_subcode, fsm_subcode, open_subcode};
use rustbgpd_wire::{Capability, DecodeError, OpenMessage};

use crate::action::{Action, NegotiatedSession, ReceivedRole, TimerType};
use crate::config::PeerConfig;
use crate::event::Event;
use crate::negotiation::validate_open;
use crate::state::SessionState;

/// Maximum connect-retry backoff in seconds.
const MAX_RETRY_SECS: u32 = 300;

/// Fast TCP-level retries before returning to the configured exponential base.
///
/// A refused TCP dial usually means peer boot ordering, not a protocol/config
/// error. Retry those first misses quickly so cold-start convergence is not
/// dominated by the configured `ConnectRetry` base. OPEN validation failures and
/// NOTIFICATION-driven Idle fallback stay on the slower daemon reconnect guard.
const FAST_TCP_CONNECT_RETRY_SECS: u32 = 1;
const FAST_TCP_CONNECT_RETRY_ATTEMPTS: u32 = 2;

/// Initial hold timer before OPEN negotiation (RFC 4271: "large value").
const INITIAL_HOLD_SECS: u32 = 240;

/// The BGP finite state machine for a single peer session.
///
/// Pure state machine — `(State, Event) → (State, Vec<Action>)`.
/// No I/O, no timers, no async runtime.
#[derive(Debug)]
pub struct Session {
    state: SessionState,
    config: PeerConfig,
    negotiated: Option<Arc<NegotiatedSession>>,
    connect_retry_counter: u32,
}

impl Session {
    /// Create a new session in the `Idle` state.
    #[must_use]
    pub fn new(config: PeerConfig) -> Self {
        Self {
            state: SessionState::Idle,
            config,
            negotiated: None,
            connect_retry_counter: 0,
        }
    }

    /// Current FSM state.
    #[must_use]
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Negotiated session parameters while OpenConfirm/Established state is live.
    ///
    /// Cleared on every transition back to Idle so operator-facing state queries
    /// never report stale metadata from a failed handshake.
    #[must_use]
    pub fn negotiated(&self) -> Option<&NegotiatedSession> {
        self.negotiated.as_deref()
    }

    /// Shared negotiated session parameters for ownership across subsystem
    /// boundaries while OpenConfirm/Established state is live.
    #[must_use]
    pub fn negotiated_shared(&self) -> Option<Arc<NegotiatedSession>> {
        self.negotiated.clone()
    }

    /// Current connect-retry counter (for diagnostics). It saturates rather
    /// than wrapping and resets to zero on `ManualStart` from `Idle`.
    #[must_use]
    pub fn connect_retry_counter(&self) -> u32 {
        self.connect_retry_counter
    }

    /// Process an event and return the resulting actions.
    ///
    /// This method never fails. Ignored events return no actions, stale timer
    /// ticks return [`Action::StaleTimerIgnored`], and an unexpected event
    /// outside `Idle` returns the session to `Idle`.
    ///
    /// On [`Event::TcpConnectionFails`] from `OpenConfirm` or `Established`,
    /// the FSM emits [`Action::StopTimer`]`(`[`TimerType::ConnectRetry`]`)`
    /// and transitions to `Idle` without arming a retry timer; the caller must
    /// schedule its own retry delay and send [`Event::ManualStart`] to
    /// reconnect.
    pub fn handle_event(&mut self, event: Event) -> Vec<Action> {
        match self.state {
            SessionState::Idle => self.handle_idle(event),
            SessionState::Connect => self.handle_connect(event),
            SessionState::Active => self.handle_active(event),
            SessionState::OpenSent => self.handle_open_sent(event),
            SessionState::OpenConfirm => self.handle_open_confirm(event),
            SessionState::Established => self.handle_established(event),
        }
    }

    // ── Per-state handlers ─────────────────────────────────────────────

    /// Emit a `StaleTimerIgnored` action for a timer-expired event that
    /// arrived in a state where the corresponding timer should not be
    /// running. RFC 4271 §8.1's per-state event tables don't list these
    /// pairs, but tearing a healthy session down because the daemon-side
    /// timer infrastructure delivered a late tick is operationally
    /// hostile — every other reasonable implementation we surveyed
    /// (FRR/BIRD/GoBGP) drops the event silently. The action lets the
    /// daemon expose a counter so it stays observable instead of fully
    /// invisible.
    fn ignore_stale_timer(&self, timer: TimerType) -> Vec<Action> {
        vec![Action::StaleTimerIgnored {
            state: self.state,
            timer,
        }]
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "state handlers consume Event variants while dispatching the FSM"
    )]
    fn handle_idle(&mut self, event: Event) -> Vec<Action> {
        match event {
            // RFC 4271 §8.1.2 Event 4: wait in Active for the peer to connect.
            Event::ManualStart if self.config.passive => {
                self.connect_retry_counter = 0;
                vec![self.transition_to(SessionState::Active)]
            }
            Event::ManualStart => {
                self.connect_retry_counter = 0;
                let mut actions = vec![
                    Action::StartTimer(TimerType::ConnectRetry, self.connect_retry_duration()),
                    Action::InitiateTcpConnection,
                ];
                actions.push(self.transition_to(SessionState::Connect));
                actions
            }
            Event::AdministrativeReset { .. } => vec![Action::SessionDown],
            // RFC 4271: In Idle, no timers should be running. Late timer
            // ticks indicate a daemon-side bug (timer not stopped on the
            // last transition into Idle) — surface them through the
            // StaleTimerIgnored counter so they can be observed without
            // tearing the session down.
            Event::ConnectRetryTimerExpires => self.ignore_stale_timer(TimerType::ConnectRetry),
            Event::HoldTimerExpires => self.ignore_stale_timer(TimerType::Hold),
            Event::KeepaliveTimerExpires => self.ignore_stale_timer(TimerType::Keepalive),
            // RFC 4271: In Idle, all other events are ignored.
            _ => vec![],
        }
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "state handlers consume Event variants while dispatching the FSM"
    )]
    fn handle_connect(&mut self, event: Event) -> Vec<Action> {
        match event {
            Event::AdministrativeReset { .. } => {
                let mut actions = vec![Action::SessionDown];
                actions.extend(self.enter_idle_silent());
                actions
            }
            Event::ManualStop { .. } | Event::BfdDown | Event::DecodeError(_) => {
                self.enter_idle_silent()
            }

            // The dial got no answer within the ConnectRetry interval. RFC
            // 4271 §8.2.2 leaves ConnectRetryCounter alone here; it is
            // counted as a miss anyway, so a peer that silently drops SYNs
            // backs off on the same capped curve as one that refuses them.
            Event::ConnectRetryTimerExpires => {
                self.increment_connect_retry_counter();
                let mut actions = vec![
                    Action::CloseTcpConnection,
                    Action::StartTimer(TimerType::ConnectRetry, self.connect_retry_duration()),
                    Action::InitiateTcpConnection,
                ];
                actions.push(self.transition_to(SessionState::Connect));
                actions
            }

            Event::TcpConnectionConfirmed | Event::TcpConnectionAcknowledged => {
                let mut actions = vec![
                    Action::StopTimer(TimerType::ConnectRetry),
                    Action::SendOpen(self.build_open()),
                    Action::StartTimer(TimerType::Hold, INITIAL_HOLD_SECS),
                ];
                actions.push(self.transition_to(SessionState::OpenSent));
                actions
            }

            Event::TcpConnectionFails => {
                self.increment_connect_retry_counter();
                let mut actions = vec![Action::StopTimer(TimerType::ConnectRetry)];
                actions.extend(self.redial_timer());
                actions.push(self.transition_to(SessionState::Active));
                actions
            }

            // RFC 4271: in Connect, only the ConnectRetry timer is
            // running. Hold/Keepalive ticks are stale.
            Event::HoldTimerExpires => self.ignore_stale_timer(TimerType::Hold),
            Event::KeepaliveTimerExpires => self.ignore_stale_timer(TimerType::Keepalive),

            // RFC 4271 §8.2.2: start events are ignored outside Idle.
            Event::ManualStart => vec![],

            _ => self.enter_idle_with_notification(NotificationCode::FsmError, 0, Bytes::new()),
        }
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "state handlers consume Event variants while dispatching the FSM"
    )]
    fn handle_active(&mut self, event: Event) -> Vec<Action> {
        match event {
            Event::AdministrativeReset { .. } => {
                let mut actions = vec![Action::SessionDown];
                actions.extend(self.enter_idle_silent());
                actions
            }
            Event::ManualStop { .. } | Event::BfdDown | Event::DecodeError(_) => {
                self.enter_idle_silent()
            }

            Event::ConnectRetryTimerExpires => {
                let mut actions = vec![
                    Action::StartTimer(TimerType::ConnectRetry, self.connect_retry_duration()),
                    Action::InitiateTcpConnection,
                ];
                actions.push(self.transition_to(SessionState::Connect));
                actions
            }

            Event::TcpConnectionConfirmed | Event::TcpConnectionAcknowledged => {
                let mut actions = vec![
                    Action::StopTimer(TimerType::ConnectRetry),
                    Action::SendOpen(self.build_open()),
                    Action::StartTimer(TimerType::Hold, INITIAL_HOLD_SECS),
                ];
                actions.push(self.transition_to(SessionState::OpenSent));
                actions
            }

            Event::TcpConnectionFails => {
                self.increment_connect_retry_counter();
                let mut actions = vec![Action::StopTimer(TimerType::ConnectRetry)];
                actions.extend(self.redial_timer());
                actions.push(self.transition_to(SessionState::Active));
                actions
            }

            // RFC 4271: in Active, only the ConnectRetry timer is
            // running. Hold/Keepalive ticks are stale.
            Event::HoldTimerExpires => self.ignore_stale_timer(TimerType::Hold),
            Event::KeepaliveTimerExpires => self.ignore_stale_timer(TimerType::Keepalive),

            // RFC 4271 §8.2.2: start events are ignored outside Idle.
            Event::ManualStart => vec![],

            _ => self.enter_idle_with_notification(NotificationCode::FsmError, 0, Bytes::new()),
        }
    }

    fn handle_open_sent(&mut self, event: Event) -> Vec<Action> {
        match event {
            Event::ManualStop { reason } => self.enter_idle_with_notification(
                NotificationCode::Cease,
                cease_subcode::ADMINISTRATIVE_SHUTDOWN,
                reason.unwrap_or_default(),
            ),
            Event::AdministrativeReset { reason } => self.enter_idle_administrative_reset(reason),
            Event::BfdDown => self.enter_idle_bfd_down(),

            Event::HoldTimerExpires => self.enter_idle_with_notification(
                NotificationCode::HoldTimerExpired,
                0,
                Bytes::new(),
            ),

            Event::TcpConnectionFails => {
                self.increment_connect_retry_counter();
                let mut actions = vec![
                    Action::CloseTcpConnection,
                    Action::StopTimer(TimerType::Hold),
                ];
                actions.extend(self.redial_timer());
                actions.push(self.transition_to(SessionState::Active));
                actions
            }

            Event::OpenReceived(open) => match validate_open(&open, &self.config) {
                Ok(neg) => {
                    let hold = u32::from(neg.hold_time);
                    let ka = u32::from(neg.keepalive_interval);
                    self.negotiated = Some(Arc::new(neg));
                    let mut actions = vec![Action::SendKeepalive];
                    if hold > 0 {
                        actions.push(Action::StartTimer(TimerType::Hold, hold));
                        actions.push(Action::StartTimer(TimerType::Keepalive, ka));
                    } else {
                        actions.push(Action::StopTimer(TimerType::Hold));
                    }
                    actions.push(self.transition_to(SessionState::OpenConfirm));
                    actions
                }
                Err(notification) => {
                    self.increment_connect_retry_counter();
                    let mut actions = Vec::with_capacity(5);
                    // Observability hook for RFC 9234 Role-Mismatch (2/11):
                    // emit a typed action so transport can label
                    // bgp_role_mismatch_total{peer, local_role, remote_role}.
                    if notification.code == NotificationCode::OpenMessage
                        && notification.subcode == open_subcode::ROLE_MISMATCH
                    {
                        actions.push(Action::RoleMismatchObserved {
                            local_role: self.config.local_role,
                            remote_role: received_role(&open),
                        });
                    }
                    actions.push(Action::SendNotification(notification));
                    actions.push(Action::CloseTcpConnection);
                    actions.push(Action::StopTimer(TimerType::Hold));
                    actions.push(self.transition_to(SessionState::Idle));
                    actions
                }
            },

            Event::NotificationReceived(_) => {
                self.increment_connect_retry_counter();
                let mut actions = vec![
                    Action::CloseTcpConnection,
                    Action::StopTimer(TimerType::Hold),
                ];
                actions.push(self.transition_to(SessionState::Idle));
                actions
            }

            Event::DecodeError(ref e) => self.enter_idle_decode_error(e),

            // RFC 4271: in OpenSent, only the Hold timer is running.
            // ConnectRetry/Keepalive ticks are stale.
            Event::ConnectRetryTimerExpires => self.ignore_stale_timer(TimerType::ConnectRetry),
            Event::KeepaliveTimerExpires => self.ignore_stale_timer(TimerType::Keepalive),

            // RFC 4271 §8.2.2: start events are ignored outside Idle.
            Event::ManualStart => vec![],

            _ => self.enter_idle_unexpected_event(&event),
        }
    }

    fn handle_open_confirm(&mut self, event: Event) -> Vec<Action> {
        match event {
            Event::ManualStop { reason } => self.enter_idle_with_notification(
                NotificationCode::Cease,
                cease_subcode::ADMINISTRATIVE_SHUTDOWN,
                reason.unwrap_or_default(),
            ),
            Event::AdministrativeReset { reason } => self.enter_idle_administrative_reset(reason),
            Event::BfdDown => self.enter_idle_bfd_down(),

            Event::HoldTimerExpires => self.enter_idle_with_notification(
                NotificationCode::HoldTimerExpired,
                0,
                Bytes::new(),
            ),

            Event::KeepaliveTimerExpires => {
                vec![
                    Action::SendKeepalive,
                    Action::StartTimer(
                        TimerType::Keepalive,
                        self.negotiated
                            .as_ref()
                            .map_or(30, |n| u32::from(n.keepalive_interval)),
                    ),
                ]
            }

            Event::KeepaliveReceived => {
                if let Some(neg) = self.negotiated.clone() {
                    let hold = u32::from(neg.hold_time);
                    let mut actions = Vec::new();
                    if hold > 0 {
                        actions.push(Action::StartTimer(TimerType::Hold, hold));
                    }
                    actions.push(self.transition_to(SessionState::Established));
                    actions.push(Action::SessionEstablished(Box::new((*neg).clone())));
                    actions
                } else {
                    // Should not happen — negotiated is set in OpenSent
                    self.enter_idle_with_notification(NotificationCode::FsmError, 0, Bytes::new())
                }
            }

            Event::NotificationReceived(_) => {
                self.increment_connect_retry_counter();
                let mut actions = vec![
                    Action::CloseTcpConnection,
                    Action::StopTimer(TimerType::Hold),
                    Action::StopTimer(TimerType::Keepalive),
                ];
                actions.push(self.transition_to(SessionState::Idle));
                actions
            }

            Event::TcpConnectionFails => {
                self.increment_connect_retry_counter();
                // RFC 4271 §8.2.2: the ConnectRetryTimer is set to zero; Idle
                // runs no timers.
                let mut actions = vec![
                    Action::CloseTcpConnection,
                    Action::StopTimer(TimerType::Hold),
                    Action::StopTimer(TimerType::Keepalive),
                    Action::StopTimer(TimerType::ConnectRetry),
                ];
                actions.push(self.transition_to(SessionState::Idle));
                actions
            }

            Event::DecodeError(ref e) => self.enter_idle_decode_error(e),

            // RFC 4271: in OpenConfirm, only Hold + Keepalive timers
            // are running. ConnectRetry ticks are stale.
            Event::ConnectRetryTimerExpires => self.ignore_stale_timer(TimerType::ConnectRetry),

            // RFC 4271 §8.2.2: start events are ignored outside Idle.
            Event::ManualStart => vec![],

            _ => self.enter_idle_unexpected_event(&event),
        }
    }

    fn enter_idle_bfd_down(&mut self) -> Vec<Action> {
        let mut actions = self.enter_idle_with_notification(
            NotificationCode::Cease,
            cease_subcode::BFD_DOWN,
            Bytes::new(),
        );
        // Cache the exact on-wire NOTIFICATION before BMP Peer Down is emitted.
        actions.insert(1, Action::SessionDown);
        actions
    }

    fn enter_idle_administrative_reset(&mut self, reason: Option<Bytes>) -> Vec<Action> {
        let mut actions = self.enter_idle_with_notification(
            NotificationCode::Cease,
            cease_subcode::ADMINISTRATIVE_RESET,
            reason.unwrap_or_default(),
        );
        actions.insert(1, Action::SessionDown);
        actions
    }

    fn enter_idle_manual_stop_established(&mut self, reason: Option<Bytes>) -> Vec<Action> {
        let mut actions = vec![Action::SessionDown];
        actions.extend(self.enter_idle_with_notification(
            NotificationCode::Cease,
            cease_subcode::ADMINISTRATIVE_SHUTDOWN,
            reason.unwrap_or_default(),
        ));
        actions
    }

    fn handle_established(&mut self, event: Event) -> Vec<Action> {
        match event {
            Event::ManualStop { reason } => self.enter_idle_manual_stop_established(reason),
            Event::AdministrativeReset { reason } => self.enter_idle_administrative_reset(reason),
            Event::BfdDown => self.enter_idle_bfd_down(),

            Event::HoldTimerExpires => {
                let mut actions = vec![Action::SessionDown];
                actions.extend(self.enter_idle_with_notification(
                    NotificationCode::HoldTimerExpired,
                    0,
                    Bytes::new(),
                ));
                actions
            }

            Event::KeepaliveTimerExpires => {
                vec![
                    Action::SendKeepalive,
                    Action::StartTimer(
                        TimerType::Keepalive,
                        self.negotiated
                            .as_ref()
                            .map_or(30, |n| u32::from(n.keepalive_interval)),
                    ),
                ]
            }

            Event::KeepaliveReceived
            | Event::UpdateReceived
            | Event::RouteRefreshReceived { .. } => {
                let mut actions = Vec::new();
                if let Some(ref neg) = self.negotiated {
                    let hold = u32::from(neg.hold_time);
                    if hold > 0 {
                        actions.push(Action::StartTimer(TimerType::Hold, hold));
                    }
                }
                actions
            }

            Event::UpdateValidationError(notif) => {
                self.increment_connect_retry_counter();
                self.negotiated = None;
                let mut actions = vec![
                    Action::SessionDown,
                    Action::SendNotification(notif),
                    Action::CloseTcpConnection,
                    Action::StopTimer(TimerType::Hold),
                    Action::StopTimer(TimerType::Keepalive),
                ];
                actions.push(self.transition_to(SessionState::Idle));
                actions
            }

            Event::NotificationReceived(_) => {
                self.increment_connect_retry_counter();
                self.negotiated = None;
                let mut actions = vec![
                    Action::SessionDown,
                    Action::CloseTcpConnection,
                    Action::StopTimer(TimerType::Hold),
                    Action::StopTimer(TimerType::Keepalive),
                ];
                actions.push(self.transition_to(SessionState::Idle));
                actions
            }

            Event::TcpConnectionFails => {
                self.increment_connect_retry_counter();
                self.negotiated = None;
                let mut actions = vec![
                    Action::SessionDown,
                    Action::CloseTcpConnection,
                    Action::StopTimer(TimerType::Hold),
                    Action::StopTimer(TimerType::Keepalive),
                    // RFC 4271 §8.2.2: set to zero, as Idle runs no timers.
                    Action::StopTimer(TimerType::ConnectRetry),
                ];
                actions.push(self.transition_to(SessionState::Idle));
                actions
            }

            Event::DecodeError(ref e) => {
                self.negotiated = None;
                let mut actions = vec![Action::SessionDown];
                actions.extend(self.enter_idle_decode_error(e));
                actions
            }

            // RFC 4271 §8.2.2: start events are ignored outside Idle.
            Event::ManualStart => vec![],

            // RFC 4271: in Established, only Hold + Keepalive timers
            // are running. ConnectRetry ticks are stale.
            Event::ConnectRetryTimerExpires => self.ignore_stale_timer(TimerType::ConnectRetry),

            _ => {
                self.negotiated = None;
                let mut actions = vec![Action::SessionDown];
                actions.extend(self.enter_idle_unexpected_event(&event));
                actions
            }
        }
    }

    // ── Helpers ────────────────────────────────────────────────────────

    fn enter_idle_unexpected_event(&mut self, event: &Event) -> Vec<Action> {
        let message_type = match event {
            Event::OpenReceived(_) => Some(message_type::OPEN),
            Event::UpdateReceived | Event::UpdateValidationError(_) => Some(message_type::UPDATE),
            Event::KeepaliveReceived => Some(message_type::KEEPALIVE),
            Event::RouteRefreshReceived { .. } => Some(message_type::ROUTE_REFRESH),
            _ => None,
        };
        let subcode = match (self.state, message_type) {
            (SessionState::OpenSent, Some(_)) => fsm_subcode::UNEXPECTED_MESSAGE_IN_OPEN_SENT,
            (SessionState::OpenConfirm, Some(_)) => fsm_subcode::UNEXPECTED_MESSAGE_IN_OPEN_CONFIRM,
            (SessionState::Established, Some(_)) => fsm_subcode::UNEXPECTED_MESSAGE_IN_ESTABLISHED,
            _ => fsm_subcode::UNSPECIFIED,
        };
        // RFC 6608 §4 requires the unexpected message type in the data field.
        let data = message_type.map_or_else(Bytes::new, |kind| Bytes::copy_from_slice(&[kind]));
        self.enter_idle_with_notification(NotificationCode::FsmError, subcode, data)
    }

    fn enter_idle_decode_error(&mut self, error: &DecodeError) -> Vec<Action> {
        let (code, subcode, data) = error.to_notification();
        // RFC 4271 §8.2.2: UpdateMsgErr before Established is an FSM error.
        if matches!(
            self.state,
            SessionState::OpenSent | SessionState::OpenConfirm
        ) && code == NotificationCode::UpdateMessage
        {
            self.enter_idle_unexpected_event(&Event::UpdateReceived)
        } else {
            self.enter_idle_with_notification(code, subcode, data)
        }
    }

    /// Transition to a new state, returning the `StateChanged` action.
    fn transition_to(&mut self, new: SessionState) -> Action {
        let old = self.state;
        if new == SessionState::Idle {
            self.negotiated = None;
        }
        self.state = new;
        Action::StateChanged { old, new }
    }

    fn increment_connect_retry_counter(&mut self) {
        self.connect_retry_counter = self.connect_retry_counter.saturating_add(1);
    }

    /// Build the OPEN message from our config.
    fn build_open(&self) -> OpenMessage {
        OpenMessage {
            version: 4,
            my_as: self.config.open_my_as(),
            hold_time: self.config.hold_time,
            bgp_identifier: self.config.local_router_id,
            capabilities: self.config.local_capabilities(),
        }
    }

    /// Compute the normal connect-retry duration with exponential backoff.
    /// `base * 2^counter`, capped at `MAX_RETRY_SECS`.
    fn connect_retry_duration(&self) -> u32 {
        self.connect_retry_backoff_duration(self.connect_retry_counter)
    }

    fn connect_retry_backoff_duration(&self, counter: u32) -> u32 {
        let base = self.config.connect_retry_secs;
        let shift = counter.min(31);
        base.saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX))
            .min(MAX_RETRY_SECS)
    }

    /// The timer for the next dial after a TCP failure. A passive session has
    /// none and waits in Active.
    fn redial_timer(&self) -> Option<Action> {
        (!self.config.passive).then(|| {
            Action::StartTimer(
                TimerType::ConnectRetry,
                self.tcp_connect_failure_retry_duration(),
            )
        })
    }

    /// Compute the retry wait after a TCP-level connection miss.
    ///
    /// The first misses are usually a peer that is still booting or has not yet
    /// bound its listener. Keep those quick, then resume the configured
    /// exponential curve so persistent failures still back off.
    fn tcp_connect_failure_retry_duration(&self) -> u32 {
        if self.connect_retry_counter <= FAST_TCP_CONNECT_RETRY_ATTEMPTS {
            return FAST_TCP_CONNECT_RETRY_SECS;
        }

        let backoff_counter = self
            .connect_retry_counter
            .saturating_sub(FAST_TCP_CONNECT_RETRY_ATTEMPTS + 1);
        self.connect_retry_backoff_duration(backoff_counter)
    }

    /// Send a NOTIFICATION, close TCP, stop timers, transition to Idle.
    fn enter_idle_with_notification(
        &mut self,
        code: NotificationCode,
        subcode: u8,
        data: Bytes,
    ) -> Vec<Action> {
        self.increment_connect_retry_counter();
        let notification = rustbgpd_wire::NotificationMessage::new(code, subcode, data);
        let mut actions = vec![
            Action::SendNotification(notification),
            Action::CloseTcpConnection,
            Action::StopTimer(TimerType::ConnectRetry),
            Action::StopTimer(TimerType::Hold),
            Action::StopTimer(TimerType::Keepalive),
        ];
        actions.push(self.transition_to(SessionState::Idle));
        actions
    }

    /// Close TCP, stop timers, transition to Idle (no NOTIFICATION).
    fn enter_idle_silent(&mut self) -> Vec<Action> {
        self.increment_connect_retry_counter();
        let mut actions = vec![
            Action::CloseTcpConnection,
            Action::StopTimer(TimerType::ConnectRetry),
            Action::StopTimer(TimerType::Hold),
            Action::StopTimer(TimerType::Keepalive),
        ];
        actions.push(self.transition_to(SessionState::Idle));
        actions
    }
}

/// Classify the Role capabilities of a rejected OPEN for
/// [`Action::RoleMismatchObserved`]. The first assigned Role wins even when
/// unassigned values accompany it; otherwise the first code-9 capability's
/// raw value is reported as unrecognized.
fn received_role(open: &OpenMessage) -> ReceivedRole {
    let mut unrecognized = None;
    for capability in &open.capabilities {
        match capability {
            Capability::Role { role } => return ReceivedRole::Assigned(*role),
            Capability::Unknown {
                code: capability_code::BGP_ROLE,
                data,
            } => {
                unrecognized.get_or_insert_with(|| data.clone());
            }
            _ => {}
        }
    }
    unrecognized.map_or(ReceivedRole::Absent, ReceivedRole::Unrecognized)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rustbgpd_wire::{Afi, Capability, Safi};

    use super::*;
    use crate::config::test_support::test_config;

    fn peer_open() -> OpenMessage {
        OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: 65002 },
            ],
        }
    }

    fn has_action(actions: &[Action], pred: impl Fn(&Action) -> bool) -> bool {
        actions.iter().any(pred)
    }

    fn connect_retry_timer_secs(actions: &[Action]) -> Option<u32> {
        actions.iter().find_map(|action| match action {
            Action::StartTimer(TimerType::ConnectRetry, secs) => Some(*secs),
            _ => None,
        })
    }

    fn assert_state_changed(actions: &[Action], expected_new: SessionState) {
        assert!(
            has_action(actions, |a| matches!(
                a,
                Action::StateChanged { new, .. } if *new == expected_new
            )),
            "expected StateChanged to {expected_new:?} in {actions:?}"
        );
    }

    // ── Idle state ─────────────────────────────────────────────────

    #[test]
    fn idle_manual_start_transitions_to_connect() {
        let mut s = Session::new(test_config());
        let actions = s.handle_event(Event::ManualStart);

        assert_eq!(s.state(), SessionState::Connect);
        assert_state_changed(&actions, SessionState::Connect);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::InitiateTcpConnection
        )));
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::StartTimer(TimerType::ConnectRetry, _)
        )));
        assert_eq!(connect_retry_timer_secs(&actions), Some(30));
    }

    #[test]
    fn idle_ignores_other_events() {
        let mut s = Session::new(test_config());
        // Non-timer events are silently dropped — no Action emitted.
        assert_eq!(s.handle_event(Event::KeepaliveReceived).len(), 0);
        assert_eq!(s.handle_event(Event::TcpConnectionFails).len(), 0);
        assert_eq!(s.state(), SessionState::Idle);
        // Timer events emit StaleTimerIgnored; covered by
        // `idle_stale_*` tests below.
    }

    #[test]
    fn idle_manual_start_resets_retry_counter() {
        let mut s = Session::new(test_config());
        // Simulate some prior failures by manipulating via a round trip
        s.handle_event(Event::ManualStart);
        // Now in Connect, fail TCP
        s.handle_event(Event::TcpConnectionFails);
        // Now in Active with counter > 0
        assert!(s.connect_retry_counter() > 0);
        // Go to idle
        s.handle_event(Event::ManualStop { reason: None });
        // ManualStart should reset
        s.handle_event(Event::ManualStart);
        assert_eq!(s.connect_retry_counter(), 0);
    }

    // ── Connect state ──────────────────────────────────────────────

    #[test]
    fn connect_manual_stop_goes_idle() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        let actions = s.handle_event(Event::ManualStop { reason: None });

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::CloseTcpConnection
        )));
    }

    #[test]
    fn connect_tcp_confirmed_sends_open_goes_opensent() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        let actions = s.handle_event(Event::TcpConnectionConfirmed);

        assert_eq!(s.state(), SessionState::OpenSent);
        assert!(has_action(&actions, |a| matches!(a, Action::SendOpen(_))));
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::StartTimer(TimerType::Hold, 240)
        )));
    }

    #[test]
    fn connect_tcp_acknowledged_sends_open_goes_opensent() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        let actions = s.handle_event(Event::TcpConnectionAcknowledged);

        assert_eq!(s.state(), SessionState::OpenSent);
        assert!(has_action(&actions, |a| matches!(a, Action::SendOpen(_))));
    }

    #[test]
    fn connect_tcp_fails_goes_active() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        let actions = s.handle_event(Event::TcpConnectionFails);

        assert_eq!(s.state(), SessionState::Active);
        assert_state_changed(&actions, SessionState::Active);
    }

    #[test]
    fn connect_retry_timer_restarts_connection() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        let actions = s.handle_event(Event::ConnectRetryTimerExpires);

        assert_eq!(s.state(), SessionState::Connect);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::CloseTcpConnection
        )));
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::InitiateTcpConnection
        )));
    }

    /// A dial that never gets an answer (SYNs dropped, no RST) counts as a
    /// miss: each `ConnectRetryTimerExpires` in Connect doubles the next
    /// interval from the configured base up to the cap, and a later
    /// `ManualStart` from Idle starts again at the base.
    #[test]
    fn unanswered_dial_retry_interval_grows_and_caps() {
        let mut s = Session::new(test_config());
        let base = s.config.connect_retry_secs;
        assert_eq!(base, 30);
        let first = s.handle_event(Event::ManualStart);
        let mut got = vec![connect_retry_timer_secs(&first).unwrap()];
        for _ in 0..6 {
            let actions = s.handle_event(Event::ConnectRetryTimerExpires);
            assert_eq!(s.state(), SessionState::Connect);
            got.push(connect_retry_timer_secs(&actions).unwrap());
        }
        assert_eq!(got, vec![30, 60, 120, 240, 300, 300, 300]);

        s.handle_event(Event::ManualStop { reason: None });
        let restart = s.handle_event(Event::ManualStart);
        assert_eq!(connect_retry_timer_secs(&restart), Some(base));
    }

    #[test]
    fn connect_unexpected_event_goes_idle_with_notification() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        let actions = s.handle_event(Event::KeepaliveReceived);

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(_)
        )));
    }

    // ── Active state ───────────────────────────────────────────────

    #[test]
    fn active_manual_stop_goes_idle() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionFails); // → Active
        let actions = s.handle_event(Event::ManualStop { reason: None });

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::CloseTcpConnection
        )));
    }

    #[test]
    fn active_connect_retry_timer_goes_connect() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionFails); // → Active
        let actions = s.handle_event(Event::ConnectRetryTimerExpires);

        assert_eq!(s.state(), SessionState::Connect);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::InitiateTcpConnection
        )));
    }

    #[test]
    fn active_tcp_confirmed_sends_open() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionFails); // → Active
        let actions = s.handle_event(Event::TcpConnectionConfirmed);

        assert_eq!(s.state(), SessionState::OpenSent);
        assert!(has_action(&actions, |a| matches!(a, Action::SendOpen(_))));
    }

    #[test]
    fn active_tcp_fails_stays_active() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionFails); // → Active
        let actions = s.handle_event(Event::TcpConnectionFails);

        assert_eq!(s.state(), SessionState::Active);
        assert_state_changed(&actions, SessionState::Active);
    }

    // ── OpenSent state ─────────────────────────────────────────────

    #[test]
    fn opensent_manual_stop_sends_cease() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        let actions = s.handle_event(Event::ManualStop { reason: None });

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n) if n.code == NotificationCode::Cease
        )));
    }

    #[test]
    fn opensent_hold_timer_expires_sends_notification() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        let actions = s.handle_event(Event::HoldTimerExpires);

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n) if n.code == NotificationCode::HoldTimerExpired
        )));
    }

    #[test]
    fn opensent_tcp_fails_goes_active() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        let actions = s.handle_event(Event::TcpConnectionFails);

        assert_eq!(s.state(), SessionState::Active);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::CloseTcpConnection
        )));
    }

    #[test]
    fn opensent_valid_open_goes_openconfirm() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        let actions = s.handle_event(Event::OpenReceived(peer_open()));

        assert_eq!(s.state(), SessionState::OpenConfirm);
        assert!(has_action(&actions, |a| matches!(a, Action::SendKeepalive)));
        assert!(s.negotiated().is_some());
    }

    #[test]
    fn opensent_invalid_open_goes_idle() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);

        let mut bad_open = peer_open();
        bad_open.my_as = 65099;
        bad_open.capabilities = vec![Capability::FourOctetAs { asn: 65099 }];
        let actions = s.handle_event(Event::OpenReceived(bad_open));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(_)
        )));
    }

    #[test]
    fn opensent_missing_required_family_sends_exact_notification_and_closes() {
        // Load-bearing: removing required-family enforcement advances to
        // OpenConfirm; moving it below the generic empty-intersection guard
        // changes the exact Data bytes from only missing IPv6.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.required_families = vec![(Afi::Ipv6, Safi::Unicast)];
        let mut s = Session::new(cfg);
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        let mut open = peer_open();
        open.capabilities = vec![Capability::MultiProtocol {
            afi: Afi::BgpLs,
            safi: Safi::BgpLs,
        }];

        let actions = s.handle_event(Event::OpenReceived(open));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(s.negotiated().is_none());
        assert!(has_action(&actions, |action| matches!(
            action,
            Action::SendNotification(notification)
                if notification.code == NotificationCode::OpenMessage
                    && notification.subcode == open_subcode::UNSUPPORTED_CAPABILITY
                    && notification.data.as_ref() == [1, 4, 0, 2, 0, 1]
        )));
        assert!(has_action(&actions, |action| matches!(
            action,
            Action::CloseTcpConnection
        )));
    }

    #[test]
    fn opensent_role_mismatch_emits_observer_action_with_local_and_remote_roles() {
        // RFC 9234 incompatible pair: both ends configured Provider.
        // The negotiator returns NOTIFICATION 2/11; the session handler must
        // ALSO emit `Action::RoleMismatchObserved { local, remote }` so the
        // transport layer can record bgp_role_mismatch_total with bounded
        // role labels (the notification body itself is empty per RFC).
        let mut cfg = test_config();
        cfg.local_role = Some(rustbgpd_wire::BgpRole::Provider);

        let mut s = Session::new(cfg);
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);

        let mut bad_open = peer_open();
        bad_open.capabilities.push(Capability::Role {
            role: rustbgpd_wire::BgpRole::Provider,
        });
        let actions = s.handle_event(Event::OpenReceived(bad_open));

        assert_eq!(s.state(), SessionState::Idle);
        // Both actions present.
        assert!(
            has_action(&actions, |a| matches!(
                a,
                Action::RoleMismatchObserved {
                    local_role: Some(rustbgpd_wire::BgpRole::Provider),
                    remote_role: ReceivedRole::Assigned(rustbgpd_wire::BgpRole::Provider),
                }
            )),
            "expected RoleMismatchObserved with both roles; got {actions:?}"
        );
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n)
                if n.code == NotificationCode::OpenMessage
                    && n.subcode == open_subcode::ROLE_MISMATCH
        )));

        // Ordering: the observer action MUST come before the
        // SendNotification so the metric is recorded even if the wire send
        // is short-circuited by a downstream error.
        let observer_idx = actions
            .iter()
            .position(|a| matches!(a, Action::RoleMismatchObserved { .. }))
            .expect("RoleMismatchObserved present");
        let notif_idx = actions
            .iter()
            .position(|a| matches!(a, Action::SendNotification(_)))
            .expect("SendNotification present");
        assert!(
            observer_idx < notif_idx,
            "RoleMismatchObserved must precede SendNotification (got idx {observer_idx} vs {notif_idx})"
        );
    }

    #[test]
    fn opensent_role_mismatch_strict_no_remote_role_reports_absent_remote() {
        // Strict mode: we configured Customer; peer didn't advertise Role.
        // The observer action reports the remote Role as absent.
        let mut cfg = test_config();
        cfg.local_role = Some(rustbgpd_wire::BgpRole::Customer);
        cfg.strict_role = true;

        let mut s = Session::new(cfg);
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);

        // peer_open() does NOT include a Role capability.
        let actions = s.handle_event(Event::OpenReceived(peer_open()));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(
            has_action(&actions, |a| matches!(
                a,
                Action::RoleMismatchObserved {
                    local_role: Some(rustbgpd_wire::BgpRole::Customer),
                    remote_role: ReceivedRole::Absent,
                }
            )),
            "strict-mode mismatch must report an absent remote Role; got {actions:?}"
        );
    }

    #[test]
    fn opensent_unassigned_remote_role_is_a_mismatch_reported_as_unrecognized() {
        // Non-strict: a Role capability with an unassigned value (7) or a
        // wrong length is still a received Role that matches no Table 2
        // pair, so the OPEN is refused with 2/11 and the observer action
        // carries the raw value instead of reporting the Role as absent.
        // A mixed OPEN keeps reporting its assigned Role.
        let customer = Capability::Role {
            role: rustbgpd_wire::BgpRole::Customer,
        };
        let raw = |data: &'static [u8]| Capability::Unknown {
            code: 9,
            data: Bytes::from_static(data),
        };
        let cases = [
            (
                vec![raw(&[7])],
                ReceivedRole::Unrecognized(Bytes::from_static(&[7])),
            ),
            (
                vec![raw(&[1, 2])],
                ReceivedRole::Unrecognized(Bytes::from_static(&[1, 2])),
            ),
            (vec![raw(&[])], ReceivedRole::Unrecognized(Bytes::new())),
            (
                vec![raw(&[7]), customer.clone()],
                ReceivedRole::Assigned(rustbgpd_wire::BgpRole::Customer),
            ),
        ];
        for (role_caps, expected) in cases {
            let mut cfg = test_config();
            cfg.local_role = Some(rustbgpd_wire::BgpRole::Customer);

            let mut s = Session::new(cfg);
            s.handle_event(Event::ManualStart);
            s.handle_event(Event::TcpConnectionConfirmed);

            let mut open = peer_open();
            open.capabilities.extend(role_caps);
            let actions = s.handle_event(Event::OpenReceived(open));

            assert_eq!(s.state(), SessionState::Idle);
            assert!(
                has_action(&actions, |a| *a
                    == Action::RoleMismatchObserved {
                        local_role: Some(rustbgpd_wire::BgpRole::Customer),
                        remote_role: expected.clone(),
                    }),
                "expected remote_role {expected:?}; got {actions:?}"
            );
            assert!(has_action(&actions, |a| matches!(
                a,
                Action::SendNotification(n)
                    if n.code == NotificationCode::OpenMessage
                        && n.subcode == open_subcode::ROLE_MISMATCH
            )));
        }
    }

    #[test]
    fn opensent_non_role_open_error_does_not_emit_observer_action() {
        // BAD_PEER_AS (subcode 2) must NOT emit RoleMismatchObserved —
        // that's reserved strictly for subcode 11 (Role Mismatch). Confirms
        // we don't over-fire the observability hook on unrelated rejections.
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);

        let mut bad_open = peer_open();
        bad_open.my_as = 65099;
        bad_open.capabilities = vec![Capability::FourOctetAs { asn: 65099 }];
        let actions = s.handle_event(Event::OpenReceived(bad_open));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(
            !has_action(&actions, |a| matches!(
                a,
                Action::RoleMismatchObserved { .. }
            )),
            "non-role OPEN error must not emit RoleMismatchObserved; got {actions:?}"
        );
    }

    #[test]
    fn opensent_notification_received_goes_idle() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);

        let notif =
            rustbgpd_wire::NotificationMessage::new(NotificationCode::Cease, 0, Bytes::new());
        let actions = s.handle_event(Event::NotificationReceived(notif));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::CloseTcpConnection
        )));
    }

    // ── OpenConfirm state ──────────────────────────────────────────

    #[test]
    fn openconfirm_keepalive_received_goes_established() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        s.handle_event(Event::OpenReceived(peer_open()));
        let actions = s.handle_event(Event::KeepaliveReceived);

        assert_eq!(s.state(), SessionState::Established);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SessionEstablished(_)
        )));
    }

    #[test]
    fn openconfirm_keepalive_timer_sends_keepalive() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        s.handle_event(Event::OpenReceived(peer_open()));
        let actions = s.handle_event(Event::KeepaliveTimerExpires);

        assert!(has_action(&actions, |a| matches!(a, Action::SendKeepalive)));
        assert_eq!(s.state(), SessionState::OpenConfirm);
    }

    #[test]
    fn openconfirm_manual_stop_sends_cease() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        s.handle_event(Event::OpenReceived(peer_open()));
        assert!(s.negotiated().is_some());
        let actions = s.handle_event(Event::ManualStop { reason: None });

        assert_eq!(s.state(), SessionState::Idle);
        assert!(
            s.negotiated().is_none(),
            "OpenConfirm teardown must not leave negotiated metadata visible in Idle"
        );
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n) if n.code == NotificationCode::Cease
        )));
    }

    #[test]
    fn openconfirm_hold_timer_expires_sends_notification() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        s.handle_event(Event::OpenReceived(peer_open()));
        assert!(s.negotiated().is_some());
        let actions = s.handle_event(Event::HoldTimerExpires);

        assert_eq!(s.state(), SessionState::Idle);
        assert!(
            s.negotiated().is_none(),
            "OpenConfirm hold-expiry teardown must clear negotiated metadata"
        );
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n) if n.code == NotificationCode::HoldTimerExpired
        )));
    }

    #[test]
    fn openconfirm_notification_received_goes_idle() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        s.handle_event(Event::OpenReceived(peer_open()));

        let notif =
            rustbgpd_wire::NotificationMessage::new(NotificationCode::Cease, 0, Bytes::new());
        assert!(s.negotiated().is_some());
        let actions = s.handle_event(Event::NotificationReceived(notif));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(
            s.negotiated().is_none(),
            "OpenConfirm NOTIFICATION teardown must clear negotiated metadata"
        );
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::CloseTcpConnection
        )));
    }

    #[test]
    fn openconfirm_tcp_fails_goes_idle() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        s.handle_event(Event::OpenReceived(peer_open()));
        assert!(s.negotiated().is_some());
        let actions = s.handle_event(Event::TcpConnectionFails);

        assert_eq!(s.state(), SessionState::Idle);
        assert!(
            s.negotiated().is_none(),
            "OpenConfirm TCP failure must clear negotiated metadata"
        );
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::CloseTcpConnection
        )));
    }

    // ── Established state ──────────────────────────────────────────

    fn reach_established() -> Session {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        s.handle_event(Event::OpenReceived(peer_open()));
        s.handle_event(Event::KeepaliveReceived);
        assert_eq!(s.state(), SessionState::Established);
        s
    }

    #[test]
    fn established_manual_stop_emits_session_down() {
        let mut s = reach_established();
        let actions = s.handle_event(Event::ManualStop { reason: None });

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(a, Action::SessionDown)));
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n) if n.code == NotificationCode::Cease
        )));
    }

    #[test]
    fn established_bfd_down_sends_typed_cease_and_session_down() {
        let mut session = reach_established();
        let actions = session.handle_event(Event::BfdDown);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::SessionDown))
        );
        assert!(actions.iter().any(|action| matches!(
            action,
            Action::SendNotification(notification)
                if notification.code == NotificationCode::Cease
                    && notification.subcode == cease_subcode::BFD_DOWN
                    && notification.data.is_empty()
        )));
    }

    #[test]
    fn handshake_bfd_down_sends_typed_cease_and_session_down() {
        let mut open_sent = Session::new(test_config());
        open_sent.handle_event(Event::ManualStart);
        open_sent.handle_event(Event::TcpConnectionConfirmed);
        assert_eq!(open_sent.state(), SessionState::OpenSent);

        let mut open_confirm = Session::new(test_config());
        open_confirm.handle_event(Event::ManualStart);
        open_confirm.handle_event(Event::TcpConnectionConfirmed);
        open_confirm.handle_event(Event::OpenReceived(peer_open()));
        assert_eq!(open_confirm.state(), SessionState::OpenConfirm);

        for session in [&mut open_sent, &mut open_confirm] {
            let actions = session.handle_event(Event::BfdDown);
            assert!(has_action(&actions, |action| matches!(
                action,
                Action::SessionDown
            )));
            assert!(has_action(&actions, |action| matches!(
                action,
                Action::SendNotification(notification)
                    if notification.code == NotificationCode::Cease
                        && notification.subcode == cease_subcode::BFD_DOWN
            )));
        }
    }

    #[test]
    fn established_hold_timer_expires_emits_session_down() {
        let mut s = reach_established();
        let actions = s.handle_event(Event::HoldTimerExpires);

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(a, Action::SessionDown)));
    }

    #[test]
    fn established_keepalive_timer_sends_keepalive() {
        let mut s = reach_established();
        let actions = s.handle_event(Event::KeepaliveTimerExpires);

        assert_eq!(s.state(), SessionState::Established);
        assert!(has_action(&actions, |a| matches!(a, Action::SendKeepalive)));
    }

    #[test]
    fn established_keepalive_received_restarts_hold() {
        let mut s = reach_established();
        let actions = s.handle_event(Event::KeepaliveReceived);

        assert_eq!(s.state(), SessionState::Established);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::StartTimer(TimerType::Hold, _)
        )));
    }

    #[test]
    fn established_update_received_restarts_hold() {
        let mut s = reach_established();
        let actions = s.handle_event(Event::UpdateReceived);

        assert_eq!(s.state(), SessionState::Established);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::StartTimer(TimerType::Hold, _)
        )));
    }

    #[test]
    fn established_update_validation_error_tears_down() {
        let mut s = reach_established();
        let notif = rustbgpd_wire::NotificationMessage::new(
            NotificationCode::UpdateMessage,
            3, // Missing Well-known
            Bytes::from_static(&[1]),
        );
        let actions = s.handle_event(Event::UpdateValidationError(notif));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(a, Action::SessionDown)));
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n) if n.code == NotificationCode::UpdateMessage
        )));
    }

    #[test]
    fn established_notification_received_goes_idle() {
        let mut s = reach_established();
        let notif =
            rustbgpd_wire::NotificationMessage::new(NotificationCode::Cease, 0, Bytes::new());
        let actions = s.handle_event(Event::NotificationReceived(notif));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(a, Action::SessionDown)));
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::CloseTcpConnection
        )));
    }

    /// RFC 4271 §8.2.2: on `TcpConnectionFails` in `OpenConfirm` or
    /// `Established` the `ConnectRetryTimer` is set to zero. Idle runs no
    /// timers, so a `ConnectRetry` left armed would later fire as a stale tick.
    #[test]
    fn tcp_fails_into_idle_stops_connect_retry() {
        let mut open_confirm = Session::new(test_config());
        open_confirm.handle_event(Event::ManualStart);
        open_confirm.handle_event(Event::TcpConnectionConfirmed);
        open_confirm.handle_event(Event::OpenReceived(peer_open()));
        assert_eq!(open_confirm.state(), SessionState::OpenConfirm);
        for (name, mut s) in [
            ("OpenConfirm", open_confirm),
            ("Established", reach_established()),
        ] {
            let actions = s.handle_event(Event::TcpConnectionFails);
            assert_eq!(s.state(), SessionState::Idle, "{name}");
            assert_eq!(
                connect_retry_timer_secs(&actions),
                None,
                "{name}: {actions:?}"
            );
            assert!(
                has_action(&actions, |a| matches!(
                    a,
                    Action::StopTimer(TimerType::ConnectRetry)
                )),
                "{name}: {actions:?}"
            );
        }
    }

    #[test]
    fn established_tcp_fails_goes_idle() {
        let mut s = reach_established();
        let actions = s.handle_event(Event::TcpConnectionFails);

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(a, Action::SessionDown)));
    }

    /// A passive session never asks for a dial or a retry timer, whatever
    /// happens to its connections, and still completes a handshake.
    #[test]
    fn a_passive_session_waits_in_active_and_never_dials() {
        let mut config = test_config();
        config.passive = true;
        let mut s = Session::new(config);
        let mut seen = Vec::new();
        for (event, state) in [
            (Event::ManualStart, SessionState::Active),
            (Event::TcpConnectionFails, SessionState::Active),
            (Event::TcpConnectionConfirmed, SessionState::OpenSent),
            // Lost before the OPEN: back to waiting.
            (Event::TcpConnectionFails, SessionState::Active),
            (Event::TcpConnectionConfirmed, SessionState::OpenSent),
            (Event::OpenReceived(peer_open()), SessionState::OpenConfirm),
            (Event::KeepaliveReceived, SessionState::Established),
            (Event::TcpConnectionFails, SessionState::Idle),
            (Event::ManualStart, SessionState::Active),
            (Event::ManualStop { reason: None }, SessionState::Idle),
        ] {
            seen.extend(s.handle_event(event));
            assert_eq!(s.state(), state);
        }
        assert!(!has_action(&seen, |a| matches!(
            a,
            Action::InitiateTcpConnection | Action::StartTimer(TimerType::ConnectRetry, _)
        )));
    }

    /// RFC 4271 §8.2.2: a start event outside Idle is ignored. It must not
    /// tear the session down or advance the connect-retry backoff.
    #[test]
    fn manual_start_outside_idle_is_ignored() {
        let mut acted = Vec::new();
        for state in [
            SessionState::Connect,
            SessionState::Active,
            SessionState::OpenSent,
            SessionState::OpenConfirm,
            SessionState::Established,
        ] {
            // Detour through a TCP failure so the connect-retry counter is
            // non-zero: a start that reset it would show.
            let mut s = Session::new(test_config());
            s.handle_event(Event::ManualStart);
            s.handle_event(Event::TcpConnectionFails);
            if state != SessionState::Active {
                s.handle_event(Event::ConnectRetryTimerExpires);
            }
            if !matches!(state, SessionState::Connect | SessionState::Active) {
                s.handle_event(Event::TcpConnectionConfirmed);
            }
            if matches!(state, SessionState::OpenConfirm | SessionState::Established) {
                s.handle_event(Event::OpenReceived(peer_open()));
            }
            if state == SessionState::Established {
                s.handle_event(Event::KeepaliveReceived);
            }
            assert_eq!(s.state(), state);
            let counter = s.connect_retry_counter();
            assert!(counter >= 1, "{state:?}");
            let had_negotiated = s.negotiated().is_some();
            assert_eq!(
                had_negotiated,
                matches!(state, SessionState::OpenConfirm | SessionState::Established),
                "{state:?}"
            );
            let actions = s.handle_event(Event::ManualStart);
            if s.negotiated().is_some() != had_negotiated {
                acted.push((state, actions.clone()));
            }
            if !actions.is_empty() || s.state() != state || s.connect_retry_counter() != counter {
                acted.push((state, actions));
            }
        }
        assert!(
            acted.is_empty(),
            "ManualStart acted outside Idle: {acted:?}"
        );
    }

    #[test]
    fn established_unexpected_event_sends_fsm_error() {
        let mut s = reach_established();
        let actions = s.handle_event(Event::OpenReceived(peer_open()));

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(a, Action::SessionDown)));
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n) if n.code == NotificationCode::FsmError
                && n.subcode == 3 && n.data.as_ref() == [1]
        )));
    }

    #[test]
    fn unexpected_internal_events_keep_unspecified_fsm_error() {
        for state in [
            SessionState::OpenSent,
            SessionState::OpenConfirm,
            SessionState::Established,
        ] {
            let mut session = Session::new(test_config());
            session.handle_event(Event::ManualStart);
            session.handle_event(Event::TcpConnectionConfirmed);
            if state != SessionState::OpenSent {
                session.handle_event(Event::OpenReceived(peer_open()));
            }
            if state == SessionState::Established {
                session.handle_event(Event::KeepaliveReceived);
            }
            let actions = session.handle_event(Event::TcpConnectionConfirmed);
            assert!(
                has_action(&actions, |action| matches!(
                    action,
                    Action::SendNotification(notification)
                        if notification.code == NotificationCode::FsmError
                            && notification.subcode == 0 && notification.data.is_empty()
                )),
                "{state:?}: {actions:?}"
            );
        }
    }

    #[test]
    fn pre_established_update_validation_errors_name_the_message() {
        for (state, subcode) in [(SessionState::OpenSent, 1), (SessionState::OpenConfirm, 2)] {
            let mut session = Session::new(test_config());
            session.handle_event(Event::ManualStart);
            session.handle_event(Event::TcpConnectionConfirmed);
            if state == SessionState::OpenConfirm {
                session.handle_event(Event::OpenReceived(peer_open()));
            }
            let actions = session.handle_event(Event::UpdateValidationError(
                rustbgpd_wire::NotificationMessage::new(
                    NotificationCode::UpdateMessage,
                    3,
                    Bytes::from_static(&[1]),
                ),
            ));
            assert!(
                has_action(&actions, |action| matches!(
                    action,
                    Action::SendNotification(notification)
                        if notification.code == NotificationCode::FsmError
                            && notification.subcode == subcode && notification.data.as_ref() == [2]
                )),
                "{state:?}: {actions:?}"
            );
        }
    }

    /// Only Established input reaches the RIB, so every exit from
    /// Established must emit `SessionDown` before the Idle transition: the
    /// transport withdraws the session's routes on it.
    #[test]
    fn every_established_exit_emits_session_down_before_idle() {
        let notification =
            rustbgpd_wire::NotificationMessage::new(NotificationCode::Cease, 0, Bytes::new());
        let events = [
            Event::ManualStart,
            Event::ManualStop { reason: None },
            Event::AdministrativeReset { reason: None },
            Event::BfdDown,
            Event::ConnectRetryTimerExpires,
            Event::HoldTimerExpires,
            Event::KeepaliveTimerExpires,
            Event::TcpConnectionConfirmed,
            Event::TcpConnectionAcknowledged,
            Event::TcpConnectionFails,
            Event::OpenReceived(peer_open()),
            Event::KeepaliveReceived,
            Event::NotificationReceived(notification.clone()),
            Event::UpdateReceived,
            Event::RouteRefreshReceived {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Event::UpdateValidationError(notification),
            Event::DecodeError(rustbgpd_wire::DecodeError::UnknownMessageType(9)),
        ];
        for event in events {
            let name = event.name();
            let mut s = reach_established();
            let actions = s.handle_event(event);
            let idle = actions.iter().position(|a| {
                matches!(
                    a,
                    Action::StateChanged {
                        new: SessionState::Idle,
                        ..
                    }
                )
            });
            let down = actions
                .iter()
                .position(|a| matches!(a, Action::SessionDown));
            match idle {
                Some(idle) => assert!(
                    down.is_some_and(|down| down < idle),
                    "{name}: Established -> Idle without a preceding SessionDown"
                ),
                None => assert!(down.is_none(), "{name}: SessionDown without leaving"),
            }
        }
    }

    #[test]
    fn established_manual_stop_with_reason_includes_data() {
        let mut s = reach_established();
        let reason_data = rustbgpd_wire::notification::encode_shutdown_communication("maintenance");
        let actions = s.handle_event(Event::ManualStop {
            reason: Some(reason_data.clone()),
        });

        assert_eq!(s.state(), SessionState::Idle);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(n) if n.code == NotificationCode::Cease
                && n.subcode == 2
                && n.data == reason_data
        )));
    }

    // ── Backoff ────────────────────────────────────────────────────

    #[test]
    fn exponential_backoff() {
        let mut s = Session::new(test_config());
        assert_eq!(s.connect_retry_duration(), 30);

        s.connect_retry_counter = 1;
        assert_eq!(s.connect_retry_duration(), 60);

        s.connect_retry_counter = 2;
        assert_eq!(s.connect_retry_duration(), 120);

        s.connect_retry_counter = 3;
        assert_eq!(s.connect_retry_duration(), 240);

        // Capped at 300
        s.connect_retry_counter = 4;
        assert_eq!(s.connect_retry_duration(), 300);

        s.connect_retry_counter = 10;
        assert_eq!(s.connect_retry_duration(), 300);
    }

    #[test]
    fn connect_retry_counter_saturates_at_u32_max() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        assert_eq!(s.state(), SessionState::Connect);
        s.connect_retry_counter = u32::MAX;

        let actions = s.handle_event(Event::TcpConnectionFails);
        assert_eq!(s.state(), SessionState::Active);
        assert_eq!(s.connect_retry_counter(), u32::MAX);
        assert_eq!(
            connect_retry_timer_secs(&actions),
            Some(300),
            "saturating the diagnostic counter must not wrap back to the fast retry path"
        );
    }

    #[test]
    fn tcp_connection_failures_retry_fast_before_backing_off() {
        let mut cfg = test_config();
        cfg.connect_retry_secs = 5;
        let mut s = Session::new(cfg);

        s.handle_event(Event::ManualStart);
        let actions = s.handle_event(Event::TcpConnectionFails);
        assert_eq!(s.state(), SessionState::Active);
        assert_eq!(connect_retry_timer_secs(&actions), Some(1));

        let actions = s.handle_event(Event::TcpConnectionFails);
        assert_eq!(s.state(), SessionState::Active);
        assert_eq!(connect_retry_timer_secs(&actions), Some(1));

        let actions = s.handle_event(Event::TcpConnectionFails);
        assert_eq!(s.state(), SessionState::Active);
        assert_eq!(connect_retry_timer_secs(&actions), Some(5));

        let actions = s.handle_event(Event::TcpConnectionFails);
        assert_eq!(s.state(), SessionState::Active);
        assert_eq!(connect_retry_timer_secs(&actions), Some(10));
    }

    #[test]
    fn open_rejection_does_not_start_fast_tcp_retry_timer() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);

        let mut open = peer_open();
        open.my_as = 65003;
        open.capabilities = vec![Capability::FourOctetAs { asn: 65003 }];
        let actions = s.handle_event(Event::OpenReceived(open));

        assert_eq!(s.state(), SessionState::Idle);
        assert_eq!(connect_retry_timer_secs(&actions), None);
        assert!(has_action(&actions, |a| matches!(
            a,
            Action::SendNotification(_)
        )));
    }

    #[test]
    fn build_open_uses_config() {
        let s = Session::new(test_config());
        let open = s.build_open();
        assert_eq!(open.version, 4);
        assert_eq!(open.my_as, 65001);
        assert_eq!(open.hold_time, 90);
        assert_eq!(open.bgp_identifier, Ipv4Addr::new(10, 0, 0, 1));
        assert_ne!(open.capabilities.len(), 0);
    }

    // ── Stale timer events ─────────────────────────────────────────
    //
    // RFC 4271 §8.1's per-state event tables don't list every (state,
    // timer) pair. A timer firing in a state where it should not be
    // running indicates a daemon-side timer-management bug, not a
    // peer protocol violation; tearing the session down would convert
    // a daemon bug into a real-world reachability outage. Each arm
    // emits a `StaleTimerIgnored` action so the daemon can bump a
    // counter for visibility, but the session stays put.

    /// Helper: assert the actions list is exactly one
    /// `StaleTimerIgnored` for the expected (state, timer).
    fn assert_stale_timer(actions: &[Action], state: SessionState, timer: TimerType) {
        assert_eq!(actions.len(), 1, "expected exactly one action: {actions:?}");
        match &actions[0] {
            Action::StaleTimerIgnored { state: s, timer: t } => {
                assert_eq!(*s, state, "state label mismatch");
                assert_eq!(*t, timer, "timer label mismatch");
            }
            other => panic!("expected StaleTimerIgnored, got {other:?}"),
        }
    }

    /// Drive the session into a state for stale-timer tests. Helper
    /// keeps the per-test setup short.
    fn drive_to(state: SessionState) -> Session {
        let mut s = Session::new(test_config());
        if state == SessionState::Idle {
            return s;
        }
        s.handle_event(Event::ManualStart);
        if state == SessionState::Connect {
            return s;
        }
        if state == SessionState::Active {
            s.handle_event(Event::TcpConnectionFails);
            return s;
        }
        s.handle_event(Event::TcpConnectionConfirmed);
        if state == SessionState::OpenSent {
            return s;
        }
        s.handle_event(Event::OpenReceived(peer_open()));
        if state == SessionState::OpenConfirm {
            return s;
        }
        s.handle_event(Event::KeepaliveReceived);
        assert_eq!(s.state(), SessionState::Established);
        s
    }

    #[test]
    fn administrative_reset_is_authoritative_in_every_state() {
        for state in [
            SessionState::Idle,
            SessionState::Connect,
            SessionState::Active,
            SessionState::OpenSent,
            SessionState::OpenConfirm,
            SessionState::Established,
        ] {
            let mut session = drive_to(state);
            let actions = session.handle_event(Event::AdministrativeReset {
                reason: Some(Bytes::from_static(b"\x04test")),
            });
            assert_eq!(
                session.state(),
                SessionState::Idle,
                "starting from {state:?}"
            );
            let down = actions
                .iter()
                .position(|action| matches!(action, Action::SessionDown))
                .expect("administrative reset always emits authoritative SessionDown");
            let notification = actions.iter().position(|action| {
                matches!(
                    action,
                    Action::SendNotification(notification)
                        if notification.code == NotificationCode::Cease
                            && notification.subcode == cease_subcode::ADMINISTRATIVE_RESET
                )
            });
            if matches!(
                state,
                SessionState::OpenSent | SessionState::OpenConfirm | SessionState::Established
            ) {
                assert!(
                    notification.is_some_and(|notification| notification < down),
                    "{state:?} must send the exact reset reason before SessionDown"
                );
            } else {
                assert_eq!(notification, None, "{state:?} has no open BGP session");
            }
        }
    }

    // -- Idle (none of the timers should be running) --

    #[test]
    fn idle_stale_connect_retry_timer_is_observable() {
        let mut s = drive_to(SessionState::Idle);
        let actions = s.handle_event(Event::ConnectRetryTimerExpires);
        assert_stale_timer(&actions, SessionState::Idle, TimerType::ConnectRetry);
        assert_eq!(s.state(), SessionState::Idle);
    }

    #[test]
    fn idle_stale_hold_timer_is_observable() {
        let mut s = drive_to(SessionState::Idle);
        let actions = s.handle_event(Event::HoldTimerExpires);
        assert_stale_timer(&actions, SessionState::Idle, TimerType::Hold);
        assert_eq!(s.state(), SessionState::Idle);
    }

    #[test]
    fn idle_stale_keepalive_timer_is_observable() {
        let mut s = drive_to(SessionState::Idle);
        let actions = s.handle_event(Event::KeepaliveTimerExpires);
        assert_stale_timer(&actions, SessionState::Idle, TimerType::Keepalive);
        assert_eq!(s.state(), SessionState::Idle);
    }

    // -- Connect (only ConnectRetry should be running) --

    #[test]
    fn connect_stale_hold_timer_does_not_tear_session_down() {
        let mut s = drive_to(SessionState::Connect);
        let actions = s.handle_event(Event::HoldTimerExpires);
        assert_stale_timer(&actions, SessionState::Connect, TimerType::Hold);
        assert_eq!(s.state(), SessionState::Connect);
    }

    #[test]
    fn connect_stale_keepalive_timer_does_not_tear_session_down() {
        let mut s = drive_to(SessionState::Connect);
        let actions = s.handle_event(Event::KeepaliveTimerExpires);
        assert_stale_timer(&actions, SessionState::Connect, TimerType::Keepalive);
        assert_eq!(s.state(), SessionState::Connect);
    }

    // -- Active (only ConnectRetry should be running) --

    #[test]
    fn active_stale_hold_timer_does_not_tear_session_down() {
        let mut s = drive_to(SessionState::Active);
        let actions = s.handle_event(Event::HoldTimerExpires);
        assert_stale_timer(&actions, SessionState::Active, TimerType::Hold);
        assert_eq!(s.state(), SessionState::Active);
    }

    #[test]
    fn active_stale_keepalive_timer_does_not_tear_session_down() {
        let mut s = drive_to(SessionState::Active);
        let actions = s.handle_event(Event::KeepaliveTimerExpires);
        assert_stale_timer(&actions, SessionState::Active, TimerType::Keepalive);
        assert_eq!(s.state(), SessionState::Active);
    }

    // -- OpenSent (only Hold should be running) --

    #[test]
    fn open_sent_stale_connect_retry_timer_does_not_tear_session_down() {
        let mut s = drive_to(SessionState::OpenSent);
        let actions = s.handle_event(Event::ConnectRetryTimerExpires);
        assert_stale_timer(&actions, SessionState::OpenSent, TimerType::ConnectRetry);
        assert_eq!(s.state(), SessionState::OpenSent);
    }

    #[test]
    fn open_sent_stale_keepalive_timer_does_not_tear_session_down() {
        let mut s = drive_to(SessionState::OpenSent);
        let actions = s.handle_event(Event::KeepaliveTimerExpires);
        assert_stale_timer(&actions, SessionState::OpenSent, TimerType::Keepalive);
        assert_eq!(s.state(), SessionState::OpenSent);
    }

    // -- OpenConfirm (Hold + Keepalive should be running) --

    #[test]
    fn open_confirm_stale_connect_retry_timer_does_not_tear_session_down() {
        let mut s = drive_to(SessionState::OpenConfirm);
        let actions = s.handle_event(Event::ConnectRetryTimerExpires);
        assert_stale_timer(&actions, SessionState::OpenConfirm, TimerType::ConnectRetry);
        assert_eq!(s.state(), SessionState::OpenConfirm);
    }

    // -- Established (Hold + Keepalive should be running) --

    #[test]
    fn established_stale_connect_retry_timer_does_not_tear_session_down() {
        let mut s = drive_to(SessionState::Established);
        let actions = s.handle_event(Event::ConnectRetryTimerExpires);
        assert_stale_timer(&actions, SessionState::Established, TimerType::ConnectRetry);
        assert_eq!(s.state(), SessionState::Established);
        // Crucially: no SessionDown action — the existing established
        // session is undisturbed.
        assert!(
            !has_action(&actions, |a| matches!(a, Action::SessionDown)),
            "stale connect-retry must not emit SessionDown: {actions:?}"
        );
    }

    #[test]
    fn connect_and_active_manual_or_bfd_teardown_is_silent() {
        for state in [SessionState::Connect, SessionState::Active] {
            for event in [Event::ManualStop { reason: None }, Event::BfdDown] {
                let mut s = drive_to(state);
                let actions = s.handle_event(event);
                assert_eq!(s.state(), SessionState::Idle, "{state:?}");
                assert!(
                    !has_action(&actions, |a| matches!(a, Action::SendNotification(_))),
                    "{state:?} must not send NOTIFICATION on teardown: {actions:?}"
                );
            }
        }
    }

    #[test]
    fn notification_received_before_or_after_established_is_silent() {
        for state in [
            SessionState::OpenSent,
            SessionState::OpenConfirm,
            SessionState::Established,
        ] {
            let mut s = drive_to(state);
            let notif =
                rustbgpd_wire::NotificationMessage::new(NotificationCode::Cease, 0, Bytes::new());
            let actions = s.handle_event(Event::NotificationReceived(notif));
            assert_eq!(s.state(), SessionState::Idle, "{state:?}");
            assert!(
                !has_action(&actions, |a| matches!(a, Action::SendNotification(_))),
                "{state:?} must not reply to NOTIFICATION: {actions:?}"
            );
        }
    }

    #[test]
    fn openconfirm_and_established_tcp_failure_is_silent() {
        for state in [SessionState::OpenConfirm, SessionState::Established] {
            let mut s = drive_to(state);
            let actions = s.handle_event(Event::TcpConnectionFails);
            assert_eq!(s.state(), SessionState::Idle, "{state:?}");
            assert!(
                !has_action(&actions, |a| matches!(a, Action::SendNotification(_))),
                "{state:?} TCP failure must not send NOTIFICATION: {actions:?}"
            );
        }
    }

    #[test]
    fn decode_error_notifications_preserve_mapping_across_states() {
        for state in [SessionState::OpenSent, SessionState::OpenConfirm] {
            let mut s = drive_to(state);
            let actions = s.handle_event(Event::DecodeError(DecodeError::InvalidMarker));
            assert_eq!(s.state(), SessionState::Idle, "{state:?}");
            assert!(
                has_action(&actions, |a| matches!(
                    a,
                    Action::SendNotification(n)
                        if n.code == NotificationCode::MessageHeader
                            && n.subcode == 1
                            && n.data.is_empty()
                )),
                "{state:?}: {actions:?}"
            );
        }
        let mut s = drive_to(SessionState::Established);
        let actions = s.handle_event(Event::DecodeError(DecodeError::UpdateLengthMismatch {
            detail: "test".into(),
        }));
        assert_eq!(s.state(), SessionState::Idle);
        assert!(
            has_action(&actions, |a| matches!(
                a,
                Action::SendNotification(n)
                    if n.code == NotificationCode::UpdateMessage
                        && n.subcode == 1
                        && n.data.is_empty()
            )),
            "Established: {actions:?}"
        );
    }

    #[test]
    fn open_sent_zero_hold_time_stops_hold_timer_without_starting_keepalive() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        let mut open = peer_open();
        open.hold_time = 0;
        let actions = s.handle_event(Event::OpenReceived(open));
        assert_eq!(s.state(), SessionState::OpenConfirm);
        assert!(
            has_action(&actions, |a| matches!(
                a,
                Action::StopTimer(TimerType::Hold)
            )),
            "{actions:?}"
        );
        assert!(
            !has_action(&actions, |a| matches!(
                a,
                Action::StartTimer(timer, _)
                    if matches!(timer, TimerType::Hold | TimerType::Keepalive)
            )),
            "{actions:?}"
        );
    }

    #[test]
    fn open_confirm_keepalive_hold_timer_respects_zero_and_positive_hold_time() {
        for hold_time in [0u16, 60] {
            let mut s = Session::new(test_config());
            s.handle_event(Event::ManualStart);
            s.handle_event(Event::TcpConnectionConfirmed);
            let mut open = peer_open();
            open.hold_time = hold_time;
            s.handle_event(Event::OpenReceived(open));
            assert_eq!(s.state(), SessionState::OpenConfirm);
            let negotiated_hold = u32::from(s.negotiated().expect("negotiated").hold_time);
            let actions = s.handle_event(Event::KeepaliveReceived);
            assert_eq!(s.state(), SessionState::Established);
            if hold_time == 0 {
                assert!(
                    !has_action(&actions, |a| matches!(
                        a,
                        Action::StartTimer(TimerType::Hold, _)
                    )),
                    "{actions:?}"
                );
            } else {
                assert!(
                    has_action(&actions, |a| matches!(
                        a,
                        Action::StartTimer(TimerType::Hold, secs) if *secs == negotiated_hold
                    )),
                    "{actions:?}"
                );
            }
        }
    }

    #[test]
    fn established_keepalive_does_not_start_hold_timer_for_zero_hold_time() {
        let mut s = Session::new(test_config());
        s.handle_event(Event::ManualStart);
        s.handle_event(Event::TcpConnectionConfirmed);
        let mut open = peer_open();
        open.hold_time = 0;
        s.handle_event(Event::OpenReceived(open));
        s.handle_event(Event::KeepaliveReceived);
        assert_eq!(s.state(), SessionState::Established);
        let actions = s.handle_event(Event::KeepaliveReceived);
        assert!(
            !has_action(&actions, |a| matches!(
                a,
                Action::StartTimer(TimerType::Hold, _)
            )),
            "{actions:?}"
        );
    }

    #[test]
    fn unexpected_keepalive_and_route_refresh_report_message_type() {
        for (state, event, expected_subcode, expected_type) in [
            (SessionState::OpenSent, Event::KeepaliveReceived, 1u8, 4u8),
            (
                SessionState::OpenSent,
                Event::RouteRefreshReceived {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                1,
                5,
            ),
            (
                SessionState::OpenConfirm,
                Event::RouteRefreshReceived {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                2,
                5,
            ),
        ] {
            let mut s = drive_to(state);
            let actions = s.handle_event(event);
            assert_eq!(s.state(), SessionState::Idle, "{state:?}");
            assert!(
                has_action(&actions, |a| matches!(
                    a,
                    Action::SendNotification(n)
                        if n.code == NotificationCode::FsmError
                            && n.subcode == expected_subcode
                            && n.data.as_ref() == [expected_type]
                )),
                "{state:?}: {actions:?}"
            );
        }
    }
}
