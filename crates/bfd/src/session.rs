//! Asynchronous BFD session state machine (RFC 5880 §6.8), pure and
//! sans-IO. It consumes [`Event`]s and produces [`Action`]s; the actor owns the
//! sockets, the real clock, and transmit jitter. Demand mode, echo, and
//! authentication are out of scope for this implementation.

use std::time::Duration;

use crate::action::{Action, TimerKind};
use crate::event::Event;
use crate::packet::{ControlPacket, Diagnostic};
use crate::state::SessionState;

/// RFC 5880 §6.8.3: while the session is not Up, the transmit interval must be
/// at least one second so idle sessions consume negligible bandwidth.
pub const SLOW_TX_INTERVAL_US: u32 = 1_000_000;

// Allow up to one slow interval each way for a Poll and its Final.
const POLL_RTT_BOUND: Duration = Duration::from_secs(2);

/// Ceiling on how far the peer's advertised Desired Min TX can stretch our
/// detection time (five minutes). RFC 5880 §6.8.4 sets no upper bound, so
/// without one a single unauthenticated packet could push detection to the
/// wire maximum times 255 (over twelve days). Five minutes still covers the
/// largest multiplier (255) at the §6.8.3 one-second slow rate. A peer that
/// really transmits more slowly tolerates fewer missed packets, and times out
/// even without loss once its transmit interval exceeds the window.
const MAX_REMOTE_DETECT_TIME_US: u64 = 300_000_000;

/// Error constructing a [`Session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// The local discriminator was zero. RFC 5880 §6.8.6 requires it to be
    /// non-zero, or every packet we emit is discarded by a compliant peer.
    #[error("local discriminator must be non-zero (RFC 5880 §6.8.6)")]
    ZeroDiscriminator,
}

/// Static configuration for a session. Intervals are in microseconds.
///
/// The configured intervals stay fixed. The advertised transmit interval
/// changes when entering or leaving `Up` if the slow floor applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConfig {
    /// Our discriminator. Must be non-zero and unique per local session.
    pub local_discriminator: u32,
    /// Our desired minimum transmit interval once Up (microseconds).
    pub desired_min_tx_interval_us: u32,
    /// Our required minimum receive interval (microseconds).
    pub required_min_rx_interval_us: u32,
    /// Detection multiplier we advertise (clamped to at least 1).
    pub detect_mult: u8,
}

/// Only scheduled transmissions start a sequence. If a second change comes
/// before the first Final, finish the old sequence but still owe a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Poll {
    Idle,
    Pending,
    Sent,
    Superseded,
    // RFC 5880 §6.8.3 option 3: wait for a packet without Final, with
    // or without a new interval already waiting to be polled.
    Deferred,
    Answered,
}

/// A BFD session. Construct with [`Session::new`]; drive with [`Session::handle`];
/// tear down with [`Session::administratively_down`].
#[derive(Debug, Clone)]
pub struct Session {
    cfg: SessionConfig,
    state: SessionState,
    local_diag: Diagnostic,
    remote_discriminator: u32,
    /// Peer's Required Min RX — bounds how fast *we* transmit.
    remote_min_rx_us: u32,
    /// Peer's last Desired Min TX — feeds our detection time.
    remote_desired_min_tx_us: u32,
    remote_detect_mult: u8,
    /// Whether any valid control packet has been received yet. Gates the
    /// detection timer (which can't be inferred from the remote's interval
    /// fields, since 0 is a legal advertisement).
    remote_seen: bool,
    poll: Poll,
    /// Last transmit interval we asked the actor to arm (`None` = tx stopped).
    current_tx_interval_us: Option<u32>,
    /// Whether the most recent reason this session is not Up is the remote
    /// signaling `AdminDown` (vs a detection timeout or a remote-signaled
    /// `Down`). RFC 5882 §4.2: a client with its own liveness should take no
    /// control-protocol action on a remote `AdminDown`, so the BGP coupling uses
    /// this to distinguish "peer disabled BFD" from a genuine liveness failure.
    remote_admin_down: bool,
}

impl Session {
    /// Create a session in the `Down` state and arm the (slow) transmit timer.
    /// Returns the session and the initial actions the actor must perform.
    ///
    /// # Errors
    /// Returns [`SessionError::ZeroDiscriminator`] if `cfg.local_discriminator`
    /// is 0 — a non-zero discriminator is required by RFC 5880 §6.8.6 (the
    /// `DiscriminatorAllocator` guarantees it).
    pub fn new(mut cfg: SessionConfig) -> Result<(Session, Vec<Action>), SessionError> {
        if cfg.local_discriminator == 0 {
            return Err(SessionError::ZeroDiscriminator);
        }
        cfg.detect_mult = cfg.detect_mult.max(1);
        let tx = max(
            slow_or_fast(SessionState::Down, cfg.desired_min_tx_interval_us),
            1,
        );
        let session = Session {
            cfg,
            state: SessionState::Down,
            local_diag: Diagnostic::None,
            remote_discriminator: 0,
            // RFC 5880 §6.8.1: RemoteMinRxInterval is initialized to 1.
            remote_min_rx_us: 1,
            remote_desired_min_tx_us: 0,
            remote_detect_mult: 1,
            remote_seen: false,
            poll: Poll::Idle,
            current_tx_interval_us: Some(tx),
            remote_admin_down: false,
        };
        let actions = vec![Action::StartTimer {
            kind: TimerKind::Tx,
            interval_us: u64::from(tx),
        }];
        Ok((session, actions))
    }

    /// Current session state.
    #[must_use]
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Our local discriminator.
    #[must_use]
    pub fn local_discriminator(&self) -> u32 {
        self.cfg.local_discriminator
    }

    /// The discriminator we have learned for the remote end (0 until learned).
    #[must_use]
    pub fn remote_discriminator(&self) -> u32 {
        self.remote_discriminator
    }

    /// The remote's Required Min RX interval from its last accepted packet,
    /// initialized to 1 before the peer is heard (RFC 5880 §6.8.1).
    #[must_use]
    pub fn remote_min_rx_interval_us(&self) -> u32 {
        self.remote_min_rx_us
    }

    /// Whether a packet with Your Discriminator zero and the given My
    /// Discriminator may select this session.
    ///
    /// RFC 5880 §6.8.6 leaves the selection of a zero-Your-Discriminator
    /// packet to the receiver, and a packet that selects no session is
    /// discarded. A Down session accepts it: that is the bootstrap, and a
    /// discriminator learned before it went Down may be stale (the peer
    /// restarted with a new one).
    /// An Init or Up session has learned the peer's discriminator and accepts
    /// a zero Your Discriminator only from that discriminator, which is how
    /// the real peer signals Down after its own detection timeout zeroed
    /// `bfd.RemoteDiscr` (§6.8.1). Any other such packet matched this session
    /// by source address alone, which an on-link sender can spoof.
    #[must_use]
    pub fn admits_zero_your_discriminator(&self, my_discriminator: u32) -> bool {
        !matches!(self.state, SessionState::Init | SessionState::Up)
            || my_discriminator == self.remote_discriminator
    }

    /// Whether this session is down because the remote signaled `AdminDown`
    /// (rather than a detection timeout or remote-signaled `Down`). RFC 5882
    /// §4.2: the BGP coupling uses this to avoid tearing a non-strict BGP
    /// session down when the peer merely disabled BFD administratively.
    #[must_use]
    pub fn remote_admin_down(&self) -> bool {
        self.remote_admin_down
    }

    /// Drive the state machine with a runtime event.
    #[must_use]
    pub fn handle(&mut self, event: Event) -> Vec<Action> {
        match event {
            Event::PacketReceived(pkt) => self.on_packet(&pkt),
            Event::TxTimerExpires { since_last_poll } => self.on_tx_timer(since_last_poll),
            Event::DetectTimerExpires => self.on_detect_timer(),
        }
    }

    /// A packet with the Poll bit left the host. Only then can a Final answer
    /// it: after a failed send, one that arrives belongs to an earlier Poll.
    pub fn poll_sent(&mut self) {
        if self.poll == Poll::Pending {
            self.poll = Poll::Sent;
        }
    }

    /// Administratively shut the session down: emit a final `AdminDown` packet
    /// so the peer goes Down promptly (RFC 5880 §6.8.16), then stop the timers.
    #[must_use]
    pub fn administratively_down(&mut self) -> Vec<Action> {
        if self.state == SessionState::AdminDown {
            return Vec::new();
        }
        let old = self.state;
        self.state = SessionState::AdminDown;
        self.local_diag = Diagnostic::AdministrativelyDown;
        // This is our own administrative shutdown, not the remote's.
        self.remote_admin_down = false;
        self.poll = Poll::Idle;
        self.current_tx_interval_us = None;
        vec![
            Action::StateChanged {
                old,
                new: SessionState::AdminDown,
                diagnostic: self.local_diag,
            },
            Action::SendPacket(self.build_packet(false, false)),
            Action::StopTimer {
                kind: TimerKind::Tx,
            },
            Action::StopTimer {
                kind: TimerKind::Detect,
            },
        ]
    }

    fn on_packet(&mut self, pkt: &ControlPacket) -> Vec<Action> {
        // We never negotiate authentication, so a packet claiming it is discarded.
        if pkt.auth_present {
            return Vec::new();
        }
        // A session we have shut down ignores all incoming packets.
        if self.state == SessionState::AdminDown {
            return Vec::new();
        }

        // RFC 5880 §6.8.6 demultiplexing, before touching any session state:
        //  - a non-zero Your Discriminator must select *this* session;
        //  - a zero Your Discriminator is only valid while the sender is still
        //    Down/AdminDown (it hasn't learned us yet).
        if pkt.your_discriminator != 0 && pkt.your_discriminator != self.cfg.local_discriminator {
            return Vec::new();
        }
        if pkt.your_discriminator == 0
            && !matches!(pkt.state, SessionState::Down | SessionState::AdminDown)
        {
            return Vec::new();
        }
        if pkt.your_discriminator == 0 && !self.admits_zero_your_discriminator(pkt.my_discriminator)
        {
            return Vec::new();
        }

        let old_discriminator = self.remote_discriminator;
        self.remote_seen = true;
        self.remote_discriminator = pkt.my_discriminator;
        self.remote_min_rx_us = pkt.required_min_rx_interval;
        self.remote_desired_min_tx_us = pkt.desired_min_tx_interval;
        self.remote_detect_mult = pkt.detect_mult.max(1);

        let mut actions = Vec::new();

        // A Final can also move us to Up, changing our rate on this same
        // packet. It cannot supply the F-clear separator for the next Poll.
        self.poll = match (self.poll, pkt.final_bit) {
            (Poll::Sent, true) => Poll::Answered,
            (Poll::Superseded, true) => Poll::Deferred,
            (Poll::Answered, false) => Poll::Idle,
            (Poll::Deferred, false) => Poll::Pending,
            (poll, _) => poll,
        };

        let old = self.state;
        let was_remote_admin_down = self.remote_admin_down;
        self.apply_fsm(pkt.state);
        if self.state != old || self.remote_admin_down != was_remote_admin_down {
            // RFC 5882 §4.2: report a change in cause even while still Down.
            actions.push(Action::StateChanged {
                old,
                new: self.state,
                diagnostic: self.local_diag,
            });
        }

        // Every received packet resets the detection timer (async mode).
        if let Some(detect) = self.detect_time_us() {
            actions.push(Action::StartTimer {
                kind: TimerKind::Detect,
                interval_us: detect,
            });
        }

        self.update_tx(old, old_discriminator, pkt.poll, &mut actions);
        actions
    }

    fn update_tx(
        &mut self,
        old: SessionState,
        old_discriminator: u32,
        reply: bool,
        actions: &mut Vec<Action>,
    ) {
        // §6.8.3 applies in both directions, even when the peer's receive
        // interval masks the change in our advertised Desired Min TX.
        let fast = self.cfg.desired_min_tx_interval_us;
        if slow_or_fast(old, fast) != slow_or_fast(self.state, fast) {
            self.poll = match self.poll {
                Poll::Idle | Poll::Pending => Poll::Pending,
                Poll::Sent | Poll::Superseded => Poll::Superseded,
                Poll::Answered | Poll::Deferred => Poll::Deferred,
            };
        }

        // §6.8.7: send changed contents between periodic packets. A Final
        // carries the change itself. Our own Poll belongs only on scheduled
        // transmissions (§6.5), never on an extra packet or a Final.
        let changed = old != self.state || old_discriminator != self.remote_discriminator;
        if reply
            || (changed
                && self.remote_min_rx_us != 0
                && matches!(self.poll, Poll::Idle | Poll::Answered))
        {
            actions.push(Action::SendPacket(self.build_packet(false, reply)));
        }
        self.sync_tx_timer(actions);
    }

    fn on_tx_timer(&self, since_last_poll: Option<Duration>) -> Vec<Action> {
        if self.current_tx_interval_us.is_none() || self.state == SessionState::AdminDown {
            return Vec::new();
        }
        let interval = self.tx_interval_us();
        // An ordinary packet can separate two Finals for the same sequence.
        // Apply §6.8.3 option 2 as well as the F-clear check, even across
        // a detection timeout. Never delay retransmits of the current Poll.
        let poll = match self.poll {
            Poll::Pending => since_last_poll.is_none_or(|age| age >= POLL_RTT_BOUND),
            Poll::Sent | Poll::Superseded => true,
            Poll::Idle | Poll::Answered | Poll::Deferred => false,
        };
        vec![
            Action::SendPacket(self.build_packet(poll, false)),
            Action::StartTimer {
                kind: TimerKind::Tx,
                interval_us: u64::from(interval),
            },
        ]
    }

    fn on_detect_timer(&mut self) -> Vec<Action> {
        if self.state == SessionState::AdminDown {
            return Vec::new();
        }
        // RFC 5880 §§6.8.1, 6.8.18: even if already Down, resume discovery
        // without addressing a restarted peer by its old discriminator.
        let old_discriminator = self.remote_discriminator;
        self.remote_discriminator = 0;
        self.remote_min_rx_us = 1;
        // Discovery starts over after a full detection time of silence.
        self.poll = match self.poll {
            Poll::Idle | Poll::Answered => Poll::Idle,
            _ => Poll::Pending,
        };
        let old = self.state;
        let mut actions = Vec::new();
        if old != SessionState::Down {
            self.state = SessionState::Down;
            self.local_diag = Diagnostic::ControlDetectionTimeExpired;
            self.remote_admin_down = false;
            actions.push(Action::StateChanged {
                old,
                new: SessionState::Down,
                diagnostic: self.local_diag,
            });
            actions.push(Action::StopTimer {
                kind: TimerKind::Detect,
            });
        }
        self.update_tx(old, old_discriminator, false, &mut actions);
        actions
    }

    /// RFC 5880 §6.8.6 state transitions (async, no demand).
    fn apply_fsm(&mut self, received: SessionState) {
        // Track whether the remote is signaling AdminDown (RFC 5882 §4.2). Down
        // and Init end it: the remote has started a new handshake. An Up that
        // reaches a Down session does not. A remote cannot come Up on our Down,
        // so that packet was sent before the AdminDown or crossed our Down.
        self.remote_admin_down = received == SessionState::AdminDown
            || (self.remote_admin_down && received == SessionState::Up);
        if received == SessionState::AdminDown {
            if self.state != SessionState::Down {
                self.local_diag = Diagnostic::NeighborSignaledDown;
                self.state = SessionState::Down;
            }
            return;
        }
        match self.state {
            SessionState::Down => match received {
                // Recovering: the most recent state change is now to Init/Up, so
                // the local diagnostic (RFC 5880 §6.8.1) is no longer the prior
                // failure cause. Clear it so a recovered session and its outgoing
                // packets don't keep reporting the stale "detection time expired"
                // / "neighbor signaled down".
                SessionState::Down => {
                    self.state = SessionState::Init;
                    self.local_diag = Diagnostic::None;
                }
                SessionState::Init => {
                    self.state = SessionState::Up;
                    self.local_diag = Diagnostic::None;
                }
                _ => {}
            },
            SessionState::Init => {
                if matches!(received, SessionState::Init | SessionState::Up) {
                    self.state = SessionState::Up;
                    self.local_diag = Diagnostic::None;
                }
            }
            SessionState::Up => {
                if received == SessionState::Down {
                    self.local_diag = Diagnostic::NeighborSignaledDown;
                    self.state = SessionState::Down;
                }
            }
            SessionState::AdminDown => {}
        }
    }

    /// Re-arm or stop the transmit timer if the computed interval changed.
    fn sync_tx_timer(&mut self, actions: &mut Vec<Action>) {
        let desired = self.desired_tx_interval();
        if desired != self.current_tx_interval_us {
            self.current_tx_interval_us = desired;
            match desired {
                Some(interval) => actions.push(Action::StartTimer {
                    kind: TimerKind::Tx,
                    interval_us: u64::from(interval),
                }),
                None => actions.push(Action::StopTimer {
                    kind: TimerKind::Tx,
                }),
            }
        }
    }

    /// The transmit interval we should be using now, or `None` if the peer's
    /// Required Min RX is 0 (it wants no periodic packets, RFC 5880 §6.8.3).
    fn desired_tx_interval(&self) -> Option<u32> {
        if self.remote_min_rx_us == 0 {
            return None;
        }
        Some(self.tx_interval_us())
    }

    fn tx_interval_us(&self) -> u32 {
        let local = slow_or_fast(self.state, self.cfg.desired_min_tx_interval_us);
        max(max(local, self.remote_min_rx_us), 1)
    }

    /// Detection time (microseconds), or `None` before any packet has been
    /// received. RFC 5880 §6.8.4: `remote DetectMult × max(our RequiredMinRx,
    /// remote's last Desired Min TX)`. A peer may legitimately advertise a
    /// Desired Min TX of 0, so "have we heard from the peer" is tracked
    /// separately (`remote_seen`) rather than inferred from that field; the
    /// negotiated interval is clamped to ≥1 so the timer is never zero-duration.
    ///
    /// The peer's Desired Min TX can stretch that window up to
    /// [`MAX_REMOTE_DETECT_TIME_US`], never further. Our own Required Min RX
    /// is not clamped: `remote DetectMult × RequiredMinRx` stays reachable.
    fn detect_time_us(&self) -> Option<u64> {
        if !self.remote_seen {
            return None;
        }
        let mult = u64::from(self.remote_detect_mult);
        let local_rx = u64::from(self.cfg.required_min_rx_interval_us.max(1));
        let rx = local_rx.max(u64::from(self.remote_desired_min_tx_us));
        let ceiling = (mult * local_rx).max(MAX_REMOTE_DETECT_TIME_US);
        Some((mult * rx).min(ceiling))
    }

    fn build_packet(&self, poll: bool, final_bit: bool) -> ControlPacket {
        ControlPacket {
            diagnostic: self.local_diag,
            state: self.state,
            poll,
            final_bit,
            control_plane_independent: false,
            auth_present: false,
            demand: false,
            multipoint: false,
            detect_mult: self.cfg.detect_mult,
            my_discriminator: self.cfg.local_discriminator,
            your_discriminator: self.remote_discriminator,
            desired_min_tx_interval: slow_or_fast(self.state, self.cfg.desired_min_tx_interval_us),
            required_min_rx_interval: self.cfg.required_min_rx_interval_us,
            required_min_echo_rx_interval: 0,
        }
    }
}

/// The effective desired-min-tx for a state: the configured fast value once Up,
/// otherwise at least the slow floor (RFC 5880 §6.8.3).
fn slow_or_fast(state: SessionState, fast_us: u32) -> u32 {
    if state == SessionState::Up {
        fast_us
    } else {
        max(fast_us, SLOW_TX_INTERVAL_US)
    }
}

fn max(a: u32, b: u32) -> u32 {
    if a >= b { a } else { b }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // All local and remote u32 intervals and every nonzero peer multiplier.
    // Only our local requirement may take detection past five minutes.
    #[kani::proof]
    fn bfd_detect_time() {
        let required_min_rx_interval_us: u32 = kani::any();
        let remote_desired_min_tx_us: u32 = kani::any();
        let remote_detect_mult: u8 = kani::any();
        kani::assume(remote_detect_mult >= 1);
        let remote_seen: bool = kani::any();

        let session = Session {
            cfg: SessionConfig {
                local_discriminator: 1,
                desired_min_tx_interval_us: 0,
                required_min_rx_interval_us,
                detect_mult: 1,
            },
            state: SessionState::Down,
            local_diag: Diagnostic::None,
            remote_discriminator: 0,
            remote_min_rx_us: 0,
            remote_desired_min_tx_us,
            remote_detect_mult,
            remote_seen,
            poll: Poll::Idle,
            current_tx_interval_us: None,
            remote_admin_down: false,
        };

        let detect = session.detect_time_us();
        assert!(detect.is_some() == remote_seen);
        kani::cover!(detect.is_none(), "no packet yet");
        if let Some(us) = detect {
            let mult = u64::from(remote_detect_mult);
            let required = u64::from(required_min_rx_interval_us.max(1));
            let desired = u64::from(remote_desired_min_tx_us);
            let local = mult * required;
            kani::cover!(
                us == 300_000_000 && local < 300_000_000,
                "peer reaches the cap"
            );
            kani::cover!(us > u64::from(u32::MAX), "long local window");
            assert!(us != 0 && us <= local.max(300_000_000));
            // Prove the floor by the source of the timer. Comparing two symbolic
            // products directly is expensive; the positive multiplier is shared
            // and both u8 × u32 products fit in u64.
            assert!(
                us == local
                    || (us == 300_000_000 && local <= 300_000_000)
                    || (desired > required && us == mult * desired)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> SessionConfig {
        SessionConfig {
            local_discriminator: 0x0000_00AA,
            desired_min_tx_interval_us: 300_000,
            required_min_rx_interval_us: 300_000,
            detect_mult: 3,
        }
    }

    /// A packet as if from a healthy peer in the given state.
    fn peer(state: SessionState, your_discr: u32) -> ControlPacket {
        ControlPacket {
            diagnostic: Diagnostic::None,
            state,
            poll: false,
            final_bit: false,
            control_plane_independent: false,
            auth_present: false,
            demand: false,
            multipoint: false,
            detect_mult: 3,
            my_discriminator: 0x0000_00BB,
            your_discriminator: your_discr,
            desired_min_tx_interval: 300_000,
            required_min_rx_interval: 300_000,
            required_min_echo_rx_interval: 0,
        }
    }

    fn state_changes(actions: &[Action]) -> Vec<(SessionState, SessionState)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::StateChanged { old, new, .. } => Some((*old, *new)),
                _ => None,
            })
            .collect()
    }

    fn sent(actions: &[Action]) -> Vec<&ControlPacket> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::SendPacket(p) => Some(p),
                _ => None,
            })
            .collect()
    }

    /// The transmit timer fires and its packet leaves the host.
    fn transmit(s: &mut Session) -> Vec<Action> {
        transmit_after(s, POLL_RTT_BOUND)
    }

    fn transmit_after(s: &mut Session, age: Duration) -> Vec<Action> {
        let actions = s.handle(Event::TxTimerExpires {
            since_last_poll: Some(age),
        });
        if sent(&actions).iter().any(|packet| packet.poll) {
            s.poll_sent();
        }
        actions
    }

    #[test]
    fn new_session_starts_down_and_arms_slow_tx() {
        let (s, actions) = Session::new(cfg()).expect("non-zero discriminator");
        assert_eq!(s.state(), SessionState::Down);
        assert_eq!(
            actions,
            vec![Action::StartTimer {
                kind: TimerKind::Tx,
                interval_us: u64::from(SLOW_TX_INTERVAL_US)
            }]
        );
    }

    #[test]
    fn three_way_handshake_down_then_init_then_up() {
        let (mut s, _) = Session::new(cfg()).expect("non-zero discriminator");

        // Peer is Down → we go Down→Init.
        let a1 = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        assert_eq!(s.state(), SessionState::Init);
        assert_eq!(
            state_changes(&a1),
            vec![(SessionState::Down, SessionState::Init)]
        );
        // We learned the peer discriminator.
        assert_eq!(s.remote_discriminator(), 0x0000_00BB);

        // Peer now reflects Init → we go Init→Up and start a Poll.
        let a2 = s.handle(Event::PacketReceived(peer(SessionState::Init, 0x0000_00AA)));
        assert_eq!(s.state(), SessionState::Up);
        assert_eq!(
            state_changes(&a2),
            vec![(SessionState::Init, SessionState::Up)]
        );
        // Coming Up drops us to the fast transmit rate.
        assert!(a2.iter().any(|a| matches!(
            a,
            Action::StartTimer {
                kind: TimerKind::Tx,
                interval_us: 300_000
            }
        )));
        // And it resets the detection timer to detect_mult × negotiated rx.
        assert!(a2.iter().any(|a| matches!(
            a,
            Action::StartTimer {
                kind: TimerKind::Detect,
                interval_us: 900_000
            }
        )));
    }

    #[test]
    fn detection_timeout_brings_session_down_and_slows_tx() {
        let (mut s, _) = bring_up();
        let actions = s.handle(Event::DetectTimerExpires);
        assert_eq!(s.state(), SessionState::Down);
        assert_eq!(
            state_changes(&actions),
            vec![(SessionState::Up, SessionState::Down)]
        );
        // Back to the slow transmit rate.
        assert!(actions.iter().any(|a| matches!(
            a,
            Action::StartTimer {
                kind: TimerKind::Tx,
                interval_us
            } if *interval_us == u64::from(SLOW_TX_INTERVAL_US)
        )));
        // Sent packets now carry the control-detection-time-expired diagnostic.
        let next = transmit(&mut s);
        assert_eq!(
            sent(&next)[0].diagnostic,
            Diagnostic::ControlDetectionTimeExpired
        );
    }

    #[test]
    fn neighbor_admin_down_takes_us_down() {
        let (mut s, _) = bring_up();
        let actions = s.handle(Event::PacketReceived(peer(
            SessionState::AdminDown,
            0x0000_00AA,
        )));
        assert_eq!(s.state(), SessionState::Down);
        assert_eq!(
            state_changes(&actions),
            vec![(SessionState::Up, SessionState::Down)]
        );
        let next = transmit(&mut s);
        assert_eq!(sent(&next)[0].diagnostic, Diagnostic::NeighborSignaledDown);
    }

    #[test]
    fn responds_to_poll_with_an_immediate_final() {
        let (mut s, _) = bring_up();
        let mut polled = peer(SessionState::Up, 0x0000_00AA);
        polled.poll = true;
        let actions = s.handle(Event::PacketReceived(polled));
        let packets = sent(&actions);
        let [reply] = packets.as_slice() else {
            panic!("expected only the immediate Final response");
        };
        assert!(reply.final_bit && !reply.poll);
        assert_eq!(reply.my_discriminator, cfg().local_discriminator);
        assert_eq!(reply.your_discriminator, 0x0000_00BB);
        assert_eq!(
            reply.required_min_rx_interval,
            cfg().required_min_rx_interval_us
        );
        assert_eq!(reply.required_min_echo_rx_interval, 0);
        assert_eq!(reply.detect_mult, cfg().detect_mult);
        assert!(!reply.control_plane_independent);
        assert!(!reply.demand && !reply.multipoint && !reply.auth_present);
    }

    #[test]
    fn periodic_tx_carries_poll_until_final_received() {
        let (mut s, _) = bring_up();
        // After coming Up a Poll Sequence is in progress.
        let tx1 = transmit(&mut s);
        assert!(sent(&tx1)[0].poll, "tx carries Poll during the sequence");

        // Peer answers with Final → Poll Sequence ends.
        let mut fin = peer(SessionState::Up, 0x0000_00AA);
        fin.final_bit = true;
        let _ = s.handle(Event::PacketReceived(fin));
        let tx2 = transmit(&mut s);
        assert!(!sent(&tx2)[0].poll, "Poll cleared after Final");
    }

    fn poll_after_leaving_up(received: Option<SessionState>) -> bool {
        let (mut s, _) = bring_up();
        assert!(
            sent(&transmit(&mut s))[0].poll,
            "the sequence starts when the session comes Up"
        );
        let transition = match received {
            Some(state) => s.handle(Event::PacketReceived(peer(state, 0x0000_00AA))),
            None => s.handle(Event::DetectTimerExpires),
        };
        assert_eq!(s.state(), SessionState::Down);
        assert_eq!(
            state_changes(&transition),
            vec![(SessionState::Up, SessionState::Down)]
        );
        sent(&transmit(&mut s))[0].poll
    }

    #[test]
    fn slow_poll_replaces_outstanding_fast_poll_on_each_exit_from_up() {
        assert!(poll_after_leaving_up(Some(SessionState::Down)));
        assert!(poll_after_leaving_up(Some(SessionState::AdminDown)));
        assert!(poll_after_leaving_up(None));
    }

    #[test]
    fn superseded_poll_needs_a_final_then_a_clear_packet_before_the_next_poll() {
        let (mut s, _) = bring_up();
        let _ = transmit(&mut s);
        let mut down = peer(SessionState::Down, cfg().local_discriminator);
        down.poll = true;
        let reply = s.handle(Event::PacketReceived(down));
        assert!(matches!(sent(&reply).as_slice(), [p] if p.final_bit && !p.poll));
        let mut late = peer(SessionState::Up, cfg().local_discriminator);
        late.final_bit = true;
        let _ = s.handle(Event::PacketReceived(late.clone()));
        assert!(!sent(&transmit(&mut s))[0].poll);
        let _ = s.handle(Event::PacketReceived(late.clone()));
        assert!(!sent(&transmit(&mut s))[0].poll);
        let mut clear = late.clone();
        clear.final_bit = false;
        clear.auth_present = true;
        let _ = s.handle(Event::PacketReceived(clear.clone()));
        assert!(!sent(&transmit(&mut s))[0].poll, "discarded packet");
        clear.auth_present = false;
        let _ = s.handle(Event::PacketReceived(clear));
        // A failed send still leaves the new Poll pending.
        let failed = s.handle(Event::TxTimerExpires {
            since_last_poll: Some(POLL_RTT_BOUND),
        });
        assert!(sent(&failed)[0].poll);
        let _ = s.handle(Event::PacketReceived(late.clone()));
        assert!(sent(&transmit(&mut s))[0].poll);
        let _ = s.handle(Event::PacketReceived(late));
        assert!(!sent(&transmit(&mut s))[0].poll);
    }

    #[test]
    fn unchanged_rate_reports_changes_once_without_polling() {
        const NO_PACKETS: [&ControlPacket; 0] = [];
        let (mut s, _) = Session::new(SessionConfig {
            desired_min_tx_interval_us: SLOW_TX_INTERVAL_US,
            ..cfg()
        })
        .unwrap();
        let mut packet = peer(SessionState::Init, cfg().local_discriminator);
        let up = s.handle(Event::PacketReceived(packet.clone()));
        assert!(matches!(sent(&up).as_slice(), [p] if p.state == SessionState::Up && !p.poll));
        let repeated = s.handle(Event::PacketReceived(packet.clone()));
        assert_eq!(sent(&repeated), NO_PACKETS);
        packet.my_discriminator += 1;
        let updated = s.handle(Event::PacketReceived(packet.clone()));
        assert_eq!(
            sent(&updated)[0].your_discriminator,
            packet.my_discriminator
        );
        packet.required_min_rx_interval = 0;
        packet.state = SessionState::Down;
        let silent = s.handle(Event::PacketReceived(packet.clone()));
        assert_eq!(sent(&silent), NO_PACKETS);
        packet.poll = true;
        let reply = s.handle(Event::PacketReceived(packet));
        assert!(matches!(sent(&reply).as_slice(), [p] if p.final_bit && !p.poll));
    }

    #[test]
    fn administratively_down_emits_admindown_packet_and_stops_timers() {
        let (mut s, _) = bring_up();
        let actions = s.administratively_down();
        assert_eq!(s.state(), SessionState::AdminDown);
        let pkt = sent(&actions)[0];
        assert_eq!(pkt.state, SessionState::AdminDown);
        assert_eq!(pkt.diagnostic, Diagnostic::AdministrativelyDown);
        assert!(actions.contains(&Action::StopTimer {
            kind: TimerKind::Tx
        }));
        assert!(actions.contains(&Action::StopTimer {
            kind: TimerKind::Detect
        }));
        // A shut-down session ignores further packets.
        assert_eq!(
            s.handle(Event::PacketReceived(peer(SessionState::Up, 0x0000_00AA)))
                .len(),
            0
        );
    }

    #[test]
    fn silence_restores_slow_tx_from_up_init_and_down() {
        use SessionState::{AdminDown, Down, Init, Up};
        for (remote, local) in [(Init, Up), (Down, Init), (Up, Down), (AdminDown, Down)] {
            for required in [0, u32::MAX] {
                let (mut s, _) = Session::new(cfg()).unwrap();
                let mut packet = peer(remote, cfg().local_discriminator);
                packet.required_min_rx_interval = required;
                let actions = s.handle(Event::PacketReceived(packet));
                assert_eq!(s.state(), local);
                assert_eq!(detect_interval(&actions), Some(900_000));
                if required == 0 {
                    assert_eq!(transmit(&mut s).len(), 0);
                }

                let actions = s.handle(Event::DetectTimerExpires);
                assert_eq!(s.state(), Down);
                assert_eq!(s.remote_admin_down(), remote == AdminDown);
                if local == Down {
                    assert_eq!(state_changes(&actions).len(), 0);
                } else {
                    assert_eq!(state_changes(&actions), [(local, Down)]);
                }
                assert!(
                    actions.contains(&Action::StartTimer {
                        kind: TimerKind::Tx,
                        interval_us: u64::from(SLOW_TX_INTERVAL_US),
                    }),
                    "{local:?} after RX={required}: {actions:?}"
                );
                let tx = transmit(&mut s);
                let resumed = sent(&tx)[0];
                assert_eq!(resumed.state, Down);
                assert_eq!(
                    resumed.your_discriminator, 0,
                    "{local:?} after {remote:?} with RX={required}"
                );
            }
        }
    }

    #[test]
    fn down_after_expiry_learns_the_returning_peers_discriminator() {
        use SessionState::{Down, Init, Up};
        for your_discriminator in [0, cfg().local_discriminator] {
            for returning in [0xBB, 0xCC] {
                let (mut s, _) = Session::new(cfg()).unwrap();
                let _ = s.handle(Event::PacketReceived(peer(Up, cfg().local_discriminator)));
                assert_eq!(s.state(), Down);
                assert_eq!(s.remote_discriminator(), 0xBB);
                let _ = s.handle(Event::DetectTimerExpires);

                // A delayed Down or a restarted peer can resume the handshake.
                let mut packet = peer(Down, your_discriminator);
                packet.my_discriminator = returning;
                let actions = s.handle(Event::PacketReceived(packet));
                assert_eq!(state_changes(&actions), [(Down, Init)]);
                let tx = transmit(&mut s);
                assert_eq!(sent(&tx)[0].your_discriminator, returning);
            }
        }
    }

    #[test]
    fn down_session_ignores_spurious_detect_timer() {
        let (mut s, _) = Session::new(cfg()).expect("non-zero discriminator");
        assert_eq!(s.handle(Event::DetectTimerExpires).len(), 0);
        assert_eq!(s.state(), SessionState::Down);
    }

    #[test]
    fn discards_packet_addressed_to_a_different_session() {
        let (mut s, _) = bring_up();
        // A packet whose Your Discriminator is some other session's local id is
        // not for us: no actions, no state change, remote discr unchanged.
        let mut stray = peer(SessionState::Down, 0x0000_0099);
        stray.my_discriminator = 0x0000_0CCC;
        assert_eq!(s.handle(Event::PacketReceived(stray)).len(), 0);
        assert_eq!(s.state(), SessionState::Up);
        assert_eq!(s.remote_discriminator(), 0x0000_00BB);
    }

    #[test]
    fn rfc5880_changed_state_is_sent_before_the_next_periodic_packet() {
        let (mut s, _) = Session::new(cfg()).unwrap();
        let actions = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        assert_eq!(s.state(), SessionState::Init);
        assert!(sent(&actions).iter().any(|p| p.state == SessionState::Init));
    }

    #[test]
    fn rfc5880_return_to_slow_rate_starts_a_new_poll_sequence() {
        let (mut s, _) = bring_up();
        assert!(sent(&transmit(&mut s))[0].poll);
        let mut final_reply = peer(SessionState::Up, cfg().local_discriminator);
        final_reply.final_bit = true;
        let _ = s.handle(Event::PacketReceived(final_reply));
        let fast = transmit(&mut s);
        assert!(!sent(&fast)[0].poll);
        assert_eq!(sent(&fast)[0].desired_min_tx_interval, 300_000);
        let _ = s.handle(Event::PacketReceived(peer(
            SessionState::Down,
            cfg().local_discriminator,
        )));
        let slow = transmit(&mut s);
        assert_eq!(sent(&slow)[0].desired_min_tx_interval, 1_000_000);
        assert!(sent(&slow)[0].poll);
    }

    #[test]
    fn zero_local_discriminator_is_rejected() {
        let mut bad = cfg();
        bad.local_discriminator = 0;
        assert!(matches!(
            Session::new(bad),
            Err(SessionError::ZeroDiscriminator)
        ));
    }

    #[test]
    fn detection_arms_even_when_peer_advertises_zero_desired_min_tx() {
        let (mut s, _) = Session::new(cfg()).expect("non-zero discriminator");
        // A peer may legitimately advertise Desired Min TX = 0; detection must
        // still arm, falling back to our Required Min RX (300_000) × the peer's
        // detect_mult (3) = 900_000.
        let mut p = peer(SessionState::Down, 0);
        p.desired_min_tx_interval = 0;
        let actions = s.handle(Event::PacketReceived(p));
        assert!(actions.iter().any(|a| matches!(
            a,
            Action::StartTimer {
                kind: TimerKind::Detect,
                interval_us: 900_000
            }
        )));
    }

    fn detect_interval(actions: &[Action]) -> Option<u64> {
        actions.iter().find_map(|a| match a {
            Action::StartTimer {
                kind: TimerKind::Detect,
                interval_us,
            } => Some(*interval_us),
            _ => None,
        })
    }

    /// The peer's Desired Min TX can stretch detection only up to the
    /// ceiling; just below it the RFC 5880 §6.8.4 product is used as is.
    #[test]
    fn remote_desired_min_tx_cannot_stretch_detection_past_the_ceiling() {
        let (mut s, _) = Session::new(cfg()).expect("non-zero discriminator");
        let mut p = peer(SessionState::Down, 0);
        p.desired_min_tx_interval = u32::MAX;
        p.detect_mult = 255;
        let actions = s.handle(Event::PacketReceived(p));
        assert_eq!(detect_interval(&actions), Some(MAX_REMOTE_DETECT_TIME_US));

        let mut p = peer(SessionState::Down, 0);
        p.desired_min_tx_interval = 1_000_000;
        p.detect_mult = 255;
        let actions = s.handle(Event::PacketReceived(p));
        assert_eq!(detect_interval(&actions), Some(255_000_000));
    }

    /// Our own Required Min RX is local configuration, not peer input: its
    /// product with the peer's multiplier is never clamped.
    #[test]
    fn local_required_min_rx_is_not_clamped() {
        let mut config = cfg();
        config.required_min_rx_interval_us = 600_000_000;
        let (mut s, _) = Session::new(config).expect("non-zero discriminator");
        let actions = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        assert_eq!(detect_interval(&actions), Some(1_800_000_000));
    }

    #[test]
    fn discards_zero_your_discriminator_unless_sender_is_down() {
        let (mut s, _) = Session::new(cfg()).expect("non-zero discriminator");
        // Your Discriminator 0 is only valid while the sender is Down/AdminDown;
        // an Up/Init packet with Your Discr 0 must be ignored.
        assert_eq!(
            s.handle(Event::PacketReceived(peer(SessionState::Up, 0)))
                .len(),
            0
        );
        assert_eq!(s.state(), SessionState::Down);
        // The legitimate bootstrap (Down, Your Discr 0) is accepted.
        let actions = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        assert_eq!(s.state(), SessionState::Init);
        assert_ne!(actions.len(), 0);
    }

    #[test]
    fn init_or_up_session_takes_zero_your_discriminator_only_from_the_learned_peer() {
        let spoof = |state| {
            let mut p = peer(state, 0);
            p.my_discriminator = 0xDEAD_BEEF;
            p
        };

        // Init: the peer's discriminator is learned; a stranger's bootstrap
        // packet is discarded, a repeat from the peer itself is accepted.
        let (mut s, _) = Session::new(cfg()).expect("non-zero discriminator");
        let _ = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        assert_eq!(s.state(), SessionState::Init);
        assert_eq!(
            s.handle(Event::PacketReceived(spoof(SessionState::Down)))
                .len(),
            0
        );
        assert_eq!(s.remote_discriminator(), 0x0000_00BB);
        assert_ne!(
            s.handle(Event::PacketReceived(peer(SessionState::Down, 0)))
                .len(),
            0
        );
        assert_eq!(s.state(), SessionState::Init);

        // Up: a stranger's Down/AdminDown is discarded; the session and the
        // learned discriminator are untouched.
        let (mut s, _) = bring_up();
        for state in [SessionState::Down, SessionState::AdminDown] {
            assert_eq!(s.handle(Event::PacketReceived(spoof(state))).len(), 0);
            assert_eq!(s.state(), SessionState::Up);
            assert_eq!(s.remote_discriminator(), 0x0000_00BB);
        }
        // The peer itself, after its detection timeout zeroed its
        // `bfd.RemoteDiscr`, still brings the session down at once.
        let down = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        assert_eq!(
            state_changes(&down),
            vec![(SessionState::Up, SessionState::Down)]
        );

        assert_eq!(
            first_state_change_diag(&down),
            Some(Diagnostic::NeighborSignaledDown)
        );

        // Down: the learned discriminator may be stale, so a peer that
        // restarted with a new one can bootstrap again.
        let restarted = spoof(SessionState::Down);
        let _ = s.handle(Event::PacketReceived(restarted));
        assert_eq!(s.state(), SessionState::Init);
        assert_eq!(s.remote_discriminator(), 0xDEAD_BEEF);
    }

    #[test]
    fn rfc5880_init_accepts_an_up_peer() {
        let (mut s, _) = Session::new(cfg()).unwrap();
        let _ = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        let changes = s.handle(Event::PacketReceived(peer(
            SessionState::Up,
            cfg().local_discriminator,
        )));
        assert_eq!(
            state_changes(&changes),
            [(SessionState::Init, SessionState::Up)]
        );
    }

    #[test]
    fn rfc5880_unconfigured_authentication_does_not_advance_the_session() {
        let (mut s, _) = Session::new(cfg()).unwrap();
        let mut packet = peer(SessionState::Down, 0);
        packet.auth_present = true;
        assert_eq!(s.handle(Event::PacketReceived(packet)), []);
        assert_eq!(s.state(), SessionState::Down);
        assert_eq!(s.remote_discriminator(), 0);
    }

    /// Bring a fresh session to Up (Down→Init→Up) and return it.
    fn bring_up() -> (Session, Vec<Action>) {
        let (mut s, _) = Session::new(cfg()).expect("non-zero discriminator");
        let _ = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        let actions = s.handle(Event::PacketReceived(peer(SessionState::Init, 0x0000_00AA)));
        assert_eq!(s.state(), SessionState::Up);
        (s, actions)
    }

    fn first_state_change_diag(actions: &[Action]) -> Option<Diagnostic> {
        actions.iter().find_map(|a| match a {
            Action::StateChanged { diagnostic, .. } => Some(*diagnostic),
            _ => None,
        })
    }

    /// The crate README keeps the maintenance-versus-liveness contract in
    /// its bounded RFC-reference table and names the public cause accessor.
    #[test]
    fn bfd_readme_pins_rfc5882_coupling_contract() {
        const README: &str = include_str!("../README.md");
        const START: &str = "## RFC references";
        const END: &str = "## Design";

        let _: fn(&Session) -> bool = Session::remote_admin_down;
        assert_eq!(README.matches(START).count(), 1, "unique section start");
        assert_eq!(README.matches(END).count(), 1, "unique section end");
        let start = README.find(START).expect("RFC-reference section");
        let relative_end = README[start..]
            .find(END)
            .expect("Design section follows RFC references");
        let section = README[start..start + relative_end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");

        assert_eq!(
            section.matches("| RFC 5882 |").count(),
            1,
            "exactly one RFC 5882 coverage row"
        );
        for clause in [
            "BFD-client/BGP coupling (§3.2, §4.1/§4.2)",
            "`Session::remote_admin_down()` distinguishes a peer's administrative disable from a genuine liveness failure",
            "Cause-only flips emit `Action::StateChanged` even when the local state remains `Down`",
            "callers can permit BGP during remote `AdminDown`",
            "without hiding a later remote `Down` or detection timeout",
        ] {
            assert!(section.contains(clause), "missing README clause: {clause}");
        }
    }

    #[test]
    fn remote_admin_down_while_down_is_published() {
        // Local goes Down via detection timeout: a genuine liveness failure.
        let (mut s, _) = bring_up();
        let _ = s.handle(Event::DetectTimerExpires);
        assert_eq!(s.state(), SessionState::Down);
        assert!(!s.remote_admin_down());

        // The remote now signals AdminDown while we are already Down: no local
        // state transition, but the coupling-level reason changed (RFC 5882
        // §4.1: "peer disabled BFD" must let BGP back up), so a Down→Down
        // StateChanged is emitted.
        let a = s.handle(Event::PacketReceived(peer(
            SessionState::AdminDown,
            0x0000_00AA,
        )));
        assert!(s.remote_admin_down());
        assert_eq!(
            state_changes(&a),
            vec![(SessionState::Down, SessionState::Down)]
        );

        // A repeat AdminDown does not change the reason again: no re-emit.
        let a = s.handle(Event::PacketReceived(peer(
            SessionState::AdminDown,
            0x0000_00AA,
        )));
        assert_eq!(state_changes(&a).len(), 0);

        // The peer's return is a handshake, not a cause change while Down.
        let a = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        assert!(!s.remote_admin_down());
        assert_eq!(
            state_changes(&a),
            vec![(SessionState::Down, SessionState::Init)]
        );
    }

    #[test]
    fn an_up_packet_after_the_peers_admin_down_is_not_a_failure() {
        // The peer shuts BFD down, and its last Up packet arrives after its
        // AdminDown. The same happens when the peer enables BFD again and
        // comes Up on our previous Init before it hears our Down.
        let (mut s, _) = bring_up();
        let _ = s.handle(Event::PacketReceived(peer(
            SessionState::AdminDown,
            0x0000_00AA,
        )));
        assert!(s.remote_admin_down());

        let a = s.handle(Event::PacketReceived(peer(SessionState::Up, 0x0000_00AA)));
        assert_eq!(s.state(), SessionState::Down);
        assert!(
            s.remote_admin_down(),
            "an Up does not say that the path failed"
        );
        assert_eq!(state_changes(&a), vec![]);
    }

    #[test]
    fn recovery_clears_stale_failure_diagnostic() {
        // A detection timeout sets the local diagnostic to "detection time
        // expired".
        let (mut s, _) = bring_up();
        let down = s.handle(Event::DetectTimerExpires);
        assert_eq!(s.state(), SessionState::Down);
        assert_eq!(
            first_state_change_diag(&down),
            Some(Diagnostic::ControlDetectionTimeExpired)
        );

        // Recovering Down→Init→Up must clear the diagnostic so the recovered
        // state — and the session's outgoing packets — stop reporting the stale
        // failure cause (RFC 5880 §6.8.1: the diagnostic reflects the *most
        // recent* state change).
        let init = s.handle(Event::PacketReceived(peer(SessionState::Down, 0)));
        assert_eq!(s.state(), SessionState::Init);
        assert_eq!(
            first_state_change_diag(&init),
            Some(Diagnostic::None),
            "Down→Init clears the failure diagnostic"
        );

        let up = s.handle(Event::PacketReceived(peer(SessionState::Init, 0x0000_00AA)));
        assert_eq!(s.state(), SessionState::Up);
        assert!(state_changes(&up).contains(&(SessionState::Init, SessionState::Up)));
        assert_eq!(
            sent(&transmit(&mut s))[0].diagnostic,
            Diagnostic::None,
            "recovered Up packets carry no stale diagnostic"
        );
    }

    #[test]
    fn accessors_report_configured_and_learned_discriminator_and_interval() {
        let mut config = cfg();
        config.local_discriminator = 0x0000_00A5;
        let (mut s, _) = Session::new(config).expect("non-zero discriminator");
        assert_eq!(s.local_discriminator(), 0x0000_00A5);
        assert_eq!(
            s.remote_min_rx_interval_us(),
            1,
            "RFC 5880 §6.8.1 starts RemoteMinRxInterval at 1 us"
        );

        let mut packet = peer(SessionState::Down, 0);
        packet.required_min_rx_interval = 123_456;
        let _ = s.handle(Event::PacketReceived(packet));
        assert_eq!(s.remote_min_rx_interval_us(), 123_456);
    }

    #[test]
    fn profile_transition_preserves_full_local_window_after_multiplier_change() {
        let mut config = cfg();
        config.required_min_rx_interval_us = 1_800_000_000;
        let (mut s, _) = Session::new(config).unwrap();
        let mut packet = peer(SessionState::Init, config.local_discriminator);
        packet.desired_min_tx_interval = SLOW_TX_INTERVAL_US;
        for mult in [2, 3] {
            packet.detect_mult = mult;
            let actions = s.handle(Event::PacketReceived(packet.clone()));
            let detect = detect_interval(&actions);
            assert_eq!(detect, Some(u64::from(mult) * 1_800_000_000));
            packet.state = SessionState::Up;
        }
    }

    #[test]
    fn profile_transition_second_slow_final_cannot_ack_a_lost_fast_poll() {
        let (mut s, _) = bring_up();
        let _ = s.handle(Event::DetectTimerExpires);
        // RTT exceeds one slow interval. The peer receives two Down Polls,
        // first while Down, then in Init. Its Init Finals arrive in order.
        for age_secs in [2, 1] {
            let actions = transmit_after(&mut s, Duration::from_secs(age_secs));
            let slow = sent(&actions)[0];
            assert_eq!(slow.state, SessionState::Down);
            assert!(slow.poll);
        }
        let mut reply = peer(SessionState::Init, cfg().local_discriminator);
        reply.desired_min_tx_interval = SLOW_TX_INTERVAL_US;
        reply.required_min_rx_interval = SLOW_TX_INTERVAL_US;
        reply.final_bit = true;
        let _ = s.handle(Event::PacketReceived(reply.clone()));
        assert_eq!(s.state(), SessionState::Up);
        // The peer sends a periodic Init between the two Finals. Lose our
        // next periodic packet: the second old Final must not acknowledge it.
        let mut clear = reply.clone();
        clear.final_bit = false;
        let _ = s.handle(Event::PacketReceived(clear));
        let lost = transmit_after(&mut s, Duration::from_secs(1));
        let _ = s.handle(Event::PacketReceived(reply));
        let actions = transmit_after(&mut s, Duration::from_secs(2));
        let next = sent(&actions)[0];
        assert!(!sent(&lost)[0].poll);
        assert_eq!(
            next.desired_min_tx_interval,
            cfg().desired_min_tx_interval_us
        );
        assert!(next.poll, "the peer has not acknowledged the fast interval");
    }
}
