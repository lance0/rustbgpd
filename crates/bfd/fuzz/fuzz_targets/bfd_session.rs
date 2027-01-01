#![no_main]
//! Drive the BFD session state machine and compare it with a small model
//! written from RFC 5880 section 6.8.
//!
//! The first four bytes choose the local timers. Then each event takes four
//! bytes: a kind, and for a packet its flags, multiplier and intervals. The
//! packets are built directly, because `decode_bfd_control` covers the codec.

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use rustbgpd_bfd::{
    Action, ControlPacket, Diagnostic, Event, Session, SessionConfig, SessionState, TimerKind,
};

const LOCAL: u32 = 0x0a0a_0a0a;
const SLOW_TX_INTERVAL_US: u32 = 1_000_000;
const INTERVALS: [u32; 8] = [
    0,
    1,
    50_000,
    300_000,
    1_000_000,
    1_000_001,
    60_000_000,
    u32::MAX,
];
/// Documented ceiling on how far the peer can stretch our detection time.
const MAX_REMOTE_DETECT_US: u64 = 300_000_000;

fn interval(byte: u8) -> u32 {
    INTERVALS[usize::from(byte % 8)]
}

fn packet([kind, flags, mult, intervals]: [u8; 4]) -> ControlPacket {
    ControlPacket {
        diagnostic: Diagnostic::from_wire(kind >> 3),
        state: SessionState::from_wire(flags & 3),
        poll: flags & 4 != 0,
        final_bit: flags & 8 != 0,
        control_plane_independent: false,
        // One value in sixteen, so that most packets are acceptable.
        auth_present: mult >> 4 == 15,
        demand: false,
        multipoint: false,
        detect_mult: (mult & 15).max(1),
        my_discriminator: 1 + u32::from(flags >> 4 & 1),
        your_discriminator: [LOCAL, 0, LOCAL, LOCAL + 1][usize::from(flags >> 5 & 3)],
        desired_min_tx_interval: interval(intervals),
        required_min_rx_interval: interval(intervals >> 4),
        required_min_echo_rx_interval: 0,
    }
}

/// Section 6.8.6: whether a packet selects this session.
fn accepted(packet: &ControlPacket, local: SessionState, peer: u32) -> bool {
    use SessionState::{AdminDown, Down, Init, Up};
    let selected = match packet.your_discriminator {
        LOCAL => true,
        // Before the peer has learned our discriminator. In Init and Up the
        // session is already bound to the discriminator that it learned.
        0 => {
            matches!(packet.state, Down | AdminDown)
                && (!matches!(local, Init | Up) || packet.my_discriminator == peer)
        }
        _ => false,
    };
    selected && !packet.auth_present && local != AdminDown
}

/// The state machine of section 6.2 and the state selection of 6.8.6.
fn next_state(local: SessionState, remote: SessionState) -> SessionState {
    use SessionState::{AdminDown, Down, Init, Up};
    match (local, remote) {
        (_, AdminDown) => Down,
        (Down, Down) => Init,
        (Down, Init) | (Init, Init | Up) => Up,
        (Up, Down) => Down,
        (unchanged, _) => unchanged,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Poll {
    Idle,
    Pending,
    Sent,
}

fn detect_timer(actions: &[Action]) -> Option<u64> {
    actions.iter().find_map(|action| match action {
        Action::StartTimer {
            kind: TimerKind::Detect,
            interval_us,
        } => Some(*interval_us),
        _ => None,
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&[tx, rx, mult, _], events)) = data.split_first_chunk() else {
        return;
    };
    let config = SessionConfig {
        local_discriminator: LOCAL,
        desired_min_tx_interval_us: interval(tx),
        required_min_rx_interval_us: interval(rx),
        detect_mult: mult,
    };
    let (mut session, _) = Session::new(config).expect("nonzero discriminator");
    // The model: our state and what the last accepted packet told us.
    let (mut state, mut peer, mut peer_min_rx) = (SessionState::Down, 0, 1);
    let mut poll = Poll::Idle;
    let mut need_clear = false;
    let mut poll_age: Option<Duration> = None;
    let mut changed_while_sent = false;

    for event in events.as_chunks::<4>().0 {
        let before = state;
        let old_peer = peer;
        let mut reply_final = false;
        let mut periodic = false;
        let mut dropped = false;
        let actions = match event[0] % 8 {
            0..=4 => {
                let packet = packet(*event);
                let actions = session.handle(Event::PacketReceived(packet.clone()));
                if !accepted(&packet, state, peer) {
                    assert!(actions.is_empty(), "discarded packet had an effect");
                    assert_eq!(session.state(), state);
                    continue;
                }

                if !packet.final_bit {
                    need_clear = false;
                } else if poll == Poll::Sent {
                    need_clear = true;
                    poll = if changed_while_sent {
                        Poll::Pending
                    } else {
                        Poll::Idle
                    };
                    changed_while_sent = false;
                }
                peer = packet.my_discriminator;
                peer_min_rx = packet.required_min_rx_interval;
                state = next_state(state, packet.state);
                reply_final = packet.poll;

                // Section 6.8.4, below the documented ceiling.
                let mult = u64::from(packet.detect_mult);
                let local = u64::from(config.required_min_rx_interval_us.max(1));
                let detect = mult * local.max(packet.desired_min_tx_interval.into());
                let detect = detect.min(MAX_REMOTE_DETECT_US.max(mult * local));
                assert_eq!(detect_timer(&actions), Some(detect), "detection time");
                actions
            }
            5 | 6 if event[1] & 1 == 0 => {
                poll_age =
                    poll_age.map(|age| age + Duration::from_millis(u64::from(event[3]) * 10));
                let actions = session.handle(Event::TxTimerExpires {
                    since_last_poll: poll_age,
                });
                periodic = peer_min_rx != 0 && state != SessionState::AdminDown;
                if periodic {
                    // The socket can refuse the packet.
                    dropped = event[2] & 1 != 0;
                    assert!(matches!(
                        actions.as_slice(),
                        [
                            Action::SendPacket(_),
                            Action::StartTimer {
                                kind: TimerKind::Tx,
                                ..
                            }
                        ]
                    ));
                } else {
                    assert!(actions.is_empty());
                }
                actions
            }
            5 | 6 => {
                if state != SessionState::AdminDown {
                    (state, peer, peer_min_rx) = (SessionState::Down, 0, 1);
                    need_clear = false;
                    changed_while_sent = false;
                    if poll == Poll::Sent {
                        poll = Poll::Pending;
                    }
                }
                session.handle(Event::DetectTimerExpires)
            }
            _ => {
                state = SessionState::AdminDown;
                poll = Poll::Idle;
                session.administratively_down()
            }
        };

        // Section 6.8.3: crossing Up changes the advertised rate in either
        // direction if the one-second floor applies.
        if state != SessionState::AdminDown
            && (before == SessionState::Up) != (state == SessionState::Up)
            && config.desired_min_tx_interval_us < SLOW_TX_INTERVAL_US
        {
            if poll == Poll::Sent {
                changed_while_sent = true;
            } else {
                poll = Poll::Pending;
            }
        }
        assert_eq!(session.state(), state, "state after {before:?}");
        let mut changes = actions.iter().filter_map(|action| match action {
            Action::StateChanged { old, new, .. } => Some((*old, *new)),
            _ => None,
        });
        if state != before {
            assert_eq!(changes.next(), Some((before, state)), "missing report");
        }
        // A repeated report may only tell why the session is still down.
        assert!(changes.all(|change| change == (SessionState::Down, SessionState::Down)));

        let changed = (before, old_peer) != (state, peer);
        let report =
            changed && poll == Poll::Idle && (peer_min_rx != 0 || state == SessionState::AdminDown);
        let send_poll = periodic
            && !need_clear
            && (poll == Poll::Sent
                || (poll == Poll::Pending && poll_age.is_none_or(|age| age.as_secs() >= 2)));
        let mut packets = 0;
        for action in &actions {
            match action {
                Action::SendPacket(sent) => {
                    packets += 1;
                    assert_eq!(sent.final_bit, reply_final);
                    assert_eq!(sent.poll, send_poll);
                    assert_eq!(
                        (sent.state, sent.my_discriminator, sent.your_discriminator),
                        (state, LOCAL, peer)
                    );
                    assert!(
                        state == SessionState::Up
                            || sent.desired_min_tx_interval >= SLOW_TX_INTERVAL_US
                    );
                }
                Action::StartTimer {
                    kind: TimerKind::Tx,
                    interval_us,
                } => {
                    let floor = if state == SessionState::Up {
                        1
                    } else {
                        SLOW_TX_INTERVAL_US
                    };
                    let desired = config.desired_min_tx_interval_us.max(floor);
                    assert_eq!(
                        *interval_us,
                        u64::from(desired.max(peer_min_rx)),
                        "transmit rate"
                    );
                }
                _ => {}
            }
        }
        assert_eq!(packets, usize::from(periodic || reply_final || report));
        if send_poll && !dropped {
            poll_age = Some(Duration::ZERO);
            session.poll_sent();
            poll = Poll::Sent;
        }
    }
});
