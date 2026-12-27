#![no_main]
//! Drive the BFD session state machine and compare it with a small model
//! written from RFC 5880 section 6.8.
//!
//! The first four bytes choose the local timers. Then each event takes four
//! bytes: a kind, and for a packet its flags, multiplier and intervals. The
//! packets are built directly, because `decode_bfd_control` covers the codec.

use libfuzzer_sys::fuzz_target;
use rustbgpd_bfd::{
    Action, ControlPacket, Diagnostic, Event, Session, SessionConfig, SessionState, TimerKind,
};

const LOCAL: u32 = 0x0a0a_0a0a;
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

fn detect_timer(actions: &[Action]) -> Option<u64> {
    actions.iter().find_map(|action| match action {
        Action::StartTimer {
            kind: TimerKind::Detect,
            interval_us,
        } => Some((*interval_us).into()),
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
    let mut polling = false;

    for event in events.as_chunks::<4>().0 {
        let before = state;
        let mut reply_final = false;
        let actions = match event[0] % 8 {
            0..=4 => {
                let packet = packet(*event);
                let actions = session.handle(Event::PacketReceived(packet.clone()));
                if !accepted(&packet, state, peer) {
                    assert!(actions.is_empty(), "discarded packet had an effect");
                    assert_eq!(session.state(), state);
                    continue;
                }
                peer = packet.my_discriminator;
                peer_min_rx = packet.required_min_rx_interval;
                state = next_state(state, packet.state);
                // Section 6.8.7: a poll sequence announces the fast rate on
                // reaching Up, and a Final bit ends it.
                polling = state == SessionState::Up
                    && (before != SessionState::Up || polling && !packet.final_bit);
                reply_final = packet.poll;

                // Section 6.8.4, below the documented ceiling.
                let mult = u64::from(packet.detect_mult);
                let local = u64::from(config.required_min_rx_interval_us.max(1));
                let detect = mult * local.max(packet.desired_min_tx_interval.into());
                let detect = detect.min(MAX_REMOTE_DETECT_US.max(mult * local));
                assert_eq!(
                    detect_timer(&actions),
                    Some(detect.min(u32::MAX.into())),
                    "detection time"
                );
                actions
            }
            5 | 6 if event[1] & 1 == 0 => {
                let actions = session.handle(Event::TxTimerExpires);
                // Section 6.8.7: no periodic packets for a peer that asks
                // for none, and none once we are administratively down.
                let silent = peer_min_rx == 0 || state == SessionState::AdminDown;
                let expected = match actions.as_slice() {
                    [] => silent,
                    [
                        Action::SendPacket(_),
                        Action::StartTimer {
                            kind: TimerKind::Tx,
                            ..
                        },
                    ] => !silent,
                    _ => false,
                };
                assert!(expected, "periodic transmission: {actions:?}");
                actions
            }
            5 | 6 => {
                // Section 6.8.4, and 6.8.1 for the forgotten peer.
                if state != SessionState::AdminDown {
                    (state, peer, peer_min_rx) = (SessionState::Down, 0, 1);
                    polling = false;
                }
                session.handle(Event::DetectTimerExpires)
            }
            _ => {
                state = SessionState::AdminDown;
                polling = false;
                session.administratively_down()
            }
        };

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

        let mut finals = 0;
        for action in &actions {
            match action {
                Action::SendPacket(sent) => {
                    finals += usize::from(sent.final_bit);
                    assert!(!(sent.poll && sent.final_bit));
                    assert_eq!(sent.poll, polling && !sent.final_bit, "poll sequence");
                    assert_eq!(
                        (sent.state, sent.my_discriminator, sent.your_discriminator),
                        (state, LOCAL, peer)
                    );
                    // Section 6.8.3: at most one packet a second until Up.
                    let slow = state != SessionState::Up;
                    assert!(!slow || sent.desired_min_tx_interval >= 1_000_000);
                }
                Action::StartTimer {
                    kind: TimerKind::Tx,
                    interval_us,
                } => {
                    let floor = if state == SessionState::Up {
                        1
                    } else {
                        1_000_000
                    };
                    let desired = config.desired_min_tx_interval_us.max(floor);
                    assert_eq!(*interval_us, desired.max(peer_min_rx), "transmit rate");
                }
                _ => {}
            }
        }
        assert_eq!(finals, usize::from(reply_final), "answers to a poll");
    }
});
