//! Opt-in replay of the edge list emitted by formal/fsm/Session.tla.

use std::collections::HashSet;
use std::net::Ipv4Addr;

use bytes::Bytes;
use rustbgpd_wire::{
    Afi, Capability, DecodeError, NotificationMessage, OpenMessage, Safi,
    notification::NotificationCode,
};

use crate::{Action, Event, PeerConfig, Session, SessionState, TimerType};

fn event(name: &str) -> Event {
    match name {
        "start" => Event::ManualStart,
        "stop" => Event::ManualStop { reason: None },
        "reset" => Event::AdministrativeReset { reason: None },
        "bfd" => Event::BfdDown,
        "retry" => Event::ConnectRetryTimerExpires,
        "hold" => Event::HoldTimerExpires,
        "tick" => Event::KeepaliveTimerExpires,
        "dial" => Event::TcpConnectionConfirmed,
        "accept" => Event::TcpConnectionAcknowledged,
        "loss" => Event::TcpConnectionFails,
        "open" | "zero" | "badOpen" => Event::OpenReceived(OpenMessage {
            version: 4,
            my_as: 65_002,
            hold_time: match name {
                "zero" => 0,
                "badOpen" => 1,
                _ => 90,
            },
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![Capability::FourOctetAs { asn: 65_002 }],
        }),
        "keepalive" => Event::KeepaliveReceived,
        "notify" => Event::NotificationReceived(NotificationMessage::new(
            NotificationCode::Cease,
            2,
            Bytes::new(),
        )),
        "update" => Event::UpdateReceived,
        "refresh" => Event::RouteRefreshReceived {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        },
        "badUpdate" => Event::UpdateValidationError(NotificationMessage::new(
            NotificationCode::UpdateMessage,
            3,
            Bytes::new(),
        )),
        "decode" => Event::DecodeError(DecodeError::InvalidMarker),
        _ => panic!("unknown model input: {name}"),
    }
}

fn trace(phase: &str, timers: &str) -> &'static str {
    match (phase, timers) {
        ("idle", "---") => "",
        ("connect", "R--") => "start",
        ("active", "R--") => "start loss",
        ("open_sent", "-H-") => "start dial",
        ("open_confirm", "-HK") => "start dial open",
        ("open_confirm", "---") => "start dial zero",
        ("established", "-HK") => "start dial open keepalive",
        ("established", "---") => "start dial zero keepalive",
        _ => panic!("unmapped model state: {phase} {timers}"),
    }
}

fn mask(armed: &HashSet<TimerType>) -> String {
    [
        (TimerType::ConnectRetry, 'R'),
        (TimerType::Hold, 'H'),
        (TimerType::Keepalive, 'K'),
    ]
    .map(|(timer, label)| if armed.contains(&timer) { label } else { '-' })
    .into_iter()
    .collect()
}

#[test]
#[ignore = "requires fresh TLC vectors; run just check-fsm"]
fn replay_tlc_edges() {
    let vectors = std::fs::read_to_string(std::env::var_os("FSM_VECTORS").unwrap()).unwrap();
    let mut seen = HashSet::new();
    for line in vectors.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let &[from, before, input, to, after] = fields.as_slice() else {
            panic!("malformed edge: {line}");
        };
        assert!(seen.insert((from, before, input)), "duplicate edge: {line}");
        let mut session = Session::new(PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1)));
        let mut armed = HashSet::new();
        let mut connected = false;
        let mut steps = trace(from, before)
            .split_ascii_whitespace()
            .chain([input])
            .peekable();
        while let Some(name) = steps.next() {
            let previous = session.state();
            if steps.peek().is_none() {
                assert_eq!(previous.as_str(), from, "{line}");
                assert_eq!(mask(&armed), before, "{line}");
            }
            let actions = session.handle_event(event(name));
            for action in &actions {
                match action {
                    Action::StartTimer(timer, _) => {
                        armed.insert(*timer);
                    }
                    Action::StopTimer(timer) => {
                        armed.remove(timer);
                    }
                    Action::SendOpen(_) => connected = true,
                    Action::CloseTcpConnection => connected = false,
                    _ => {}
                }
            }
            if previous == SessionState::OpenSent && matches!(name, "open" | "zero") {
                assert!(actions.contains(&Action::SendKeepalive), "{line}");
            }
            if previous == SessionState::Established && session.state() != previous {
                assert!(actions.contains(&Action::SessionDown), "{line}");
            }
        }
        assert_eq!(session.state().as_str(), to, "{line}");
        assert_eq!(mask(&armed), after, "{line}");
        assert_eq!(
            connected,
            matches!(to, "open_sent" | "open_confirm" | "established"),
            "{line}"
        );
        assert_eq!(
            session.negotiated().is_some(),
            matches!(to, "open_confirm" | "established"),
            "{line}"
        );
    }
    // Six phases plus two hold-zero variants, each with 19 inputs except
    // the two never-scheduled timers on each hold-zero state.
    assert_eq!(seen.len(), 8 * 19 - 4);
}
