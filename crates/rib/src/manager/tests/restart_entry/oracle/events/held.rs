//! Every way in which a source's routes leave or change rank, beside a hold: in
//! the middle of the release of IPv4, after it while IPv6 waits, and while both
//! wait. The source has IPv4 routes, or both families on its session.

use super::super::super::super::bmp::decode_pdu;
use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Step {
    /// The source drops and its routes do not stay.
    Down,
    /// The source is back. Its End-of-RIB removes half of the routes.
    EndOfRib,
    /// The restart time ends and the routes leave.
    TimeEnds,
    /// The restart time ends and the routes become long-lived stale. Their
    /// second time ends while IPv6 still waits.
    TurnsLongLived,
    /// The source drops again: half of the routes stay, and half leave.
    SecondDrop,
    /// The source restarts, and BMP is told each change of the Loc-RIB.
    Monitored,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Phase {
    /// A client has the first rows of IPv4.
    Releasing {
        ipv6_waits: bool,
    },
    /// IPv4 is out.
    OtherWaits,
    BothWait,
}

const PHASES: [Phase; 4] = [
    Phase::BothWait,
    Phase::Releasing { ipv6_waits: false },
    Phase::Releasing { ipv6_waits: true },
    Phase::OtherWaits,
];

impl Step {
    fn long_lived(self) -> bool {
        self == Self::TurnsLongLived
    }

    fn events(self) -> impl Iterator<Item = Event> {
        let events = if self == Self::EndOfRib {
            &AT_END_OF_RIB[..]
        } else {
            &EVENTS[..]
        };
        let hold = [
            Event::OtherHoldEnds,
            Event::HoldTimeEnds,
            Event::TimersDue,
            Event::LocalRoutes,
        ];
        let own = hold.into_iter().filter(move |event| {
            // Both lists together name it once.
            !(self == Self::EndOfRib && matches!(event, Event::TimersDue))
        });
        events.iter().copied().chain(own)
    }
}

impl Side {
    /// What the source did before any release.
    pub(super) async fn before_the_hold_ends(&mut self, step: Step) {
        if matches!(step, Step::Down | Step::Monitored) {
            return;
        }
        let mut end = ended(SOURCE, 1, step.long_lived(), false);
        if let RibUpdate::PeerGracefulRestart {
            restart_time,
            gr_families,
            ..
        } = &mut end
        {
            *restart_time = 60;
            *gr_families = ipv4_sendable();
        }
        self.send(end).await;
        self.wires.remove(&SOURCE);
        if matches!(step, Step::EndOfRib | Step::SecondDrop) {
            self.half_returns(2, false).await;
        }
    }

    pub(super) async fn start(&mut self, step: Step) {
        match step {
            Step::Down => {
                self.send(RibUpdate::PeerDown {
                    peer: peer_v4(SOURCE),
                    session_id: 1,
                })
                .await;
                self.wires.remove(&SOURCE);
            }
            Step::EndOfRib => self.end_of_rib(2, Afi::Ipv4).await,
            Step::TimeEnds | Step::TurnsLongLived => {
                tokio::time::advance(Duration::from_secs(60)).await;
                until(|| !ENTERED.get()).await;
            }
            Step::SecondDrop => {
                self.send(ended(SOURCE, 2, false, false)).await;
                self.wires.remove(&SOURCE);
                self.returning = 3;
            }
            Step::Monitored => {
                self.send(ended(SOURCE, 1, false, false)).await;
                self.wires.remove(&SOURCE);
            }
        }
    }

    /// What BMP was told last about each prefix.
    pub(super) fn monitored(&mut self) -> BTreeMap<Prefix, String> {
        while let Some(Ok(event)) = self.bmp.as_mut().map(mpsc::Receiver::try_recv) {
            let rustbgpd_bmp::BmpEvent::LocRibRouteMonitoring {
                update_pdu,
                path_status,
                ..
            } = event
            else {
                panic!("{event:?}");
            };
            let update = decode_pdu(&update_pdu);
            let state = format!("{:?} {path_status:?}", update.attributes);
            let mut gone: Vec<_> = (update.withdrawn.iter())
                .map(|row| Prefix::V4(row.prefix))
                .collect();
            let mut told: Vec<_> = (update.announced.iter())
                .map(|row| Prefix::V4(row.prefix))
                .collect();
            for attribute in &update.attributes {
                match attribute {
                    PathAttribute::MpReachNlri(reach) => {
                        told.extend(reach.announced.iter().map(|row| row.prefix));
                    }
                    PathAttribute::MpUnreachNlri(unreach) => {
                        gone.extend(unreach.withdrawn.iter().map(|row| row.prefix));
                    }
                    _ => {}
                }
            }
            for prefix in gone {
                self.monitored.remove(&prefix);
            }
            for prefix in told {
                self.monitored.insert(prefix, state.clone());
            }
        }
        self.monitored.clone()
    }
}

/// Every event between two pages of `step`, for each kind of client, leaves
/// the tables, the reads and what each client holds as one step does.
async fn every_event(step: Step) {
    let ranks = [Receives::Winner, Receives::AddPath, Receives::ClientBest];
    let mut ranks = ranks.into_iter().cycle();
    let jobs = PHASES
        .into_iter()
        .flat_map(|phase| [false, true].map(|both| Job::Held { step, phase, both }));
    for job in jobs {
        for event in step.events() {
            for turns in [0, 4, 9] {
                let ranks = ranks.next().unwrap();
                let met = check(job, event, step.long_lived(), ranks, turns, None).await;
                assert!(met, "{job:?} {event:?} leaves pages behind it");
            }
            ranks.next();
        }
        for limit in [40, 56] {
            for event in [Event::Nothing, Event::LimitChanges, Event::OtherHoldEnds] {
                let limit = Some(limit);
                let ranks = Receives::Winner;
                let met = check(job, event, step.long_lived(), ranks, 4, limit).await;
                assert!(met, "{job:?} {event:?} leaves pages behind it");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_drop_in_a_hold_ends_like_one_step() {
    every_event(Step::Down).await;
}

#[tokio::test(start_paused = true)]
async fn an_end_of_rib_in_a_hold_ends_like_one_step() {
    every_event(Step::EndOfRib).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_time_that_ends_in_a_hold_ends_like_one_step() {
    every_event(Step::TimeEnds).await;
}

#[tokio::test(start_paused = true)]
async fn a_long_lived_time_in_a_hold_ends_like_one_step() {
    every_event(Step::TurnsLongLived).await;
}

#[tokio::test(start_paused = true)]
async fn a_second_drop_in_a_hold_ends_like_one_step() {
    every_event(Step::SecondDrop).await;
}

#[tokio::test(start_paused = true)]
async fn a_monitored_restart_in_a_hold_ends_like_one_step() {
    every_event(Step::Monitored).await;
}
