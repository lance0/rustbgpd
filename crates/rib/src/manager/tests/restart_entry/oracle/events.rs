//! Each event that can meet a paged entry: queued with it, or arriving after
//! some of its pages.

use super::super::super::outbound_prefix_limits::limit_config;
use super::*;

/// Rows of the restarting source, and rows per page.
const ROWS: u32 = 64;
const PAGE: usize = 4;

#[derive(Clone, Copy, Debug)]
enum Event {
    Nothing,
    SourceReturns,
    SourceReturnsAndEndsAgain { keep: bool },
    SourceDeleted,
    SourceDeletedThenUpdates,
    OtherDown,
    OtherRestarts,
    OtherDeleted,
    OtherUpdates,
    PolicyReload,
    Refresh,
    ClientJoins(Receives),
    ClientLeaves,
}

const EVENTS: [Event; 16] = [
    Event::Nothing,
    Event::SourceReturns,
    Event::SourceReturnsAndEndsAgain { keep: false },
    Event::SourceReturnsAndEndsAgain { keep: true },
    Event::SourceDeleted,
    Event::SourceDeletedThenUpdates,
    Event::OtherDown,
    Event::OtherRestarts,
    Event::OtherDeleted,
    Event::OtherUpdates,
    Event::PolicyReload,
    Event::Refresh,
    Event::ClientJoins(Receives::Winner),
    Event::ClientJoins(Receives::AddPath),
    Event::ClientJoins(Receives::ClientBest),
    Event::ClientLeaves,
];

/// The source wins most rows, some of them over `OTHER`, and loses some.
/// Every sixteenth row may not outlive the restart (RFC 9494).
fn source_rows() -> Vec<Route> {
    let row = |row| {
        let route = make_route_with_lp(prefix(row), SOURCE, 200);
        if row % 16 == 3 {
            tagged(route, rustbgpd_wire::COMMUNITY_NO_LLGR)
        } else {
            route
        }
    };
    (0..ROWS).map(row).collect()
}

fn other_rows() -> Vec<Route> {
    (0..ROWS)
        .filter(|row| row % 4 != 1)
        .map(|row| {
            let preference = if row % 4 == 2 { 300 } else { 100 };
            let route = make_route_with_lp(prefix(row), OTHER, preference);
            if row % 8 == 4 {
                tagged(route, rustbgpd_wire::COMMUNITY_LLGR_STALE)
            } else {
                route
            }
        })
        .collect()
}

impl Side {
    async fn returns(&mut self, long_lived: bool) {
        self.up(Session::new(SOURCE, 2, long_lived, Receives::Winner))
            .await;
        // Half the rows come back. End-of-RIB sweeps the others.
        let routes = source_rows().into_iter().step_by(2).collect();
        self.send(received(SOURCE, 2, routes)).await;
        self.send(RibUpdate::EndOfRib {
            peer: peer_v4(SOURCE),
            session_id: 2,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .await;
    }

    async fn deleted(&mut self, address: Ipv4Addr) {
        self.send(RibUpdate::PeerDeleted {
            peer: peer_v4(address),
            label: None,
            keep_series: false,
        })
        .await;
        self.wires.remove(&address);
    }

    /// Two more clients that take the same routes, one of them up to `limit`.
    async fn join_limited(&mut self, limit: u32) {
        let limited = Limited {
            address: client(4),
            twin: client(5),
            limit: limit as usize,
        };
        for address in [limited.address, limited.twin] {
            self.up(Session::new(address, 1, false, Receives::Winner))
                .await;
        }
        self.limited = Some(limited);
        let (reply, prepared) = oneshot::channel();
        self.send(RibUpdate::PrepareOutboundPrefixLimits {
            txn: 1,
            config: limit_config(&[(peer_v4(limited.address), Some(limit), None)], &[]),
            reply,
        })
        .await;
        prepared.await.unwrap().unwrap();
        let (reply, applied) = oneshot::channel();
        self.send(RibUpdate::ApplyOutboundPrefixLimits {
            txn: 1,
            activate: true,
            reply,
        })
        .await;
        applied.await.unwrap().unwrap();
    }

    async fn event(&mut self, event: Event, long_lived: bool) {
        match event {
            Event::Nothing => {}
            Event::SourceReturns => self.returns(long_lived).await,
            Event::SourceReturnsAndEndsAgain { keep } => {
                self.up(Session::new(SOURCE, 2, long_lived, Receives::Winner))
                    .await;
                let routes = source_rows().into_iter().step_by(4).collect();
                self.send(received(SOURCE, 2, routes)).await;
                self.send(ended(SOURCE, 2, long_lived, keep)).await;
                self.wires.remove(&SOURCE);
            }
            Event::SourceDeleted => self.deleted(SOURCE).await,
            Event::SourceDeletedThenUpdates => {
                // Small UPDATEs may pass the queued cleanup: the first shares
                // a prefix with the pages, the second does not.
                self.deleted(SOURCE).await;
                for row in [2, 200] {
                    let route = make_route(prefix(row), OTHER);
                    self.send(received(OTHER, 1, vec![route])).await;
                }
            }
            Event::OtherDeleted => self.deleted(OTHER).await,
            Event::OtherDown => {
                self.send(RibUpdate::PeerDown {
                    peer: peer_v4(OTHER),
                    session_id: 1,
                })
                .await;
                self.wires.remove(&OTHER);
            }
            Event::OtherRestarts => {
                self.send(ended(OTHER, 1, false, false)).await;
                self.wires.remove(&OTHER);
            }
            Event::OtherUpdates => {
                // Wins, loses and withdraws keys at both ends and between.
                let routes = (0..ROWS)
                    .step_by(3)
                    .map(|row| make_route_with_lp(prefix(row), OTHER, 100 + row % 2 * 200))
                    .collect();
                let mut update = received(OTHER, 1, routes);
                let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                    unreachable!()
                };
                *withdrawn = (0..ROWS)
                    .skip(1)
                    .step_by(3)
                    .map(|row| (Prefix::V4(prefix(row)), 0))
                    .collect();
                self.send(update).await;
            }
            Event::PolicyReload => {
                let denied: Vec<_> = (0..ROWS)
                    .step_by(5)
                    .map(|row| Prefix::V4(prefix(row)))
                    .collect();
                let (reply, response) = oneshot::channel();
                self.send(RibUpdate::ReplacePeerExportPolicy {
                    peer: peer_v4(client(0)),
                    expected_registration: None,
                    export_policy: Some(deny_prefixes_chain(&denied)),
                    reply,
                })
                .await;
                response.await.unwrap().unwrap();
            }
            Event::Refresh => {
                self.send(RibUpdate::RouteRefreshRequest {
                    peer: peer_v4(client(0)),
                    session_id: 1,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    queued: Arc::default(),
                })
                .await;
                let (reply, response) = oneshot::channel();
                self.send(RibUpdate::RefreshPeerOutbound {
                    peer: peer_v4(client(1)),
                    reply,
                    done: None,
                })
                .await;
                response.await.unwrap().unwrap();
            }
            Event::ClientJoins(receives) => {
                self.up(Session::new(client(3), 1, true, receives)).await;
            }
            Event::ClientLeaves => {
                self.send(RibUpdate::PeerDown {
                    peer: peer_v4(client(1)),
                    session_id: 1,
                })
                .await;
                self.wires.remove(&client(1));
            }
        }
    }
}

/// `event` after `turns` turns of the entry ends like the full entry, before
/// and after every timer. Returns whether pages were left behind it.
async fn check(
    event: Event,
    long_lived: bool,
    ranks: Receives,
    turns: usize,
    limit: Option<u32>,
) -> bool {
    // A client at its limit gets the withheld routes within a second or so.
    let settled = Duration::from_millis(if limit.is_some() { 3000 } else { 100 });
    let mut met_pages = false;
    let mut reference: Option<Vec<Outcome>> = None;
    for entry in [Entry::Full, Entry::Paged(PAGE)] {
        let mut side = Side::new(entry);
        for (index, receives) in [Receives::Winner, Receives::Winner, ranks]
            .into_iter()
            .enumerate()
        {
            let address = client(u32::try_from(index).unwrap());
            side.up(Session::new(address, 1, index == 1, receives))
                .await;
        }
        if let Some(limit) = limit {
            side.join_limited(limit).await;
        }
        for (address, routes) in [(SOURCE, source_rows()), (OTHER, other_rows())] {
            let long_lived = long_lived && address == SOURCE;
            side.up(Session::new(address, 1, long_lived, Receives::Winner))
                .await;
            side.send(received(address, 1, routes)).await;
        }
        tokio::time::sleep(settled).await;
        side.outcome().await;
        let before = PAGE_TURNS.get()[0];

        side.send(ended(SOURCE, 1, long_lived, false)).await;
        side.wires.remove(&SOURCE);
        for _ in 0..turns {
            tokio::task::yield_now().await;
        }
        let at_event = PAGE_TURNS.get()[0];
        side.event(event, long_lived).await;
        let mut outcomes = Vec::new();
        for wait in [settled, Duration::from_secs(70)] {
            tokio::time::sleep(wait).await;
            outcomes.push(side.outcome().await.0);
        }
        if matches!(entry, Entry::Paged(_)) {
            assert!(PAGE_TURNS.get()[0] > before, "{event:?} the entry is paged");
            assert!(turns == 0 || at_event > before, "{event:?} meets a page");
            met_pages = PAGE_TURNS.get()[0] > at_event;
        }
        if let Some(reference) = &reference {
            for (index, (got, want)) in outcomes.iter().zip(reference).enumerate() {
                assert_eq!(
                    got, want,
                    "{event:?} long_lived={long_lived} {ranks:?} turns={turns} point={index}"
                );
            }
        }
        reference = Some(outcomes);
        drop(side.tx);
        side.actor.await.unwrap();
    }
    met_pages
}

#[tokio::test(start_paused = true)]
async fn every_event_between_pages_ends_like_the_full_entry() {
    for event in EVENTS {
        let mut met = 0;
        for long_lived in [false, true] {
            for ranks in [Receives::Winner, Receives::AddPath, Receives::ClientBest] {
                for turns in [0, 4, 9] {
                    met += usize::from(check(event, long_lived, ranks, turns, None).await);
                }
            }
        }
        assert_eq!(met, 18, "{event:?} always leaves pages behind it");
    }
}

/// The same with a client at its outbound prefix limit: one that stays full,
/// and one whose limit the withdrawals of the pages bring back into reach.
#[tokio::test(start_paused = true)]
async fn every_event_between_pages_keeps_an_outbound_limit() {
    for event in EVENTS {
        for long_lived in [false, true] {
            for limit in [40, 56] {
                let met = check(event, long_lived, Receives::Winner, 4, Some(limit)).await;
                assert!(met, "{event:?} leaves pages behind it");
            }
        }
    }
}
