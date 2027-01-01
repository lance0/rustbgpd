//! Replays random histories of the TLA+ model in `formal/eor-wait` through
//! the manager. `formal/eor-wait/cases.sh` writes `model_cases.txt`.
//!
//! A line is a run of the model and its events. After `=` comes what must be
//! true once the RIB has handled the event, for each family: `h` selection is
//! held, `e` the receiver's session got End-of-RIB, `a` and `b` it has that
//! source's route.

use std::fmt::Write as _;

use super::*;
use crate::PeerEndpoint;

struct Session {
    id: u64,
    open: Open,
    output: Output,
    /// End-of-RIB families and routes received.
    ends: Vec<(Afi, Safi)>,
    table: BTreeSet<Prefix>,
}

struct Replay {
    manager: RibManager,
    start: Instant,
    families: Vec<(Afi, Safi)>,
    receiver: &'static str,
    peers: BTreeMap<&'static str, PeerId>,
    live: BTreeMap<&'static str, Session>,
    last_id: u64,
}

fn name(field: &str) -> &'static str {
    ["a", "b", "c"].into_iter().find(|n| *n == field).unwrap()
}

/// The model's second family is `FlowSpec`. IPv6 follows the same rules and
/// needs no other route type.
fn family(field: &str) -> (Afi, Safi) {
    match field {
        "ip" => V4,
        "flow" => V6,
        _ => panic!("family {field}"),
    }
}

fn row(source: &str, family: (Afi, Safi)) -> Route {
    let octet = source.as_bytes()[0];
    if family == V4 {
        make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24),
            Ipv4Addr::new(10, 0, 0, 1),
        )
    } else {
        let address = Ipv6Addr::new(0x2001, 0xdb8, octet.into(), 0, 0, 0, 0, 0);
        make_v6_route(Ipv6Prefix::new(address, 48), Ipv6Addr::LOCALHOST)
    }
}

impl Replay {
    fn new(run: &str) -> Self {
        let (sources, receiver, families) = match run {
            "roster" => (&["a", "b"][..], "c", vec![V4]),
            "overlap" => (&["a", "b"][..], "a", vec![V4]),
            "families" => (&["a"][..], "c", vec![V4, V6]),
            _ => panic!("run {run}"),
        };
        let peers = BTreeMap::from([("a", X), ("b", OTHER), ("c", HELPER)]);
        let roster = sources.iter().map(|name| source(peers[name], &families));
        Self {
            manager: planned(roster.collect()),
            start: Instant::now(),
            families,
            receiver,
            peers,
            live: BTreeMap::new(),
            last_id: 0,
        }
    }

    fn open(&mut self, name: &'static str, open: Open) {
        self.last_id += 1;
        let output = up(
            &mut self.manager,
            self.peers[name],
            self.last_id,
            open.clone(),
        );
        let session = Session {
            id: self.last_id,
            open,
            output,
            ends: vec![],
            table: BTreeSet::new(),
        };
        self.live.insert(name, session);
    }

    fn answer(&self, mode: &str) -> Open {
        let all = open(&self.families);
        match mode {
            "gr" | "added" => all,
            "plain" => Open { gr: None, ..all },
            "restart" => Open {
                restarting: true,
                ..all
            },
            "helper" => Open {
                gr: Some(vec![]),
                ..all
            },
            "lists-ip" => Open {
                gr: Some(vec![V4]),
                ..all
            },
            "iponly" => open(&[V4]),
            "other" => open(&[(Afi::L2Vpn, Safi::Evpn)]),
            _ => panic!("mode {mode}"),
        }
    }

    /// The first session of `name` outlives a second one. Its own End-of-RIB
    /// arrives before the refresh it is asked for begins.
    fn collide(&mut self, name: &'static str) {
        let peer = self.peers[name];
        let first = self.live.remove(name).unwrap();
        self.open(name, first.open.clone());
        self.settle();
        down(&mut self.manager, peer, self.last_id);
        self.settle();
        for &(afi, safi) in &first.open.families {
            let session_id = first.id;
            self.manager
                .handle_update(end_of_rib(peer, session_id, (afi, safi)));
            self.settle();
            self.manager.handle_update(RibUpdate::BeginRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            });
        }
        self.live.insert(name, first);
    }

    async fn until(&mut self, limit: Duration) {
        let left = (self.start + limit).duration_since(Instant::now());
        after(&mut self.manager, left).await;
        if limit == MARKER {
            self.manager.expire_selection_deferral();
        }
    }

    async fn event(&mut self, event: &str) {
        let fields: Vec<&str> = event.split(':').collect();
        match fields[..] {
            ["open", peer, mode] => self.open(name(peer), self.answer(mode)),
            ["down", peer] => {
                let id = self.live.remove(peer).unwrap().id;
                down(&mut self.manager, self.peers[peer], id);
            }
            ["delete", peer] => {
                let old = self.peers[peer];
                if let Some(session) = self.live.remove(peer) {
                    down(&mut self.manager, old, session.id);
                }
                delete(&mut self.manager, old, false);
                self.manager
                    .handle_update(RibUpdate::ReleasePeer { peer: old });
                // The same address, added again, gets a new handle.
                let added = PeerId::allocate(PeerEndpoint::new(old.addr(), None, None));
                self.peers.insert(name(peer), added);
            }
            ["route", peer, on] => {
                let session = &self.live[peer];
                let mut route = row(peer, family(on));
                set_peer(&mut route, self.peers[peer]);
                let mut update = routes(self.peers[peer], session.id, &[], &[]);
                if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
                    announced.push(route);
                }
                self.manager.handle_update(update);
            }
            // Ends a survivor's refresh, if one has begun.
            ["end", peer, on] => {
                let (session_id, (afi, safi)) = (self.live[peer].id, family(on));
                let peer = self.peers[peer];
                self.manager
                    .handle_update(end_of_rib(peer, session_id, (afi, safi)));
                self.manager.handle_update(RibUpdate::EndRouteRefresh {
                    peer,
                    session_id,
                    afi,
                    safi,
                });
            }
            ["collide", peer] => self.collide(name(peer)),
            ["limit"] => self.until(LIMIT).await,
            ["deadline"] => self.until(MARKER).await,
            // The neighbor is away and keeps its handle: the RIB hears nothing.
            ["reload"] => {}
            _ => panic!("event {event}"),
        }
        self.settle();
    }

    fn settle(&mut self) {
        drain_route_chunks(&mut self.manager);
        drain_source_departure(&mut self.manager);
        drain_unicast_release(&mut self.manager);
        tick(&mut self.manager);
        drain_resync_ticks(&mut self.manager);
        tick(&mut self.manager);
        self.manager.assert_eor_settled();
    }

    fn seen(&mut self) -> String {
        let mut session = self.live.get_mut(self.receiver);
        if let Some(session) = &mut session {
            while let Ok(update) = session.output.try_recv() {
                for (prefix, _) in update.unicast_withdrawals() {
                    session.table.remove(prefix);
                }
                let sent = (0..update.announce.len()).filter(|&at| update.announces(at));
                session
                    .table
                    .extend(sent.map(|at| update.announce[at].prefix));
                session.ends.extend(&update.end_of_rib);
            }
        }
        let mut seen = String::new();
        for (index, &family) in self.families.iter().enumerate() {
            seen.push_str(if index == 0 { "" } else { "/" });
            seen.push_str(if self.manager.selection_deferred(family) {
                "h"
            } else {
                ""
            });
            let Some(session) = &session else { continue };
            for _ in session.ends.iter().filter(|end| **end == family) {
                seen.push('e');
            }
            for source in ["a", "b"] {
                if session.table.contains(&row(source, family).prefix) {
                    seen.push_str(source);
                }
            }
        }
        seen
    }
}

async fn replay(line: &str) -> Result<usize, String> {
    let mut steps = line.split(' ');
    let mut replay = Replay::new(steps.next().unwrap());
    let mut done = String::new();
    let mut count = 0;
    for step in steps {
        let (event, expected) = step.split_once('=').unwrap();
        replay.event(event).await;
        let seen = replay.seen();
        write!(done, " {event}={seen}").unwrap();
        if seen != expected {
            return Err(format!("expected {expected:?} after{done}"));
        }
        count += 1;
    }
    for peer in replay.peers.values() {
        let _ = peer.release();
    }
    Ok(count)
}

#[tokio::test(start_paused = true)]
async fn rib_follows_the_histories_of_the_model() {
    let cases = std::env::var_os("EOR_WAIT_CASES").map_or_else(
        || include_str!("model_cases.txt").to_owned(),
        |path| std::fs::read_to_string(path).unwrap(),
    );
    let (mut events, mut differences) = (0, Vec::new());
    for line in cases.lines() {
        match replay(line).await {
            Ok(count) => events += count,
            Err(difference) => differences.push(difference),
        }
    }
    let checked = cases.lines().count();
    println!(
        "checked {checked} histories, {events} events, differed {}",
        differences.len()
    );
    differences.sort_by_key(String::len);
    assert!(checked >= 300);
    assert!(
        differences.is_empty(),
        "the RIB differs from the model in {} of {checked} histories, shortest:\n{}",
        differences.len(),
        differences[..differences.len().min(5)].join("\n")
    );
}
