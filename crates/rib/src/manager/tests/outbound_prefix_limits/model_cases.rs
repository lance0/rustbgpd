//! Replays random histories of the TLA+ model in `formal/outbound-limits`
//! through the manager. `formal/outbound-limits/cases.sh` writes
//! `model_cases.txt`; its README lists what a history can't express.
//!
//! A line starts with the number of prefixes in the table, which the client
//! has. After `=` comes what must be true once the RIB has handled the event:
//! `HELD+OWED:USAGE`, the current and the withdrawn prefixes that the client
//! holds and the usage that the RIB shows, `?` if it doesn't know.
use super::*;

/// Turns that the RIB gets to finish an event, and while the client doesn't
/// read, when a resync can't end.
const TURNS: usize = 64;
const STALLED_TURNS: usize = 2;

struct Replay {
    manager: RibManager,
    client: PeerId,
    source: PeerId,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    /// A second member of the update group, which always reads.
    other: mpsc::Receiver<OutboundRouteUpdate>,
    /// Every place in the client's queue while it doesn't read.
    full: Option<Vec<mpsc::OwnedPermit<OutboundRouteUpdate>>>,
    table: BTreeSet<Prefix>,
    /// What the client was sent, from the messages alone.
    wire: BTreeSet<Prefix>,
    limit: Option<u32>,
    txn: u64,
    /// Turns of a resync in pages.
    pages: usize,
}

impl Replay {
    fn new(prefixes: &str, paged: bool, metrics: &BgpMetrics) -> Self {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
        crate::loc_rib::TEST_PAGE_ROWS.set(if paged {
            1
        } else {
            crate::loc_rib::REGISTRATION_PAGE_SIZE
        });
        if paged {
            manager.initial_member_replays.min_routes = Some(1);
        }
        let client = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        let rx = register_peer(&mut manager, client);
        let other = register_peer(&mut manager, peer_v4(Ipv4Addr::new(10, 113, 0, 2)));
        let mut replay = Self {
            manager,
            client,
            source: peer_v4(Ipv4Addr::new(192, 0, 2, 113)),
            rx,
            other,
            full: None,
            table: BTreeSet::new(),
            wire: BTreeSet::new(),
            limit: None,
            txn: 0,
            pages: 0,
        };
        for _ in 0..prefixes.parse().unwrap() {
            replay.change("announce");
            replay.settle().unwrap();
        }
        replay
    }

    /// Announce or withdraw some prefix of the kind that the event names.
    fn change(&mut self, kind: &str) {
        let (listed, held) = match kind {
            "withdraw" => (true, true),
            "withdraw-unsent" => (true, false),
            "announce-owed" => (false, true),
            "announce" => (false, false),
            _ => panic!("event {kind}"),
        };
        let prefix = (1..=4)
            .map(v4)
            .find(|p| self.table.contains(p) == listed && self.wire.contains(p) == held)
            .unwrap_or_else(|| panic!("no prefix to {kind}"));
        if listed {
            self.table.remove(&prefix);
            withdraw(&mut self.manager, self.source, vec![(prefix, 0)]);
        } else {
            self.table.insert(prefix);
            let Prefix::V4(prefix) = prefix else {
                unreachable!()
            };
            let route = make_route(prefix, Ipv4Addr::new(192, 0, 2, 113));
            announce(&mut self.manager, self.source, vec![route]);
        }
    }

    /// Zero is no limit.
    fn edit(&mut self, limit: &str, accepted: bool) -> Result<(), String> {
        let limit = Some(limit.parse().unwrap()).filter(|&limit| limit != 0);
        self.txn += 1;
        let config = limit_config(&[(self.client, limit, None)], &[]);
        if prepare(&mut self.manager, self.txn, config).is_ok() != accepted {
            return Err(format!("accepted: {}", !accepted));
        }
        if accepted {
            self.limit = limit;
            apply(&mut self.manager, self.txn, true)?;
        }
        Ok(())
    }

    fn event(&mut self, event: &str) -> Result<(), String> {
        match event.split_once(':').unwrap_or((event, "")) {
            ("limit", limit) => self.edit(limit, true)?,
            ("refused", limit) => self.edit(limit, false)?,
            ("stall", _) => self.full = Some(fill_writer(&self.manager, self.client)),
            ("read", _) => self.full = None,
            ("split", _) => self.manager.handle_update(RibUpdate::PeerSlowState {
                peer: self.client,
                session_id: 0,
                slow: true,
            }),
            (kind, "no-record") => {
                self.manager.pending_group_admitted.set_test_peer_limit(0);
                self.change(kind);
                self.manager
                    .pending_group_admitted
                    .set_test_peer_limit(usize::MAX);
            }
            (kind, _) => self.change(kind),
        }
        self.settle()
    }

    fn settle(&mut self) -> Result<(), String> {
        let turns = if self.full.is_some() {
            STALLED_TURNS
        } else {
            TURNS
        };
        for _ in 0..turns {
            self.receive()?;
            if self.manager.is_member_reconcile(self.client) {
                self.pages += usize::from(self.full.is_none());
                self.manager.wake_initial_member_replay();
                self.manager.advance_pending_initial_registration();
            } else if self.manager.resync_tick_pending() {
                self.manager.resync_dirty_peers_bounded();
            } else {
                return Ok(());
            }
        }
        if self.full.is_none() {
            return Err(format!("work left after {turns} turns"));
        }
        Ok(())
    }

    fn receive(&mut self) -> Result<(), String> {
        while self.other.try_recv().is_ok() {}
        while let Ok(update) = self.rx.try_recv().map(delivered) {
            for (prefix, _) in update.unicast_withdrawals() {
                self.wire.remove(prefix);
            }
            let before = self.wire.len();
            let sent = (0..update.announce.len()).filter(|&at| update.announces(at));
            self.wire.extend(sent.map(|at| update.announce[at].prefix));
            let limit = self.limit.map_or(usize::MAX, |limit| limit as usize);
            let after = self.wire.len();
            if after > before && after > limit {
                return Err(format!("a message filled the client to {after}"));
            }
        }
        Ok(())
    }

    fn seen(&self) -> String {
        let held = self.wire.intersection(&self.table).count();
        let owed = self.wire.len() - held;
        match ipv4_row(&self.manager, self.client).usage {
            u64::MAX => format!("{held}+{owed}:?"),
            usage => format!("{held}+{owed}:{usage}"),
        }
    }
}

/// The events of a history and the turns of its paged resyncs, or where the RIB
/// differs from it.
fn replay(line: &str, paged: bool, metrics: &BgpMetrics) -> Result<(usize, usize), String> {
    let mut steps = line.split(' ');
    let prefixes = steps.next().unwrap();
    let mut replay = Replay::new(prefixes, paged, metrics);
    let mut done = prefixes.to_owned();
    let mut count = 0;
    for step in steps {
        let (event, expected) = step.split_once('=').unwrap();
        let seen = match replay.event(event) {
            Ok(()) => replay.seen(),
            Err(fault) => fault,
        };
        done = format!("{done} {event}={seen}");
        if seen != expected {
            return Err(format!("paged {paged}, expected {expected}: {done}"));
        }
        count += 1;
    }
    Ok((count, replay.pages))
}

#[test]
fn rib_follows_the_histories_of_the_limit_model() {
    let cases = std::env::var_os("OUTBOUND_LIMIT_CASES").map_or_else(
        || include_str!("model_cases.txt").to_owned(),
        |path| std::fs::read_to_string(path).unwrap(),
    );
    let (mut events, mut pages, mut differences) = (0, 0, Vec::new());
    let metrics = BgpMetrics::new();
    // The last round leaves this thread with the usual page size.
    for paged in [true, false] {
        for line in cases.lines() {
            match replay(line, paged, &metrics) {
                Ok(work) => {
                    events += work.0;
                    pages += work.1;
                }
                Err(difference) => differences.push(difference),
            }
        }
    }
    let checked = cases.lines().count();
    println!(
        "checked {checked} histories twice, {events} events, {pages} pages, differed {}",
        differences.len()
    );
    differences.sort_by_key(String::len);
    assert!(
        differences.is_empty(),
        "the RIB differs from the model in {} replays, shortest:\n{}",
        differences.len(),
        differences[..differences.len().min(8)].join("\n")
    );
    assert!(checked >= 300 && pages >= 100);
}
