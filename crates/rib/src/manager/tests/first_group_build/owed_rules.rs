//! `FlowSpec` rules of a client whose table goes out in pages, while its
//! writer takes one update per turn and routes change faster than that. Rules
//! that the full writer did not take go out between two pages, however long
//! the table goes on.

use super::flowspec_client::rule;
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::route::FlowSpecKey;
use rustbgpd_policy::{NeighborSetMatch, Policy, PolicyAction, PolicyChain};

const RULES: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
const SLOW: u8 = 2;
/// Changes in one message, over twice as many routes: the changes of a page
/// come back before the client has read it.
const CHURN: usize = 2 * REGISTRATION_PAGE_SIZE;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Grouped,
    AddPath,
    /// Its export policy reads the client.
    OwnPolicy,
}

const KINDS: [Kind; 3] = [Kind::Grouped, Kind::AddPath, Kind::OwnPolicy];

/// The rules in effect, by number and preference.
type Rules = BTreeMap<usize, u32>;

fn few(rules: usize, pref: u32) -> Rules {
    (0..rules).map(|n| (n, pref)).collect()
}

fn keyed(rules: &Rules) -> HashMap<FlowSpecKey, Option<u32>> {
    let row = |(&n, &pref)| (rule(n, pref).selection_key(), Some(pref));
    rules.iter().map(row).collect()
}

fn joins(
    manager: &mut RibManager,
    kind: Kind,
    n: u8,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out, rx) = mpsc::channel(capacity);
    let mut up = test_peer_up(receiver(n), 1, out);
    let RibUpdate::PeerUp {
        sendable_families,
        add_path_send_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![DUAL[0], RULES];
    match kind {
        Kind::Grouped => {}
        Kind::AddPath => *add_path_send_families = add_path_limits([DUAL[0]], 2),
        Kind::OwnPolicy => {
            let every = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
            let mut entry = super::super::update_groups::deny_statement(every);
            let mut clients = NeighborSetMatch::default();
            clients.remote_asns.push(65000);
            entry.prefix = None;
            entry.match_neighbor_set = Some(clients.into());
            entry.action = PolicyAction::Permit;
            entry.modifications.set_med = Some(50);
            *export_policy = Some(PolicyChain::new(vec![Policy {
                entries: vec![entry],
                default_action: PolicyAction::Permit,
            }]));
        }
    }
    manager.handle_update(up);
    rx
}

#[derive(Default)]
struct Client {
    table: BTreeMap<Prefix, Option<u32>>,
    rules: HashMap<FlowSpecKey, Option<u32>>,
    ends: Vec<(Afi, Safi)>,
    /// The most rules in one update.
    most_rules: usize,
}

impl Client {
    /// Whether there was an update to read.
    fn read_one(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> bool {
        let Ok(update) = rx.try_recv().map(delivered) else {
            return false;
        };
        for (prefix, _) in update.unicast_withdrawals() {
            self.table.remove(prefix);
        }
        for row in update.announce.iter() {
            self.table.insert(row.prefix, row.local_pref_attr());
        }
        for key in &update.flowspec_withdraw {
            self.rules.remove(key);
        }
        for rule in &update.flowspec_announce {
            self.rules
                .insert(rule.selection_key(), rule.local_pref_attr());
        }
        let rules = update.flowspec_withdraw.len() + update.flowspec_announce.len();
        self.most_rules = self.most_rules.max(rules);
        self.ends.extend(update.end_of_rib);
        true
    }
}

struct Run {
    manager: RibManager,
    _tx: mpsc::Sender<RibUpdate>,
    kind: Kind,
    first: (Client, mpsc::Receiver<OutboundRouteUpdate>),
    slow: (Client, mpsc::Receiver<OutboundRouteUpdate>),
    rules: Rules,
    changes: usize,
    /// Ticks that had owed rows to send, and sent nothing.
    idle_ticks: usize,
}

impl Run {
    /// Another client has the table of `rows` routes. The slow one joins.
    fn new(kind: Kind, rows: usize, rules: &Rules) -> Self {
        let (tx, rx) = mpsc::channel(32);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        super::super::distribution_window::untimed_window(&mut manager);
        manager.first_group_build_min_routes = 1;
        manager.initial_member_replays.min_routes = Some(1);
        manager.initial_dump_defer_min_routes = 1;
        manager.flush_poll_budget = Duration::MAX;
        for source in [SOURCE, OTHER] {
            register_test_peer(&mut manager, peer_v4(source), 1);
        }
        let first = joins(&mut manager, kind, 1, 4096);
        let mut this = Self {
            manager,
            _tx: tx,
            kind,
            first: (Client::default(), first),
            slow: (Client::default(), mpsc::channel(1).1),
            rules: Rules::new(),
            changes: 0,
            idle_ticks: 0,
        };
        let table = (0..rows).map(|n| route(prefixes(u16::try_from(n).unwrap())[0], SOURCE, 100));
        let input = test_session_routes_received(peer_v4(SOURCE), 1, table.collect());
        this.manager.handle_update(input);
        drain_route_chunks(&mut this.manager);
        this.change(rules);
        this.settle();
        this.slow.1 = joins(&mut this.manager, kind, SLOW, 1);
        this
    }

    fn change(&mut self, now: &Rules) {
        let mut update = test_session_routes_received(peer_v4(OTHER), 1, vec![]);
        let RibUpdate::RoutesReceived {
            flowspec_announced,
            flowspec_withdrawn,
            ..
        } = &mut update
        else {
            unreachable!()
        };
        for (&n, &pref) in now {
            if self.rules.get(&n) != Some(&pref) {
                flowspec_announced.push(rule(n, pref));
            }
        }
        for &n in self.rules.keys().filter(|n| !now.contains_key(n)) {
            flowspec_withdrawn.push(rule(n, 0).selection_key());
        }
        // The rules have their own queue place behind a route message.
        drain_route_chunks(&mut self.manager);
        self.manager.handle_update(update);
        drain_route_chunks(&mut self.manager);
        self.rules.clone_from(now);
    }

    /// One turn of input, a tick, and one of the pages. `rules` change behind
    /// them, before the slow client reads one update. Returns whether they
    /// met a full writer.
    fn turn(&mut self, rules: Option<&Rules>) -> bool {
        let manager = &mut self.manager;
        if !manager.catch_up_unfinished() && !manager.process_next_route_chunk() {
            let from = self.changes;
            let updates = (from..from + CHURN).map(|n| {
                let prefix = prefixes(u16::try_from(n % (2 * CHURN)).unwrap())[0];
                route(
                    prefix,
                    SOURCE,
                    200 + u32::try_from(n / (2 * CHURN)).unwrap(),
                )
            });
            let input = test_session_routes_received(peer_v4(SOURCE), 1, updates.collect());
            manager.handle_update(input);
            self.changes += CHURN;
        }
        let due = manager.owing_tick_due();
        manager.resync_dirty_peers_bounded();
        self.idle_ticks += usize::from(due && self.slow.1.is_empty());
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        let full = !self.slow.1.is_empty();
        if let Some(rules) = rules {
            self.change(rules);
        }
        self.slow.0.read_one(&mut self.slow.1);
        while self.first.0.read_one(&mut self.first.1) {}
        full
    }

    /// Turns until `done`, at most `most`.
    fn turns(&mut self, most: usize, what: &str, done: impl Fn(&Self) -> bool) -> usize {
        for turn in 0..=most {
            if done(self) {
                return turn;
            }
            self.turn(None);
        }
        panic!("{:?}: {what} took more than {most} turns", self.kind);
    }

    /// No more input: every client gets what is left.
    fn settle(&mut self) {
        for _ in 0..100_000 {
            let manager = &mut self.manager;
            drain_route_chunks(manager);
            manager.resync_dirty_peers_bounded();
            manager.wake_initial_member_replay();
            manager.advance_pending_initial_registration();
            let mut read = self.slow.0.read_one(&mut self.slow.1);
            while self.first.0.read_one(&mut self.first.1) {
                read = true;
            }
            let manager = &self.manager;
            if !read
                && manager.pending_initial_registrations.is_empty()
                && manager.first_group_build.is_none()
                && !manager.initial_member_replays.runnable()
                && !manager.initial_member_replays.parked()
                && !manager.resync_timer_pending()
                && !manager.marker_retry_pending()
            {
                return;
            }
        }
        panic!("the clients never settled");
    }

    /// Both clients end with the table of one that joins now.
    fn compare(&mut self, context: &str) {
        self.settle();
        let mut late = Client::default();
        self.manager.initial_member_replays.min_routes = Some(usize::MAX);
        self.manager.initial_dump_defer_min_routes = usize::MAX;
        let mut rx = joins(&mut self.manager, self.kind, 3, 4096);
        self.settle();
        while late.read_one(&mut rx) {}
        assert_eq!(late.rules, keyed(&self.rules), "{context}");
        for (client, _) in [&self.first, &self.slow] {
            assert_eq!(client.table, late.table, "{context}");
            assert_eq!(client.rules, late.rules, "{context}");
            assert_eq!(client.ends.len(), 2, "{context}");
        }
        assert_eq!(self.idle_ticks, 0, "{context}");
    }
}

const ROWS: usize = 8 * REGISTRATION_PAGE_SIZE;

#[test]
fn rules_that_a_full_writer_missed_follow_the_page_it_holds() {
    for kind in KINDS {
        // In the middle of the pages, and long after the unicast End-of-RIB.
        for late in [false, true] {
            let withdrawn: Rules = few(3, 100).into_iter().skip(1).collect();
            let added = few(4, 100);
            let replaced = few(3, 200);
            let most = few(REGISTRATION_PAGE_SIZE, 200);
            for now in [withdrawn, added, replaced, most] {
                let context = format!("{kind:?}, late: {late}, {} rules", now.len());
                let mut run = Run::new(kind, ROWS, &few(3, 100));
                run.turns(32, "a page", |run| !run.slow.0.table.is_empty());
                if late {
                    let ended = |run: &Run| run.slow.0.ends.contains(&DUAL[0]);
                    run.turns(128, "End-of-RIB", ended);
                    for _ in 0..32 {
                        run.turn(None);
                    }
                }
                let want = keyed(&now);
                // Other rules, until a change meets a full writer.
                let mut pref = 101;
                while !run.turn(Some(&now)) {
                    run.turn(Some(&few(5, pref)));
                    pref += 1;
                }
                assert_ne!(run.slow.0.rules, want, "{context}");
                assert!(run.manager.owing(receiver(SLOW)).is_some(), "{context}");
                let turns = run.turns(4, "the rules", |run| run.slow.0.rules == want);
                let ends = run.turns(128, "both markers", |run| run.slow.0.ends.len() == 2);
                eprintln!("{context}: rules after {turns} turns, markers after {ends} more");
                run.compare(&context);
            }
        }
    }
}

// The rules change behind every page, so each turn finds some that are owed.
#[test]
fn rules_that_change_in_every_turn_leave_every_second_turn_to_the_pages() {
    for kind in KINDS {
        let mut run = Run::new(kind, ROWS, &few(3, 100));
        run.turns(32, "a page", |run| !run.slow.0.table.is_empty());
        let mut turns = 0;
        while !run.slow.0.ends.contains(&DUAL[0]) {
            turns += 1;
            assert!(turns < 256, "{kind:?}: the table waits for the rules");
            run.turn(Some(&few(3, 100 + turns)));
        }
        eprintln!("{kind:?}: End-of-RIB after {turns}");
        run.compare(&format!("{kind:?}"));
    }
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |text| text.parse().unwrap())
}

/// Turns, each with one update for the client, until it has a changed rule.
const LONGEST_WAIT: usize = 4;

/// Rules change at any time, the client is marked dirty or asked to be sent
/// everything again, and the routes never stop changing. Each rule reaches
/// the client in a few turns. `OWED_FIRST=1000 OWED_SEEDS=300` chooses the
/// histories.
#[test]
fn random_rule_changes_never_wait_for_the_table() {
    let first = setting("OWED_FIRST", 0);
    for seed in first..first + setting("OWED_SEEDS", 10) {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut pick = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % n
        };
        let kind = KINDS[pick(3)];
        let most = [6, 40, 1_000][pick(3)];
        let mut run = Run::new(kind, ROWS, &few(pick(most), 100));
        let mut changed = vec![0; most];
        let mut longest = 0;
        for turn in 1..=160 {
            let mut rules = run.rules.clone();
            if pick(3) == 0 {
                for _ in 0..=pick(most) {
                    let n = pick(most);
                    if pick(2) == 0 {
                        rules.remove(&n);
                    } else {
                        rules.insert(n, 100 + u32::try_from(pick(3)).unwrap());
                    }
                }
            }
            for (n, at) in changed.iter_mut().enumerate() {
                if rules.get(&n) != run.rules.get(&n) {
                    *at = turn;
                }
            }
            match pick(24) {
                0 => {
                    run.manager.mark_outbound_dirty(receiver(SLOW));
                }
                1 => run.manager.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: receiver(SLOW),
                    reply: oneshot::channel().0,
                    done: None,
                }),
                _ => {}
            }
            run.turn(Some(&rules));
            let (now, held) = (keyed(&run.rules), &run.slow.0.rules);
            for (n, &at) in changed.iter().enumerate() {
                let key = rule(n, 0).selection_key();
                if held.get(&key) != now.get(&key) {
                    longest = longest.max(turn - at);
                    assert!(
                        turn - at < LONGEST_WAIT,
                        "seed {seed} {kind:?}: rule {n} of turn {at} is missing in turn {turn}"
                    );
                }
            }
        }
        let ends = run.slow.0.ends.len();
        eprintln!("seed {seed} {kind:?}: at most {longest} turns, {ends} markers");
        run.compare(&format!("seed {seed} {kind:?}"));
    }
}
