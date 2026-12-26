//! Input between the pages of a per-client-best reload, through the actor's own intake.
use std::future::{Future, poll_fn};
use std::sync::atomic::{AtomicBool, Ordering};

use super::super::outbound_prefix_limits::limit_config;
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::first_group_build::{
    BEHIND_TURNS_BEFORE_SEAL, authoritative_reload_build_pages,
};
use crate::manager::first_group_order::Intake;
use crate::manager::slice_timing::{checkpoint_count, group_work};

pub(super) mod encodings;
use encodings::Encoders;

const THIRD: u32 = 0xfde8_000d;
/// Several pages of up to 1,024 buckets.
const ROWS: u16 = 3000;
/// As many pages as `ROWS`: 1,793 to 3,584 rows take 4,096 buckets.
const FEWER_ROWS: u16 = 2000;

pub(super) type Pending = oneshot::Receiver<Result<Vec<PeerId>, crate::RibCommandError>>;

fn client(n: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(198, 51, 100, n))
}

pub(super) fn reload_command(peers: &[PeerId], policy: &PolicyChain) -> (RibUpdate, Pending) {
    let (reply, response) = oneshot::channel();
    let command = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(peers, policy),
        reply,
    };
    (command, response)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    /// New preference and tags, or no path, for a block of one source.
    Replace,
    /// Other control tags on otherwise unchanged paths, winners or not.
    Retag,
    Withdraw,
    ClientJoins,
    /// Its session end waits beside the queue, its return blocks the queue.
    ClientFlaps,
    ClientLeaves,
    SourceLeaves,
    SecondReload,
    Refresh,
    Limit,
}

const INPUT: [Event; 3] = [Event::Replace, Event::Retag, Event::Withdraw];
const HELD: [Event; 7] = [
    Event::ClientJoins,
    Event::ClientLeaves,
    Event::ClientFlaps,
    Event::SourceLeaves,
    Event::SecondReload,
    Event::Refresh,
    Event::Limit,
];

/// Session ends and refresh requests wait beside the queue, so that other
/// peers' routes still reach the build.
const WAITING: [Event; 3] = [Event::Refresh, Event::SourceLeaves, Event::ClientLeaves];

/// What the peers and the operator last sent, to build the same state afresh.
struct Model {
    seed: u32,
    rows: u16,
    paths: BTreeMap<(u16, u8), Route>,
    /// Session of every live source, clients 1 and 2 included.
    sources: BTreeMap<u8, u64>,
    policy: PolicyChain,
    profile: Profile,
    clients: BTreeMap<u8, (mpsc::Receiver<OutboundRouteUpdate>, Wire)>,
    /// Set until the refresh request is handled.
    refreshes: Vec<Arc<AtomicBool>>,
    replies: Vec<Pending>,
    /// Encoders that give each row a length of its own.
    encoders: Option<Encoders>,
}

impl Model {
    /// Tag few paths under odd seeds, so that clients can share the move.
    fn path(&self, seed: u32, i: u16, source: u8) -> Option<Route> {
        let mut route = tagged_path(seed, i, source)?;
        if self.seed % 2 == 1 && !i.is_multiple_of(16) {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.retain(|attr| {
                    !matches!(
                        attr,
                        PathAttribute::Communities(_) | PathAttribute::LargeCommunities(_)
                    )
                });
            });
        }
        if let Some(encoders) = &self.encoders {
            encoders.set_length(&mut route, [seed, i.into(), source.into()]);
        }
        Some(route)
    }

    fn receipt(&self, source: u8, announced: Vec<Route>, gone: &[u16]) -> RibUpdate {
        let mut update = test_routes_received(peer_v4(source_address(source)), announced);
        let RibUpdate::RoutesReceived {
            session_id,
            withdrawn,
            ..
        } = &mut update
        else {
            unreachable!()
        };
        *session_id = self.sources[&source];
        withdrawn.extend(gone.iter().map(|&i| (path_key(i), 0)));
        update
    }

    /// Messages of `event`, which this model then reflects.
    fn send(&mut self, event: Event, salt: u32) -> Vec<RibUpdate> {
        let source = *self
            .sources
            .keys()
            .nth(salt as usize % self.sources.len())
            .unwrap();
        let blocks = if self.rows < 97 { 7 } else { 97 };
        let block = (0..self.rows).filter(move |i| u32::from(*i) % blocks == salt % blocks);
        match event {
            Event::Replace | Event::Retag => {
                let (mut announced, mut gone) = (Vec::new(), Vec::new());
                for i in block {
                    let mut next = self.path(self.seed + salt, i, source);
                    if event == Event::Retag {
                        let old = self.paths.get(&(i, source));
                        let (Some(old), Some(new)) = (old, &mut next) else {
                            continue;
                        };
                        let pref = old.local_pref();
                        AttrSet::edit(&mut new.attributes, |attrs| {
                            attrs.retain(|attr| !matches!(attr, PathAttribute::LocalPref(_)));
                            attrs.push(PathAttribute::LocalPref(pref));
                        });
                    }
                    if let Some(route) = next {
                        self.paths.insert((i, source), route.clone());
                        announced.push(route);
                    } else {
                        self.paths.remove(&(i, source));
                        gone.push(i);
                    }
                }
                vec![self.receipt(source, announced, &gone)]
            }
            Event::Withdraw => {
                let gone: Vec<_> = block
                    .filter(|&i| self.paths.remove(&(i, source)).is_some())
                    .collect();
                vec![self.receipt(source, vec![], &gone)]
            }
            Event::ClientJoins => self.join(6, 1),
            Event::ClientLeaves => vec![self.leave(2)],
            Event::ClientFlaps => {
                let mut messages = vec![self.leave(1)];
                messages.extend(self.join(1, 2));
                messages
            }
            Event::SourceLeaves => vec![self.leave(3)],
            Event::SecondReload => {
                self.policy = community_chain(THIRD);
                let (command, response) = reload_command(&self.peers(), &self.policy);
                self.replies.push(response);
                vec![command]
            }
            Event::Refresh => self.refresh(4).into(),
            Event::Limit => {
                let config = limit_config(&[(client(3), Some(65_535), Some(65_535))], &[]);
                vec![
                    RibUpdate::PrepareOutboundPrefixLimits {
                        txn: 1,
                        config,
                        reply: oneshot::channel().0,
                    },
                    RibUpdate::ApplyOutboundPrefixLimits {
                        txn: 1,
                        activate: true,
                        reply: oneshot::channel().0,
                    },
                ]
            }
        }
    }

    fn refresh(&mut self, n: u8) -> [RibUpdate; 2] {
        [Afi::Ipv4, Afi::Ipv6].map(|afi| {
            let queued = Arc::new(AtomicBool::new(true));
            self.refreshes.push(Arc::clone(&queued));
            RibUpdate::RouteRefreshRequest {
                peer: client(n),
                session_id: 1,
                afi,
                safi: Safi::Unicast,
                queued,
            }
        })
    }

    fn join(&mut self, n: u8, session: u64) -> Vec<RibUpdate> {
        let (messages, rx) = client_up(n, session, &self.policy, self.profile);
        if n <= 2 {
            self.sources.insert(n, session);
        }
        self.clients.insert(n, (rx, Wire::new()));
        let encoder = self.encoders.as_mut().map(|own| own.join(n, session));
        encoder.into_iter().chain(messages).collect()
    }

    /// Clients 1 and 2 send paths as well; source 3 is no client.
    fn leave(&mut self, n: u8) -> RibUpdate {
        self.paths.retain(|key, _| key.1 != n);
        let session_id = self.sources.remove(&n).unwrap();
        let peer = peer_v4(source_address(n));
        if n <= 2 {
            self.clients.remove(&n);
        }
        RibUpdate::PeerDown { peer, session_id }
    }

    fn peers(&self) -> Vec<PeerId> {
        self.clients.keys().map(|&n| client(n)).collect()
    }

    fn read(&mut self) {
        for (n, (rx, wire)) in &mut self.clients {
            read_feed_with(rx, wire, |update| {
                if let Some(encoders) = &mut self.encoders {
                    encoders.read(*n, update);
                }
            });
        }
    }

    fn announce_all(&self, manager: &mut RibManager) {
        for &source in self.sources.keys() {
            let routes = self
                .paths
                .iter()
                .filter(|(key, _)| key.1 == source)
                .map(|(_, route)| route.clone())
                .collect();
            manager.handle_update(self.receipt(source, routes, &[]));
            drain_route_chunks(manager);
        }
    }

    /// Compare every client with one that joins the same state fresh.
    fn check(&mut self, manager: &RibManager, context: &str) {
        self.read();
        assert!(manager.denial_records.is_empty());
        let mut refreshes = self.refreshes.iter();
        assert!(refreshes.all(|queued| !queued.load(Ordering::Acquire)));
        let clients: Vec<_> = self.clients.keys().copied().collect();
        let mut peers = Exchange::with_clients(&self.policy, &clients, self.profile);
        if let Some(encoders) = &self.encoders {
            encoders.install(&mut peers.manager);
        }
        for session in self.sources.values_mut() {
            *session = 0;
        }
        self.announce_all(&mut peers.manager);
        peers.read();
        for (n, fresh) in clients.iter().zip(&peers.wire) {
            let wire = &self.clients[n].1;
            assert!(!fresh.is_empty());
            for i in 0..self.rows {
                let key = (path_key(i), 0);
                assert_eq!(
                    wire.get(&key),
                    fresh.get(&key),
                    "{context} client {n} row {i}"
                );
            }
            assert_eq!(wire.len(), fresh.len(), "{context} client {n}");
            let [now, fresh] = [manager, &peers.manager]
                .map(|manager| retained_policy_rejection_keys(manager, client(*n)));
            assert_eq!(now, fresh, "{context} client {n}");
            let [now, fresh] =
                [manager, &peers.manager].map(|manager| manager.peer_unexportable.get(&client(*n)));
            assert_eq!(now, fresh, "{context} client {n}");
        }
    }
}

/// Five clients under the old policy, with every path delivered.
fn installed(seed: u32, rows: u16) -> (RibManager, mpsc::Sender<RibUpdate>, Model) {
    installed_with(seed, rows, PER_CLIENT_BEST, community_chain(OLD))
}

fn installed_with(
    seed: u32,
    rows: u16,
    profile: Profile,
    old: PolicyChain,
) -> (RibManager, mpsc::Sender<RibUpdate>, Model) {
    installed_clients(5, seed, rows, profile, old)
}

/// [`installed_with`] for clients 1 to `clients` only.
fn installed_clients(
    clients: u8,
    seed: u32,
    rows: u16,
    profile: Profile,
    old: PolicyChain,
) -> (RibManager, mpsc::Sender<RibUpdate>, Model) {
    install(clients, model(seed, rows, profile, old))
}

fn model(seed: u32, rows: u16, profile: Profile, old: PolicyChain) -> Model {
    Model {
        seed,
        rows,
        paths: BTreeMap::new(),
        sources: (3..=5).map(|n| (n, 0)).collect(),
        policy: old,
        profile,
        clients: BTreeMap::new(),
        refreshes: Vec::new(),
        replies: Vec::new(),
        encoders: None,
    }
}

fn install(clients: u8, mut model: Model) -> (RibManager, mpsc::Sender<RibUpdate>, Model) {
    let Exchange {
        mut manager,
        primary,
        ..
    } = Exchange::with_clients(&model.policy, &[], model.profile);
    // Which messages share a turn decides how many pages a build has.
    super::super::distribution_window::untimed_window(&mut manager);
    for n in 1..=clients {
        for message in model.join(n, 1) {
            manager.handle_update(message);
        }
    }
    for source in 1..=5 {
        if !model.sources.contains_key(&source) {
            continue;
        }
        for i in 0..model.rows {
            if let Some(route) = model.path(model.seed, i, source) {
                model.paths.insert((i, source), route);
            }
        }
    }
    model.announce_all(&mut manager);
    model.read();
    manager.first_group_build_min_routes = 1;
    (manager, primary, model)
}

fn build(manager: &mut RibManager) {
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
}

/// Finish the handed-back clients as the peer manager does.
fn walk_pending(manager: &mut RibManager, model: &mut Model, mut pending: Vec<PeerId>) {
    let clients = model.peers();
    pending.retain(|peer| clients.contains(peer));
    while manager.optional_destination_retirement_active() {
        manager.advance_optional_destination_retirement();
    }
    finish_paced_replacements(manager, pending, &model.policy);
    while manager.advance_denial_records() {}
    model.read();
    assert!(manager.dirty_peers.is_empty());
}

/// Reload every client through the actor. `next` answers each page and each
/// reply with more input, and with `None` once it has none left.
async fn reload_with(
    (manager, primary, mut model): (RibManager, mpsc::Sender<RibUpdate>, Model),
    policy: &PolicyChain,
    mut next: impl FnMut(&mut Model, usize, bool) -> Option<Vec<RibUpdate>>,
) -> (RibManager, Model, Vec<PeerId>, usize) {
    model.policy = policy.share();
    let (command, response) = reload_command(&model.peers(), policy);
    model.replies.push(response);
    primary.try_send(command).unwrap();
    let mut primary = Some(primary);
    let mut pending: Option<Vec<PeerId>> = None;
    let first = authoritative_reload_build_pages();
    let (mut pages, mut polls) = (first, 0);
    let mut actor = Box::pin(manager.run_actor());
    let manager = poll_fn(|cx| {
        polls += 1;
        assert!(polls < 10_000, "the reload never replied");
        let polled = actor.as_mut().poll(cx);
        model.read();
        while let Some(reply) = model.replies.first_mut()
            && let Ok(result) = reply.try_recv()
        {
            pending = Some(result.unwrap());
            model.replies.remove(0);
        }
        let now = authoritative_reload_build_pages();
        if polled.is_ready() || (now == pages && pending.is_none()) {
            return polled;
        }
        pages = now;
        if let Some(messages) = next(&mut model, now - first, pending.is_some()) {
            for message in messages {
                primary.as_ref().unwrap().try_send(message).unwrap();
            }
            cx.waker().wake_by_ref();
        } else if model.replies.is_empty() {
            primary.take();
            cx.waker().wake_by_ref();
        }
        polled
    })
    .await;
    (manager, model, pending.unwrap(), pages - first)
}

/// Run `step` with pages of the usual size.
fn full_pages<T>(step: impl FnOnce() -> T) -> T {
    let rows = TEST_PAGE_ROWS.replace(crate::loc_rib::REGISTRATION_PAGE_SIZE);
    let result = step();
    TEST_PAGE_ROWS.set(rows);
    result
}

/// Whatever happens while the records of denied paths are written in small
/// pages, every client ends with the routes and the record of a fresh one.
#[test]
fn input_between_record_pages_matches_fresh_clients() {
    let policies =
        [200, 250].map(|pref| denying(NEW, |entry| entry.match_local_pref_le = Some(pref)));
    let mut pending_at: BTreeMap<Event, usize> = BTreeMap::new();
    let mut waited = 0;
    for case in 0..21_u32 {
        let held = HELD[case as usize % HELD.len()];
        let old = match case / 7 % 3 {
            0 => community_chain(OLD),
            // Both policies deny some paths.
            _ => denying(OLD, |entry| entry.match_local_pref_le = Some(300)),
        };
        let (mut manager, _primary, mut model) =
            full_pages(|| installed_with(case, ROWS, PER_CLIENT_BEST, old));
        TEST_PAGE_ROWS.set(32);
        model.policy = policies[case as usize % 2].share();
        let (command, mut response) = reload_command(&model.peers(), &model.policy);
        manager.handle_update(command);
        build(&mut manager);
        let mut pending = response.try_recv().unwrap().unwrap();
        let events = [Event::Retag, held, Event::Replace, Event::Withdraw]
            .into_iter()
            .chain((case % 4 == 3).then_some(Event::SecondReload))
            .chain(INPUT);
        for (n, event) in (0..).zip(events) {
            // The peer manager moves handed-back clients one at a time.
            if n % 4 == 2 && !pending.is_empty() && model.replies.is_empty() {
                let peer = pending.remove(0);
                if model.peers().contains(&peer) {
                    let replacements = batch_replacements(&[peer], &model.policy);
                    let outcome = full_pages(|| {
                        manager.apply_paced_export_policies(replacements, None, false)
                    });
                    pending.splice(0..0, outcome.unwrap().pending);
                }
            }
            if manager.denial_records_runnable() {
                *pending_at.entry(event).or_default() += 1;
            }
            for message in model.send(event, case * 31 + 7 * n) {
                if event == Event::SecondReload {
                    manager.handle_update(message);
                } else {
                    full_pages(|| {
                        manager.handle_update(message);
                        drain_route_chunks(&mut manager);
                    });
                }
                manager.advance_denial_records();
                // Departures, retired tables, first tables and the next build
                // take turns with the records.
                for turn in 0.. {
                    assert!(turn < 100_000, "case {case} {event:?}");
                    let mut busy = false;
                    // A second reload that waits for records comes back when
                    // the last page is written. Input passes it until then.
                    if let Some(command) = manager.take_first_group_deferred_intent() {
                        manager.handle_update(command);
                        busy = true;
                    }
                    if manager.source_departure.is_some() {
                        full_pages(|| manager.advance_source_departure());
                        busy = true;
                    }
                    if manager.first_group_build.is_some() {
                        manager.advance_first_group_build();
                        busy = true;
                    }
                    if manager.optional_destination_retirement_active() {
                        full_pages(|| manager.advance_optional_destination_retirement());
                        busy = true;
                    }
                    if manager.registration_runnable() {
                        full_pages(|| manager.advance_pending_initial_registration());
                        busy = true;
                    }
                    if !busy {
                        break;
                    }
                    manager.advance_denial_records();
                }
            }
            if manager.held_for_denial_records().is_some() {
                waited += 1;
            } else if let Some(mut reply) = model.replies.pop() {
                pending = reply.try_recv().unwrap().unwrap();
            }
            model.read();
        }
        if manager.held_for_denial_records().is_some() {
            run_held_reload(&mut manager);
            build(&mut manager);
            let mut reply = model.replies.pop().unwrap();
            pending = reply.try_recv().unwrap().unwrap();
        }
        full_pages(|| {
            walk_pending(&mut manager, &mut model, pending);
            model.check(&manager, &format!("case {case} {held:?}"));
        });
    }
    eprintln!("events before the last record page: {pending_at:?}, {waited} during a wait");
    assert!(waited > 3, "{waited}");
    assert_eq!(pending_at.len(), INPUT.len() + HELD.len());
    assert!(pending_at.values().all(|&n| n >= 3), "{pending_at:?}");
}

/// A reload that waits for the records of the last one gets its turn through
/// the actor, whatever else arrives, with more route input before every turn.
/// What must not pass it stops the input until the records are written.
#[tokio::test]
async fn a_waiting_reload_gets_its_turn() {
    let moves = [true, false].map(|paged| HELD.map(|held| (paged, held)));
    for (case, (paged, held)) in (0..).zip(moves.into_iter().flatten()) {
        let old = denying(OLD, |entry| entry.match_local_pref_le = Some(300));
        let (mut manager, primary, mut model) =
            full_pages(|| installed_with(case, ROWS / 4, PER_CLIENT_BEST, old));
        TEST_PAGE_ROWS.set(64);
        model.policy = community_chain(NEW);
        let (command, mut answer) = reload_command(&model.peers(), &model.policy);
        manager.handle_update(command);
        build(&mut manager);
        let pending = answer.try_recv().unwrap().unwrap();
        full_pages(|| {
            while manager.optional_destination_retirement_active() {
                manager.advance_optional_destination_retirement();
            }
            finish_paced_replacements(&mut manager, pending, &model.policy);
        });
        assert!(manager.denial_records_runnable(), "case {case}");
        model.policy = denying(THIRD, |entry| entry.match_local_pref_le = Some(200));
        let (second, response) = reload_command(&model.peers(), &model.policy);
        assert!(!manager.clients_lacking_denials(&second).is_empty());
        if !paged {
            manager.first_group_build_min_routes = usize::MAX;
        }
        model.replies.push(response);
        primary.try_send(second).unwrap();
        for message in model.send(held, case * 31) {
            primary.try_send(message).unwrap();
        }
        let mut primary = Some(primary);
        let mut pending = Vec::new();
        let mut polls = 0;
        let mut actor = Box::pin(manager.run_actor());
        let mut manager = poll_fn(|cx| {
            polls += 1;
            assert!(polls < 20_000, "case {case} {held:?}: no reply");
            let polled = actor.as_mut().poll(cx);
            model.read();
            while let Some(reply) = model.replies.first_mut()
                && let Ok(result) = reply.try_recv()
            {
                pending = result.unwrap();
                model.replies.remove(0);
            }
            if model.replies.is_empty() {
                primary.take();
            } else if let Some(primary) = &primary
                && primary.capacity() > 8
            {
                for message in model.send(Event::Replace, case * 31 + polls) {
                    primary.try_send(message).unwrap();
                }
            }
            cx.waker().wake_by_ref();
            polled
        })
        .await;
        full_pages(|| {
            walk_pending(&mut manager, &mut model, pending);
            model.check(&manager, &format!("case {case} {held:?}"));
        });
    }
}

/// The sessions of all clients end while their second reload waits. It still
/// answers, and nothing of the wait stays behind.
#[tokio::test]
async fn a_waiting_reload_outlives_its_clients() {
    for paged in [true, false] {
        let (mut manager, primary, mut model) = full_pages(|| installed(1, ROWS / 4));
        TEST_PAGE_ROWS.set(64);
        let deny = |tag| denying(tag, |entry| entry.match_local_pref_le = Some(300));
        let (first, _moved) = reload_command(&model.peers(), &deny(NEW));
        manager.handle_update(first);
        build(&mut manager);
        let (second, mut response) = reload_command(&model.peers(), &deny(THIRD));
        assert!(!manager.clients_lacking_denials(&second).is_empty());
        if !paged {
            manager.first_group_build_min_routes = usize::MAX;
        }
        primary.try_send(second).unwrap();
        for peer in model.peers() {
            let end = RibUpdate::PeerDown {
                peer,
                session_id: 1,
            };
            primary.try_send(end).unwrap();
        }
        for update in model.send(Event::Replace, 3) {
            primary.try_send(update).unwrap();
        }
        let mut primary = Some(primary);
        let mut actor = Box::pin(manager.run_actor());
        let mut polls = 0;
        let manager = poll_fn(|cx| {
            polls += 1;
            assert!(polls < 20_000, "the actor never finished");
            cx.waker().wake_by_ref();
            let polled = actor.as_mut().poll(cx);
            model.read();
            if model.clients.values().all(|(rx, _)| rx.is_closed()) {
                primary.take();
            }
            polled
        })
        .await;
        assert!(response.try_recv().unwrap().is_ok());
        assert!(manager.denial_records.is_empty());
        let mut clients = model.clients.keys();
        assert!(clients.all(|&n| !manager.outbound_peers.contains_key(&client(n))));
        assert!(manager.policy_filtered_routes.is_empty());
        assert!(manager.first_group_deferred_intents.is_empty());
    }
}

/// An UPDATE costs far more than a small page. Were the two to alternate one
/// by one, a full queue would take most of the time that the reload has. A
/// client that joins meanwhile takes turns with that queue, and not between
/// the pages either.
#[tokio::test]
async fn a_waiting_reload_gets_half_of_the_time() {
    for joining in [false, true] {
        half_of_the_time(joining).await;
    }
}

async fn half_of_the_time(joining: bool) {
    let (mut manager, primary, mut model) = full_pages(|| installed(1, ROWS));
    TEST_PAGE_ROWS.set(16);
    let deny = |tag| denying(tag, |entry| entry.match_local_pref_le = Some(300));
    let (first, _moved) = reload_command(&model.peers(), &deny(NEW));
    manager.handle_update(first);
    build(&mut manager);
    let (second, mut response) = reload_command(&model.peers(), &deny(THIRD));
    if joining {
        for message in model.join(6, 1) {
            manager.handle_update(message);
        }
        assert!(manager.registration_runnable());
    }
    assert!(!manager.clients_lacking_denials(&second).is_empty());
    manager.first_group_build_min_routes = usize::MAX;
    // With one page in a turn, the pages need many turns to catch up.
    manager.flush_poll_budget = std::time::Duration::ZERO;
    primary.try_send(second).unwrap();
    let entries = || work("denial_record_entries");
    let (before, mut sent) = (entries(), 0);
    let mut primary = Some(primary);
    let mut actor = Box::pin(manager.run_actor());
    poll_fn(|cx| {
        cx.waker().wake_by_ref();
        let polled = actor.as_mut().poll(cx);
        model.read();
        if response.try_recv().is_ok() {
            primary.take();
        }
        // Every path of one source again, each time with another preference.
        while let Some(primary) = &primary
            && primary.max_capacity() - primary.capacity() < 2
        {
            sent += 1;
            assert!(sent < 200, "the queue goes first");
            let paths = (0..ROWS).map(|i| {
                let mut route = make_route_with_lp(prefix(i), source_address(3), 200 + sent % 2);
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::Med(sent));
                });
                route
            });
            let update = test_routes_received(peer_v4(source_address(3)), paths.collect());
            primary.try_send(update).unwrap();
        }
        polled
    })
    .await;
    let pages = (entries() - before) / 16;
    assert!(pages > 100);
    assert!(
        pages > 10 * usize::try_from(sent).unwrap(),
        "{joining} {pages} {sent}"
    );
}

fn work(stage: &str) -> usize {
    group_work().get(stage).copied().unwrap_or(0)
}

/// Each case sends route input, a session end or refresh that waits beside
/// the queue, a route again, one other event and more route input, each
/// after another page. Whatever the outcome (repaired in the build, or
/// waiting for the commit), every client ends with the table of a fresh one.
#[tokio::test]
async fn input_between_pages_matches_fresh_clients() {
    let policies = [
        community_chain(NEW),
        // Shortens the ranked lists and never replaces a winner.
        denying(NEW, |entry| entry.match_local_pref_le = Some(200)),
        // Replaces tagged winners, so every client takes its own walk.
        denying(NEW, |entry| entry.match_local_pref_ge = Some(350)),
    ];
    let mut during: BTreeMap<Event, usize> = BTreeMap::new();
    let mut shared = 0;
    let counts = || [work("waits_beside_queue"), work("passed_waiting_input")];
    let before = counts();
    for case in 0..21_u32 {
        let held = HELD[case as usize % HELD.len()];
        let waiting = WAITING[(case as usize + case as usize / HELD.len()) % 3];
        let mut events: VecDeque<_> = INPUT.into();
        events.extend([waiting, Event::Retag]);
        if held != waiting {
            // The shortest builds reply behind their sixth page.
            events.push_back(held);
        }
        events.extend([Event::Replace, Event::Withdraw]);
        let policy = &policies[case as usize / HELD.len() % 3];
        let installed = full_pages(|| installed(case, FEWER_ROWS));
        // Enough pages for every event, however many inputs one page repairs.
        TEST_PAGE_ROWS.set(256);
        let (mut manager, mut model, pending, pages) =
            reload_with(installed, policy, |model, _, replied| {
                let event = events.pop_front()?;
                *during.entry(event).or_default() += usize::from(!replied);
                let salt = case * 31 + 7 * u32::try_from(events.len()).unwrap();
                Some(model.send(event, salt))
            })
            .await;
        assert!(pages > 4, "case {case}: {pages}");
        if held != Event::SecondReload {
            shared += 5 - pending.len();
            assert_paced_fallbacks_where(&manager.metrics, |job| job == "reload_build", &[]);
        }
        full_pages(|| {
            walk_pending(&mut manager, &mut model, pending);
            model.check(&manager, &format!("case {case} {held:?}"));
        });
    }
    let [waited, passed] = counts();
    let (waited, passed) = (waited - before[0], passed - before[1]);
    eprintln!("events during the build: {during:?}; shared moves: {shared}");
    eprintln!("{waited} messages waited beside the queue, {passed} passed them");
    assert!(
        waited >= 21 && passed >= 21,
        "{waited} waited, {passed} passed"
    );
    assert_eq!(during.len(), INPUT.len() + HELD.len());
    assert!(during.values().all(|&n| n >= 3), "{during:?}");
    assert!(shared > 10, "{shared}");
}

impl Model {
    /// Every path of `source` again with a new MED. Mostly losing paths,
    /// which only candidate tracking sees.
    fn touch(&mut self, source: u8, med: u32) -> RibUpdate {
        let mut routes = Vec::new();
        for (_, route) in self.paths.iter_mut().filter(|(key, _)| key.1 == source) {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.retain(|attr| !matches!(attr, PathAttribute::Med(_)));
                attrs.push(PathAttribute::Med(med));
            });
            routes.push(route.clone());
        }
        self.receipt(source, routes, &[])
    }
}

/// The build repairs a burst larger than its table. Input that never stops
/// ends the build within the shared progress bound, and the one-turn commit
/// then counts the cause and reads the current paths.
#[tokio::test]
async fn sustained_input_cannot_starve_the_reload() {
    const TABLE: u16 = 8192;
    for endless in [false, true] {
        let mut sent = 0_u32;
        let (mut manager, mut model, pending, pages) = reload_with(
            installed(1, TABLE),
            &community_chain(NEW),
            |model, _, replied| {
                if replied || (sent > 0 && !endless) {
                    return None;
                }
                sent += 2;
                Some(vec![model.touch(3, sent), model.touch(4, sent + 1)])
            },
        )
        .await;
        eprintln!("endless={endless}: {pages} pages, {sent} updates");
        // Pages before the input outruns the scan visit up to 1,024 buckets.
        let bound = usize::from(BEHIND_TURNS_BEFORE_SEAL) + 3 * usize::from(TABLE) / 1024;
        assert!(pages <= bound, "{pages} pages");
        let expected: &[_] = if endless {
            &[("reload_build", "lag", 1.0)]
        } else {
            &[]
        };
        assert_paced_fallbacks_where(&manager.metrics, |job| job == "reload_build", expected);
        walk_pending(&mut manager, &mut model, pending);
        model.check(&manager, &format!("endless={endless}"));
    }
}

/// More changes in one turn than the repair log holds start the scan over. The
/// partial table retires in pages first.
#[test]
fn an_overflowing_turn_starts_the_scan_over() {
    const TABLE: u16 = 8192;
    let (mut manager, _primary, mut model) = installed(1, TABLE);
    model.policy = community_chain(NEW);
    let (command, mut response) = reload_command(&model.peers(), &model.policy);
    manager.accept_authoritative_replacement(command);
    for _ in 0..4 {
        manager.advance_first_group_build();
    }
    manager.handle_update(model.touch(3, 7));
    drain_route_chunks(&mut manager);
    let mut turns = 0;
    while manager.first_group_build.is_some() {
        assert!(response.try_recv().is_err());
        manager.advance_first_group_build();
        turns += 1;
        assert!(turns < 64);
    }
    assert!(turns > 2, "{turns}");
    assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "reload_build",
        &[("reload_build", "scan_repair_limit", 1.0)],
    );
    let pending = response.try_recv().unwrap().unwrap();
    walk_pending(&mut manager, &mut model, pending);
    model.check(&manager, "overflow");
}

/// Every overflow up to the restart limit frees the partial table in pages and
/// scans again, and the next one ends in the one-turn commit. Paths that change
/// between the pages of the last scan, winners or not, reach their clients.
#[test]
fn a_restarted_build_frees_its_pages_and_repairs_losing_paths() {
    const PAGE: usize = 256;
    for (per_client_best, overflows) in [true, false]
        .into_iter()
        .flat_map(|best| [1, 4].map(|n| (best, n)))
    {
        let context = format!("per_client_best={per_client_best} overflows={overflows}");
        let profile = Profile {
            per_client_best,
            control: true,
        };
        let (mut manager, _primary, mut model) =
            full_pages(|| installed_with(1, 8192, profile, community_chain(OLD)));
        TEST_PAGE_ROWS.set(PAGE);
        model.policy = community_chain(NEW);
        let (command, mut response) = reload_command(&model.peers(), &model.policy);
        manager.accept_authoritative_replacement(command);
        for med in 1..=overflows {
            for _ in 0..12 {
                manager.advance_first_group_build();
            }
            for source in 1..=5 {
                manager.handle_update(model.touch(source, med));
                drain_route_chunks(&mut manager);
            }
            manager.advance_first_group_build();
            assert!(manager.first_group_retiring_rows().is_some(), "{context}");
            while let Some(before) = manager.first_group_retiring_rows() {
                assert!(response.try_recv().is_err(), "{context}");
                manager.advance_first_group_build();
                let left = manager.first_group_retiring_rows().unwrap_or(0);
                assert!(before - left <= PAGE, "{context}: {before} to {left} rows");
            }
        }
        assert_eq!(
            manager.first_group_build.is_some(),
            overflows <= 3,
            "{context}"
        );
        // The last scan compares its pages with the old table again.
        let old = manager.grouped_member_of(client(3)).unwrap();
        let logs = manager.group_ribs[&old].inventory_log.is_some();
        assert_eq!(logs, overflows <= 3, "{context}");
        for salt in 0..40 {
            if manager.first_group_build.is_some() {
                manager.advance_first_group_build();
                for message in model.send(INPUT[salt as usize % 3], salt * 31) {
                    manager.handle_update(message);
                    drain_route_chunks(&mut manager);
                }
            }
        }
        build(&mut manager);
        assert_paced_fallbacks_where(
            &manager.metrics,
            |job| job == "reload_build",
            &[("reload_build", "scan_repair_limit", f64::from(overflows))],
        );
        let pending = response.try_recv().unwrap().unwrap();
        full_pages(|| {
            walk_pending(&mut manager, &mut model, pending);
            model.check(&manager, &context);
        });
    }
}

/// The clients of a reload can leave their group during its scan: a slow one
/// moves out in pages of its own, a session can end. The last one takes the
/// table along that a restarted scan would compare with. An overflow after
/// that, or before it with the restart still to come, ends in the one-turn
/// commit.
#[test]
fn an_overflow_without_the_old_group_commits_in_one_turn() {
    const TABLE: u16 = 8192;
    for (clients, slow, overflows_first) in [1, 2]
        .into_iter()
        .flat_map(|n| [true, false].map(|slow| (n, slow)))
        .flat_map(|(n, slow)| [true, false].map(|first| (n, slow, first)))
    {
        let context = format!("clients={clients} slow={slow} overflows_first={overflows_first}");
        let profile = Profile {
            per_client_best: false,
            control: false,
        };
        let (mut manager, _primary, mut model) =
            installed_clients(clients, 1, TABLE, profile, community_chain(OLD));
        manager.initial_member_replays.min_routes = Some(1);
        let peers = model.peers();
        let old = manager.grouped_member_of(peers[0]).unwrap();
        model.policy = community_chain(NEW);
        let isolate = |manager: &mut RibManager| {
            for &peer in &peers {
                manager.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: 1,
                    slow,
                });
            }
        };
        // Slow clients leave one after another. The actor serves those that
        // wait between the pages of a build that started after them. A lone
        // client waits like that behind one of another group.
        if slow && clients > 1 {
            isolate(&mut manager);
            assert!(manager.slow_handoff_runnable(), "{context}");
        }
        let (command, mut response) = reload_command(&peers, &model.policy);
        manager.accept_authoritative_replacement(command);
        for _ in 0..4 {
            manager.advance_first_group_build();
        }
        assert!(manager.first_group_build.is_some(), "{context}");
        let leave = |manager: &mut RibManager, model: &mut Model| {
            assert!(manager.group_ribs.contains_key(&old), "{context}");
            if slow {
                if clients == 1 {
                    isolate(manager);
                }
                while manager.slow_handoff_runnable() {
                    manager.advance_slow_handoff();
                }
            } else {
                for n in 1..=clients {
                    let end = model.leave(n);
                    manager.handle_update(end);
                }
            }
            assert!(!manager.group_ribs.contains_key(&old), "{context}");
        };
        let overflow = |manager: &mut RibManager, model: &mut Model| {
            for source in 3..=5 {
                manager.handle_update(model.touch(source, 7));
                drain_route_chunks(manager);
            }
            manager.advance_first_group_build();
            assert!(manager.first_group_retiring_rows().is_some(), "{context}");
        };
        if overflows_first {
            overflow(&mut manager, &mut model);
            leave(&mut manager, &mut model);
        } else {
            leave(&mut manager, &mut model);
            overflow(&mut manager, &mut model);
        }
        assert!(response.try_recv().is_err(), "{context}");
        build(&mut manager);
        let mut fallbacks = vec![("reload_build", "source_changed", 1.0)];
        if overflows_first {
            fallbacks.insert(0, ("reload_build", "scan_repair_limit", 1.0));
        }
        assert_paced_fallbacks_where(&manager.metrics, |job| job == "reload_build", &fallbacks);
        let pending = response.try_recv().unwrap().unwrap();
        walk_pending(&mut manager, &mut model, pending);
        if slow {
            assert!(model.clients.keys().copied().eq(1..=clients));
            model.check(&manager, &context);
        }
    }
}

/// Input that never stops can overflow the log on every attempt. A refresh
/// request that waits for the reload waits for one restart, not for them all.
#[tokio::test]
async fn a_waiting_refresh_is_answered_after_one_restart() {
    let installed = full_pages(|| installed(1, 8192));
    TEST_PAGE_ROWS.set(256);
    let mut med = 0;
    let (mut manager, mut model, pending, _) =
        reload_with(installed, &community_chain(NEW), |model, _, replied| {
            if replied {
                return None;
            }
            let mut messages = Vec::new();
            if med == 0 {
                messages.extend(model.send(Event::Refresh, 0));
            }
            med += 1;
            messages.extend([3, 4].map(|source| model.touch(source, med)));
            Some(messages)
        })
        .await;
    assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "reload_build",
        &[("reload_build", "scan_repair_limit", 1.0)],
    );
    full_pages(|| {
        walk_pending(&mut manager, &mut model, pending);
        model.check(&manager, "waiting refresh");
    });
}

/// A path sent again behind the cursor can leave the wire unchanged and still
/// carry a new router ID; the committed table must hold it.
#[test]
fn repairs_store_the_newest_path_even_when_the_wire_is_equal() {
    let (mut manager, _primary, mut model) = installed(1, ROWS);
    let (command, mut response) = reload_command(&model.peers(), &community_chain(NEW));
    manager.accept_authoritative_replacement(command);
    for _ in 0..3 {
        manager.advance_first_group_build();
    }
    let newer = Ipv4Addr::new(203, 0, 113, 9);
    for source in 1..=5 {
        for (_, route) in model.paths.iter_mut().filter(|(key, _)| key.1 == source) {
            route.peer_router_id = newer;
        }
        let routes = model
            .paths
            .iter()
            .filter(|(key, _)| key.1 == source)
            .map(|(_, route)| route.clone())
            .collect();
        manager.handle_update(model.receipt(source, routes, &[]));
        drain_route_chunks(&mut manager);
    }
    build(&mut manager);
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    let gid = manager.grouped_member_of(client(1)).unwrap();
    let table = &manager.group_ribs[&gid].table;
    assert!(!table.is_empty());
    assert!(table.iter().all(|route| route.peer_router_id == newer));
}

/// Once every client's writer has closed there is nobody to build for.
#[tokio::test]
async fn closed_writers_end_the_build_as_source_changed() {
    let (manager, _, pending, _) = reload_with(
        installed(1, ROWS),
        &community_chain(NEW),
        |model, _, replied| {
            model.clients.clear();
            (!replied).then(Vec::new)
        },
    )
    .await;
    assert_eq!(pending.len(), 5);
    assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "reload_build",
        &[("reload_build", "source_changed", 1.0)],
    );
}

/// The accepted reload lets route input through. Session ends and refresh
/// requests, also of the clients that move, wait beside the queue for its
/// commit; everything else blocks the queue.
#[test]
fn the_build_applies_routes_and_holds_other_messages() {
    let (mut manager, _primary, mut model) = installed(1, ROWS);
    let (command, _response) = reload_command(&model.peers(), &community_chain(NEW));
    manager.accept_authoritative_replacement(command);
    manager.advance_first_group_build();
    assert!(manager.first_group_build.is_some());
    for event in INPUT {
        for message in model.send(event, 3) {
            assert!(matches!(
                manager.first_group_primary_intake(&message),
                Intake::Apply
            ));
        }
    }
    let mut held: Vec<_> = HELD
        .iter()
        .flat_map(|&event| model.send(event, 3))
        .collect();
    let peer = client(4);
    held.push(RibUpdate::EndOfRib {
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    // Clients 1 and 2 and source 3 end their sessions; client 4 asks for a
    // refresh of both families.
    let (waiting, blocking): (Vec<_>, Vec<_>) = held.into_iter().partition(|message| {
        matches!(
            message,
            RibUpdate::PeerDown { .. } | RibUpdate::RouteRefreshRequest { .. }
        )
    });
    // Two joins of two messages each, a reload, two limit steps and the
    // End-of-RIB.
    assert_eq!((waiting.len(), blocking.len()), (5, 8));
    let blocked = |manager: &RibManager| {
        for (n, message) in blocking.iter().enumerate() {
            assert!(
                matches!(manager.first_group_primary_intake(message), Intake::Hold),
                "message {n}"
            );
        }
    };
    blocked(&manager);
    let extra = model.refresh(5).into_iter().chain(model.refresh(4));
    let mut waiting: Vec<_> = waiting.into_iter().chain(extra).collect();
    let ninth = waiting.pop().unwrap();
    assert_eq!(waiting.len(), 8);
    for message in waiting {
        assert!(matches!(
            manager.first_group_primary_intake(&message),
            Intake::Retain
        ));
        manager.retain_first_group_intent(message);
        blocked(&manager);
    }
    assert!(matches!(
        manager.first_group_primary_intake(&ninth),
        Intake::Hold
    ));
    // Other peers' routes still pass; a peer that left keeps its order.
    for source in 1..=5 {
        let routes = test_routes_received(peer_v4(source_address(source)), vec![]);
        let passes = matches!(manager.first_group_primary_intake(&routes), Intake::Apply);
        assert_eq!(passes, source > 3, "source {source}");
    }
}

/// Eight messages wait beside the queue while routes pass them into the
/// build. The ninth waits in the queue and keeps later routes behind it.
#[tokio::test]
async fn eight_waiting_messages_let_routes_pass_and_the_ninth_does_not() {
    let counts = || [work("waits_beside_queue"), work("passed_waiting_input")];
    let before = counts();
    let (mut sent, mut at_reply) = (false, None);
    let (mut manager, mut model, pending, _) = reload_with(
        installed(1, ROWS),
        &community_chain(NEW),
        |model, _, replied| {
            if replied {
                at_reply.get_or_insert_with(counts);
                return None;
            }
            let mut messages = Vec::new();
            if !std::mem::replace(&mut sent, true) {
                messages.extend(model.send(Event::SourceLeaves, 0));
                messages.extend(model.send(Event::ClientLeaves, 0));
                messages.extend([1, 3, 4].into_iter().flat_map(|n| model.refresh(n)));
                messages.extend([model.touch(4, 7), model.touch(5, 7)]);
                messages.extend(model.refresh(5));
                messages.push(model.touch(4, 8));
            }
            Some(messages)
        },
    )
    .await;
    // Both UPDATEs behind the eight passed, and not the one behind the ninth.
    let at_reply = at_reply.unwrap();
    assert_eq!([0, 1].map(|i| at_reply[i] - before[i]), [8, 2]);
    assert_paced_fallbacks_where(&manager.metrics, |job| job == "reload_build", &[]);
    walk_pending(&mut manager, &mut model, pending);
    model.check(&manager, "nine waiting messages");
}

/// No page visits more than its share of rows, nothing is built in one turn,
/// and a further client adds its tagged rows to the commit, not the table.
#[test]
fn the_longest_turn_does_not_grow_with_the_clients() {
    const TABLE: u16 = 8192;
    let work = [8, 32].map(|clients| {
        let (mut manager, _primary, mut model) = installed(1, TABLE);
        for n in 6..=clients {
            for message in model.join(n, 1) {
                manager.handle_update(message);
            }
        }
        model.read();
        let builds = group_work().get("synchronous_group_builds").copied();
        let (command, mut response) = reload_command(&model.peers(), &community_chain(NEW));
        let mut before = checkpoint_count();
        manager.accept_authoritative_replacement(command);
        let mut turns = Vec::new();
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
            turns.push(checkpoint_count() - before);
            before = checkpoint_count();
        }
        assert_eq!(response.try_recv().unwrap().unwrap(), []);
        assert_eq!(
            group_work().get("synchronous_group_builds").copied(),
            builds
        );
        let commit = turns.pop().unwrap();
        let page = turns.into_iter().max().unwrap();
        eprintln!("clients={clients} page={page} commit={commit}");
        // A bucket, and up to five candidate paths of its prefix.
        assert!(page <= 8 * 1024, "{page}");
        commit
    });
    // Every 16th row can be tagged: one verdict and two table lookups.
    let tagged = usize::from(TABLE) / 16;
    assert!(work[1] - work[0] <= 24 * 3 * tagged, "{work:?}");
}

fn indexed_rows() -> usize {
    group_work().get("pcb_rs_index_keys").copied().unwrap_or(0)
}

/// Either selection with policy pairs whose tables keep the sources' control
/// communities beside the rows, on the rows themselves, or one of each. The
/// last pair adds a control community, which must not steer a row.
fn control_cases() -> impl Iterator<Item = (bool, PolicyChain, PolicyChain)> {
    let mut untagged = community_chain(OLD).policies;
    let entries = &mut untagged[0].policy.entries;
    entries[0].modifications = rustbgpd_policy::RouteModifications::default();
    let untagged = PolicyChain::from_named(untagged);
    [true, false].into_iter().flat_map(move |per_client_best| {
        [
            (community_chain(OLD), community_chain(NEW)),
            (community_chain(OLD), untagged.share()),
            (untagged.share(), community_chain(NEW)),
            (community_chain(OLD), community_chain(RS)),
        ]
        .map(|(old, new)| (per_client_best, old, new))
    })
}

/// Each page indexes the rows it stages and the move indexes none: the turn
/// that also moves the clients has its own last page, and every row of the
/// table is indexed once. Clients without control communities pay for no
/// index.
#[test]
fn a_reload_indexes_each_control_row_with_its_page() {
    let mut again = Vec::new();
    for (case, (per_client_best, old, new)) in control_cases().enumerate() {
        for control in [true, false] {
            let context = format!("case {case} per_client_best={per_client_best} {control}");
            let profile = Profile {
                per_client_best,
                control,
            };
            let (mut manager, _primary, mut model) =
                installed_with(1, FEWER_ROWS, profile, old.share());
            model.policy = new.share();
            let (command, mut response) = reload_command(&model.peers(), &new);
            manager.accept_authoritative_replacement(command);
            assert!(manager.first_group_build.is_some(), "{context}");
            let mut turns = Vec::new();
            while manager.first_group_build.is_some() {
                let before = indexed_rows();
                manager.advance_first_group_build();
                turns.push(indexed_rows() - before);
            }
            let gid = manager.grouped_member_of(client(1)).unwrap();
            let rows = manager.group_ribs[&gid].table.iter().count();
            let last = *turns.last().unwrap();
            let longest = *turns.iter().max().unwrap();
            let indexed: usize = turns.iter().sum();
            eprintln!("{context}: {rows} rows, {indexed} indexed, {last} last, {longest} longest");
            let pending = response.try_recv().unwrap().unwrap();
            walk_pending(&mut manager, &mut model, pending);
            model.check(&manager, &context);
            // More than one page may index.
            assert!(rows > 1024 + 512, "{context}: {rows}");
            if (indexed, longest <= 1024) != (rows * usize::from(control), true) {
                again.push((context, rows, turns));
            }
        }
    }
    assert_eq!(again, []);
}

/// Every client returns during the build with the opposite use of control
/// communities; the returns wait for the commit and then join its table.
#[tokio::test]
async fn clients_that_return_with_or_without_control_match_fresh_ones() {
    for (case, (per_client_best, old, new)) in control_cases().enumerate() {
        for control in [true, false] {
            let profile = Profile {
                per_client_best,
                control,
            };
            let mut sent = false;
            let (mut manager, mut model, pending, pages) = reload_with(
                installed_with(1, FEWER_ROWS, profile, old.share()),
                &new,
                |model, _, replied| {
                    if std::mem::replace(&mut sent, true) {
                        return None;
                    }
                    assert!(!replied);
                    model.profile.control = !control;
                    let mut messages = Vec::new();
                    for n in 1..=5 {
                        messages.push(if n <= 2 {
                            model.leave(n)
                        } else {
                            RibUpdate::PeerDown {
                                peer: client(n),
                                session_id: 1,
                            }
                        });
                        messages.extend(model.join(n, 2));
                    }
                    Some(messages)
                },
            )
            .await;
            assert!(sent && pages > 2);
            walk_pending(&mut manager, &mut model, pending);
            model.check(
                &manager,
                &format!("case {case} per_client_best={per_client_best} {control}"),
            );
        }
    }
}

/// A build that ends early retires its index with its rows.
#[test]
fn an_abandoned_build_retires_its_control_index() {
    for per_client_best in [true, false] {
        let profile = Profile {
            per_client_best,
            control: true,
        };
        let (mut manager, _primary, mut model) =
            installed_with(1, 8192, profile, community_chain(OLD));
        model.policy = community_chain(NEW);
        let (command, mut response) = reload_command(&model.peers(), &model.policy);
        manager.accept_authoritative_replacement(command);
        for _ in 0..4 {
            manager.advance_first_group_build();
        }
        for source in 1..=5 {
            manager.handle_update(model.touch(source, 7));
            drain_route_chunks(&mut manager);
        }
        build(&mut manager);
        assert_paced_fallbacks_where(
            &manager.metrics,
            |job| job == "reload_build",
            &[("reload_build", "scan_repair_limit", 1.0)],
        );
        let pending = response.try_recv().unwrap().unwrap();
        walk_pending(&mut manager, &mut model, pending);
        model.check(&manager, &format!("per_client_best={per_client_best}"));
    }
}

type Told = BTreeMap<(std::net::IpAddr, Option<std::net::IpAddr>, Prefix), usize>;

/// Which denials the clients were told of since the last call.
fn told(manager: &mut RibManager, told: &mut Told) {
    assert!(manager.route_event_history.len() < 4096, "history overflow");
    for event in std::mem::take(&mut manager.route_event_history) {
        if event.event_type == RouteEventType::PolicyFiltered {
            let key = (event.target_peer.unwrap(), event.peer, event.prefix);
            *told.entry(key).or_default() += 1;
        }
    }
}

/// Three reloads with input between and during the record pages. Written in
/// small pages or all at once, the records, routes and counters are equal.
/// Without input on a prefix its events are equal too, and input can only
/// take some away.
#[expect(
    clippy::too_many_lines,
    reason = "three reloads with input run the same way in both modes"
)]
#[test]
fn record_pages_match_records_written_at_once() {
    const FEW: u16 = 120;
    let at_most = |tag, pref| denying(tag, |entry| entry.match_local_pref_le = Some(pref));
    let at_least = |tag, pref| denying(tag, |entry| entry.match_local_pref_ge = Some(pref));
    let (mut pending_events, mut held, mut same) = (0, 0, 0);
    for seed in 0..60_u32 {
        let policies = match seed % 4 {
            0 => [at_most(NEW, 250), at_most(THIRD, 150), at_most(NEW, 300)],
            1 => [at_most(NEW, 300), community_chain(THIRD), at_most(NEW, 200)],
            2 => [at_most(NEW, 200), at_least(THIRD, 250), at_most(OLD, 300)],
            _ => [
                at_least(NEW, 300),
                at_most(THIRD, 300),
                community_chain(OLD),
            ],
        };
        let old = if seed % 3 == 0 {
            community_chain(OLD)
        } else {
            at_most(OLD, 200)
        };
        let run = |paged: bool, counts: &mut [usize; 2]| {
            let (mut manager, _primary, mut model) =
                full_pages(|| installed_with(seed, FEW, PER_CLIENT_BEST, old.share()));
            manager.route_event_history.clear();
            let (mut events, mut touched) = (Told::new(), HashSet::new());
            for (round, policy) in (0_u32..).zip(&policies) {
                model.policy = policy.share();
                let (command, mut answer) = reload_command(&model.peers(), policy);
                TEST_PAGE_ROWS.set(if paged { 16 } else { 1024 });
                manager.handle_update(command);
                while manager.held_for_denial_records().is_some() {
                    counts[1] += 1;
                    // The events are also read in between.
                    if counts[1].is_multiple_of(5) && paged {
                        manager.advance_denial_records();
                        told(&mut manager, &mut events);
                    }
                    manager.advance_denial_records();
                }
                if let Some(command) = manager.take_first_group_deferred_intent() {
                    manager.handle_update(command);
                }
                build(&mut manager);
                let mut pending = answer.try_recv().unwrap().unwrap();
                while manager.optional_destination_retirement_active() {
                    manager.advance_optional_destination_retirement();
                }
                full_pages(|| {
                    finish_paced_replacements(&mut manager, pending.split_off(0), policy);
                });
                if !paged {
                    while manager.advance_denial_records() {}
                }
                told(&mut manager, &mut events);
                for n in 0..5 {
                    let event = INPUT[(seed + round + n) as usize % 3];
                    counts[0] += usize::from(manager.denial_records_runnable());
                    let before = model.paths.clone();
                    let salt = seed * 131 + round * 17 + n * 5;
                    for message in model.send(event, salt) {
                        full_pages(|| {
                            manager.handle_update(message);
                            drain_route_chunks(&mut manager);
                        });
                    }
                    for i in 0..FEW {
                        let of = |paths: &BTreeMap<(u16, u8), Route>| -> Vec<_> {
                            let rows = paths.range((i, 0)..=(i, u8::MAX));
                            rows.map(|(key, route)| (*key, Arc::clone(&route.attributes)))
                                .collect()
                        };
                        if of(&before) != of(&model.paths) || u32::from(i) % 97 == salt % 97 {
                            touched.insert(path_key(i));
                        }
                    }
                    told(&mut manager, &mut events);
                    manager.advance_denial_records();
                    told(&mut manager, &mut events);
                    model.read();
                }
            }
            while manager.advance_denial_records() {
                told(&mut manager, &mut events);
            }
            told(&mut manager, &mut events);
            TEST_PAGE_ROWS.set(1024);
            model.read();
            let records: Vec<_> = model
                .peers()
                .iter()
                .map(|&peer| retained_policy_rejection_keys(&manager, peer))
                .collect();
            let counters: Vec<_> = model
                .peers()
                .iter()
                .map(|peer| {
                    let now = manager.export_policy_counters[peer].snapshot();
                    (
                        now.export_policy_routes_permitted,
                        now.export_policy_routes_denied,
                    )
                })
                .collect();
            let wires: Vec<_> = model
                .clients
                .values()
                .map(|(_, wire)| wire.clone())
                .collect();
            assert!(manager.dirty_peers.is_empty());
            model.check(&manager, &format!("seed {seed} paged={paged}"));
            (wires, records, counters, events, touched)
        };
        let mut counts = [0; 2];
        let paged = run(true, &mut counts);
        let whole = run(false, &mut [0; 2]);
        pending_events += counts[0];
        held += counts[1];
        assert_eq!(paged.0, whole.0, "seed {seed}: routes");
        assert_eq!(paged.1, whole.1, "seed {seed}: records");
        assert_eq!(paged.2, whole.2, "seed {seed}: counters");
        assert_eq!(paged.4, whole.4);
        for key in paged.3.keys().chain(whole.3.keys()) {
            let [in_pages, once] =
                [&paged.3, &whole.3].map(|told| told.get(key).copied().unwrap_or(0));
            assert!(in_pages <= once, "seed {seed} {key:?}: {in_pages} > {once}");
            if !paged.4.contains(&key.2) {
                assert_eq!(in_pages, once, "seed {seed} {key:?}");
                same += 1;
            }
        }
    }
    assert!(pending_events > 100 && held > 100 && same > 1000);
}
