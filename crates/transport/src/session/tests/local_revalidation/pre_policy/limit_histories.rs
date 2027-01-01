//! Random input against the prefix limits of one session, with a peer that
//! answers the session's route refresh requests.
//!
//! The reference knows what the peer announces and keeps the Adj-RIB-In that
//! the session's messages build. After every step the counts must be those of
//! that table, `block` admits nothing past a limit, `shutdown` closes exactly
//! when a limit is exceeded, and each row is the peer's latest. Once the peer
//! has answered every request, a route is missing only if policy denies it or
//! a full limit keeps it out, and the requests end.
//!
//! `LIMIT_HISTORY_SEEDS=FIRST..END` selects the seeds.

use std::collections::VecDeque;

use super::*;
use crate::session::MaxPrefixScope;
use crate::session::tests::max_prefix::counter_value;

const SEEDS: u64 = 200;
const STEPS: u32 = 120;
/// More than most limits admit.
const KEYS: u32 = 12;

#[derive(Clone, Copy, Debug)]
enum Step {
    Begin,
    Send(Key),
    End,
}

#[derive(Default)]
struct Peer {
    /// What it announces: a MED that no other announcement has, and the
    /// community that one of the policies denies.
    standing: BTreeMap<Key, (u32, bool)>,
    /// Dropped without a withdrawal; the end of the replay tells.
    ghosts: BTreeSet<Key>,
    answering: [VecDeque<Step>; 2],
    asked: VecDeque<usize>,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a separate fact about the session"
)]
struct Model {
    f: Fixture,
    frames: mpsc::UnboundedReceiver<Bytes>,
    peer: Peer,
    rib: BTreeMap<Key, u32>,
    stale: [BTreeSet<Key>; 2],
    policy: u32,
    enhanced: bool,
    add_path: bool,
    med: u32,
    warned: [bool; 4],
    warnings: [f64; 4],
    /// The last received counts, each with its limit then.
    received: [(usize, Option<u32>); 2],
    /// This step re-evaluated kept routes: refused ones leave before others
    /// enter, so a count can cross its threshold down and up within it.
    replayed: bool,
    closed: bool,
}

const SCOPES: [(MaxPrefixScope, &str); 4] = [
    (MaxPrefixScope::Ipv4, "ipv4_unicast"),
    (MaxPrefixScope::Ipv6, "ipv6_unicast"),
    (MaxPrefixScope::Ipv4Received, "ipv4_unicast_received"),
    (MaxPrefixScope::Ipv6Received, "ipv6_unicast_received"),
];

fn family(key: &Key) -> usize {
    usize::from(matches!(key.0, Prefix::V6(_)))
}

fn distinct<'a>(keys: impl Iterator<Item = &'a Key>, of: usize) -> usize {
    keys.filter(|key| family(key) == of)
        .map(|key| key.0)
        .collect::<BTreeSet<_>>()
        .len()
}

fn denied_prefixes() -> Vec<Prefix> {
    (0..KEYS)
        .step_by(3)
        .flat_map(|index| [model_prefix(0, index), model_prefix(1, index)])
        .collect()
}

/// Policy 0 permits all, 1 denies the community, 2 every third prefix.
fn permits(policy: u32, key: &Key, tagged: bool) -> bool {
    match policy {
        0 => true,
        1 => !tagged,
        _ => !denied_prefixes().contains(&key.0),
    }
}

fn chain(policy: u32) -> PolicyChain {
    let deny = |prefix, match_community| PolicyStatement {
        prefix,
        match_community,
        match_rpki_validation: None,
        ..deny_invalid_statement(true)
    };
    let community = rustbgpd_policy::CommunityMatch::Standard { value: DENY };
    import_chain(match policy {
        0 => vec![],
        1 => vec![deny(None, vec![community])],
        _ => denied_prefixes()
            .into_iter()
            .map(|prefix| deny(Some(prefix), vec![]))
            .collect(),
    })
}

fn bounds(config: &TransportConfig) -> [Option<u32>; 4] {
    [
        config.max_prefixes_ipv4,
        config.max_prefixes_ipv6,
        config.max_prefixes_received_ipv4,
        config.max_prefixes_received_ipv6,
    ]
}

fn full(used: usize, limit: Option<u32>) -> bool {
    limit.is_some_and(|limit| used >= limit as usize)
}

impl Model {
    fn new(f: Fixture, enhanced: bool, add_path: bool) -> Self {
        let mut model = Self {
            f,
            frames: mpsc::unbounded_channel().1,
            peer: Peer::default(),
            rib: BTreeMap::new(),
            stale: Default::default(),
            policy: 0,
            enhanced,
            add_path,
            med: 0,
            warned: [false; 4],
            warnings: [0.0; 4],
            received: [(0, None); 2],
            replayed: false,
            closed: false,
        };
        negotiate(&mut model.f.session, enhanced, add_path);
        model.attach_writer();
        model
    }

    /// Distinct prefixes in the Adj-RIB-In, and that the peer has sent.
    fn usage(&self) -> [usize; 4] {
        let sent = || self.peer.standing.keys().chain(&self.peer.ghosts);
        [
            distinct(self.rib.keys(), 0),
            distinct(self.rib.keys(), 1),
            distinct(sent(), 0),
            distinct(sent(), 1),
        ]
    }

    /// Take the writer's place: nobody else reads the session's frames.
    fn attach_writer(&mut self) {
        let (tx, rx) = mpsc::unbounded_channel();
        self.f.session.writer_priority_tx = Some(tx);
        self.f.session.writer_refresh_pending =
            Some(crate::session::writer::RefreshPending::default());
        self.frames = rx;
    }

    /// Write up to `most` queued frames. A request reaches the peer then.
    fn write(&mut self, most: usize) {
        for _ in 0..most {
            let Ok(frame) = self.frames.try_recv() else {
                break;
            };
            if frame.len() == 23
                && let [.., 5, 0, afi, 0, 1] = frame[..]
            {
                let pending = self.f.session.writer_refresh_pending.as_ref().unwrap();
                pending.release((u16::from(afi), 1));
                self.peer.asked.push_back(usize::from(afi == 2));
            }
        }
    }

    /// One UPDATE with `keys`, all of one family.
    async fn announce(&mut self, keys: &[Key], tagged: bool) {
        self.med += 1;
        let mut attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::Med(self.med),
        ];
        if tagged {
            attributes.push(PathAttribute::Communities(vec![DENY]));
        }
        let (mut four, mut six) = (Vec::new(), Vec::new());
        for &(prefix, path_id) in keys {
            match prefix {
                Prefix::V4(prefix) => four.push(Ipv4NlriEntry { path_id, prefix }),
                Prefix::V6(_) => six.push(NlriEntry { path_id, prefix }),
            }
            self.peer.ghosts.remove(&(prefix, path_id));
            let route = (self.med, tagged);
            self.peer.standing.insert((prefix, path_id), route);
        }
        attributes.push(if six.is_empty() {
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2))
        } else {
            v6_reach(six)
        });
        let add_path = self.add_path && !four.is_empty();
        let update = UpdateMessage::build(
            &four,
            &[],
            &attributes,
            true,
            add_path,
            Ipv4UnicastMode::Body,
        );
        self.f.session.process_update(update).await;
    }

    async fn withdraw(&mut self, key: Key) {
        self.peer.standing.remove(&key);
        self.peer.ghosts.remove(&key);
        let update = model_withdraw(key, self.add_path && family(&key) == 0);
        self.f.session.process_update(update).await;
    }

    /// The peer sends the next message of its answer for one family.
    async fn answer(&mut self, of: usize, rng: &mut Rng) {
        if self.peer.answering[of].is_empty() {
            let Some(at) = self.peer.asked.iter().position(|asked| *asked == of) else {
                return;
            };
            self.peer.asked.remove(at);
            let standing = self.peer.standing.keys();
            let mut keys: Vec<Key> = standing.filter(|key| family(key) == of).copied().collect();
            for at in (1..keys.len()).rev() {
                let other = rng.below(u32::try_from(at).unwrap() + 1);
                keys.swap(at, other as usize);
            }
            if self.enhanced
                && rng.below(3) == 0
                && let Some(gone) = keys.pop()
            {
                self.peer.standing.remove(&gone);
                self.peer.ghosts.insert(gone);
            }
            let steps = &mut self.peer.answering[of];
            steps.extend(self.enhanced.then_some(Step::Begin));
            steps.extend(keys.into_iter().map(Step::Send));
            steps.extend(self.enhanced.then_some(Step::End));
        }
        let (afi, safi) = [V4, V6][of];
        match self.peer.answering[of].pop_front() {
            Some(Step::Begin) => {
                self.take();
                self.f.session.begin_refresh_accounting(afi, safi);
                let keys = self.rib.keys().filter(|key| family(key) == of);
                self.stale[of] = keys.copied().collect();
            }
            Some(Step::Send(key)) => {
                // The same route again, if the peer still has it.
                if let Some(&(_, tagged)) = self.peer.standing.get(&key) {
                    self.announce(&[key], tagged).await;
                }
            }
            Some(Step::End) => {
                self.take();
                self.f.session.end_refresh_accounting(afi, safi);
                self.sweep(of);
                self.peer.ghosts.retain(|key| family(key) != of);
            }
            None => {}
        }
    }

    fn sweep(&mut self, of: usize) {
        for key in std::mem::take(&mut self.stale[of]) {
            self.rib.remove(&key);
        }
    }

    /// One turn of the run loop on the routes that the session kept.
    async fn turn(&mut self) {
        let session = &mut self.f.session;
        session.settle_import_replay().await;
        let replayable = session.revalidation_pending();
        self.replayed = replayable;
        if replayable || session.retention_sweeping() {
            session.advance_retention(replayable).await;
        }
    }

    /// Apply what the session told the RIB.
    fn take(&mut self) {
        while let Ok(update) = self.f.rib_rx.try_recv() {
            match update {
                RibUpdate::RoutesReceived {
                    announced,
                    withdrawn,
                    ..
                } => {
                    for key in withdrawn {
                        self.rib.remove(&key);
                        self.stale[family(&key)].remove(&key);
                    }
                    for route in announced {
                        let key = (route.prefix, route.path_id);
                        self.stale[family(&key)].remove(&key);
                        self.rib.insert(key, route.med());
                    }
                }
                RibUpdate::RouteRefreshTimeout { afi, .. } => {
                    self.sweep(usize::from(afi == Afi::Ipv6));
                }
                RibUpdate::PeerDown { .. } => {
                    self.rib.clear();
                    self.stale = Default::default();
                }
                _ => {}
            }
        }
    }

    /// Whether the routes the peer has now exceed a limit. Without `block`
    /// the session withholds none, and a stale route counts until the sweep.
    fn exceeded(&self, rib_before: &BTreeMap<Key, u32>) -> bool {
        let accepted: Vec<Key> = self
            .peer
            .standing
            .iter()
            .filter(|(key, (_, tagged))| permits(self.policy, key, *tagged))
            .map(|(key, _)| *key)
            .chain(
                self.peer
                    .ghosts
                    .iter()
                    .filter(|key| rib_before.contains_key(key))
                    .copied(),
            )
            .collect();
        let usage = self.usage();
        let usage = [
            distinct(accepted.iter(), 0),
            distinct(accepted.iter(), 1),
            usage[2],
            usage[3],
        ];
        usage
            .into_iter()
            .zip(bounds(&self.f.session.config))
            .any(|(usage, limit)| limit.is_some_and(|limit| usage > limit as usize))
    }

    /// Check one step that began with `before` in the Adj-RIB-In.
    fn check(&mut self, before: &BTreeMap<Key, u32>, context: &str) {
        let config = &self.f.session.config;
        let (action, limits) = (config.max_prefix_action, bounds(config));
        let percent = config
            .max_prefix_warning_percent
            .or((action == MaxPrefixAction::Warning).then_some(100));
        self.closed = self.f.session.stop_requested;
        if action == MaxPrefixAction::Shutdown {
            // A timed-out window leaves routes of the peer swept until the
            // answer goes on, so then it holds fewer than the peer has.
            let swept = self.peer.standing.iter().any(|(key, (_, tagged))| {
                permits(self.policy, key, *tagged) && !self.rib.contains_key(key)
            });
            let exceeded = self.exceeded(before);
            assert!(
                self.closed == exceeded || swept && !self.closed,
                "{context}: closed {}, exceeded {exceeded}, {limits:?}",
                self.closed
            );
        }
        self.take();
        if self.closed {
            assert_eq!(action, MaxPrefixAction::Shutdown, "{context}");
            assert!(
                self.rib.is_empty(),
                "{context}: routes stay after the close"
            );
            return;
        }
        for (key, med) in &self.rib {
            let standing = self.peer.standing.get(key).map(|route| route.0);
            assert!(
                standing == Some(*med) || self.peer.ghosts.contains(key),
                "{context}: {key:?} has MED {med}, the peer {standing:?}"
            );
        }
        let usage = self.usage();
        for (at, (scope, label)) in SCOPES.into_iter().enumerate() {
            let (counted, limit) = self.f.session.max_prefix_scope_usage(scope);
            assert_eq!(limit, limits[at], "{context}");
            if at >= 2 && limit.is_some() {
                assert!(counted <= usage[at], "{context}: {label} {counted}");
                // A new limit also counts what was kept before it.
                let (had, old) = self.received[at - 2];
                let most = had.max(limit.unwrap_or(u32::MAX) as usize);
                assert!(
                    action != MaxPrefixAction::Block || old != limit || counted <= most,
                    "{context}: {label} grew to {counted}, limit {limit:?}"
                );
                self.received[at - 2] = (counted, limit);
            } else if at < 2 {
                assert_eq!(counted, usage[at], "{context}: {label} count");
                let most = distinct(before.keys(), at).max(limit.unwrap_or(u32::MAX) as usize);
                assert!(
                    action != MaxPrefixAction::Block || counted <= most,
                    "{context}: {label} grew to {counted}, limit {limit:?}"
                );
            }
            assert!(
                !self.f.session.max_prefix_scope_blocking(scope)
                    || action == MaxPrefixAction::Block && limit.is_some(),
                "{context}: {label} blocks without a limit"
            );
            let crossed = percent.zip(limit).is_some_and(|(percent, limit)| {
                counted * 100 >= limit as usize * usize::from(percent)
            });
            let changed = crossed != self.warned[at];
            if crossed && changed {
                self.warnings[at] += 1.0;
            }
            self.warned[at] = crossed;
            if self.replayed {
                let warned = self.warned_times(at);
                assert!(
                    warned >= self.warnings[at],
                    "{context}: {label} lost a warning"
                );
                self.warnings[at] = warned;
            } else if changed {
                self.check_warnings(at, context);
            }
        }
    }

    fn warned_times(&self, at: usize) -> f64 {
        let metrics = &self.f.session.metrics;
        let peer = &self.f.session.peer_label;
        let name = "bgp_max_prefix_warning_total";
        counter_value(metrics, name, peer, SCOPES[at].1).unwrap_or(0.0)
    }

    fn check_warnings(&self, at: usize, context: &str) {
        let (warned, expected) = (self.warned_times(at), self.warnings[at]);
        assert!(
            (warned - expected).abs() < 0.5,
            "{context}: {} warned {warned} times, not {expected}",
            SCOPES[at].1
        );
    }

    /// The peer answers until nobody asks. Then only policy and full limits
    /// keep a route out.
    async fn finish(&mut self, rng: &mut Rng, context: &str) {
        for round in 0.. {
            assert!(round < 20, "{context}: the requests never end");
            for turn in 0.. {
                if !self.f.session.revalidation_pending() {
                    break;
                }
                assert!(turn < 100, "{context}: the evaluation never ends");
                let before = self.rib.clone();
                self.turn().await;
                self.check(&before, context);
            }
            self.write(usize::MAX);
            if self.peer.asked.is_empty() && self.peer.answering.iter().all(VecDeque::is_empty) {
                break;
            }
            for of in 0..2 {
                loop {
                    let before = self.rib.clone();
                    self.replayed = false;
                    self.answer(of, rng).await;
                    self.check(&before, context);
                    if self.closed {
                        return;
                    }
                    if self.peer.answering[of].is_empty() {
                        break;
                    }
                }
            }
        }
        for at in 0..SCOPES.len() {
            self.check_warnings(at, context);
        }
        let limits = bounds(&self.f.session.config);
        let usage = self.usage();
        let blocks = self.f.session.config.max_prefix_action == MaxPrefixAction::Block;
        // `block` also withholds a path its prefix has no room for. If it is not
        // kept, it waits for the peer, whichever path makes room.
        let session = &self.f.session;
        let paths_wait =
            blocks && self.add_path && session.config.peer.paths_limit_receive_max == 1;
        let store = session.validation_retention.as_ref();
        let loses_paths = store.is_none_or(|store| !store.holds_family(Afi::Ipv4));
        let received = [2, 3].map(|at| self.f.session.max_prefix_scope_usage(SCOPES[at].0).0);
        for (key, &(_, tagged)) in &self.peer.standing {
            let permitted = permits(self.policy, key, tagged);
            let has = self.rib.contains_key(key);
            assert!(permitted || !has, "{context}: {key:?} is denied now");
            if has || !permitted {
                continue;
            }
            let of = family(key);
            if of == 0 && paths_wait && (loses_paths || self.rib.keys().any(|had| had.0 == key.0)) {
                continue;
            }
            assert!(
                blocks && (full(usage[of], limits[of]) || full(received[of], limits[of + 2])),
                "{context}: {key:?} is missing, {usage:?} {received:?} {limits:?}"
            );
            assert!(
                [of, of + 2]
                    .iter()
                    .any(|at| self.f.session.max_prefix_scope_blocking(SCOPES[*at].0)),
                "{context}: {key:?} is withheld and nothing says so"
            );
        }
        for of in 0..2 {
            let (counted, all) = (received[of], usage[of + 2]);
            let Some(limit) = limits[of + 2] else {
                continue;
            };
            assert!(
                counted == all
                    || blocks && counted >= limit as usize
                    || of == 0 && paths_wait && loses_paths,
                "{context}: {counted} of {all} count as received under {limit}"
            );
        }
    }
}

/// Whether a closed session ended it, and how many limits changed.
#[expect(clippy::too_many_lines, reason = "one arm per step of a history")]
async fn history(seed: u64) -> [u32; 3] {
    let mut rng = Rng(seed);
    let action = [
        MaxPrefixAction::Block,
        MaxPrefixAction::Warning,
        MaxPrefixAction::Block,
        MaxPrefixAction::Shutdown,
    ][usize::try_from(seed % 4).unwrap()];
    let (enhanced, add_path) = (rng.below(2) == 0, rng.below(3) == 0);
    let (retain, received) = (rng.below(3) == 0, rng.below(2) == 0);
    // Under `shutdown` the second path of a prefix would end most histories.
    let one_path = add_path && action != MaxPrefixAction::Shutdown && rng.below(2) == 0;
    let accepted_limit = |rng: &mut Rng| (rng.below(4) != 0).then(|| 2 + rng.below(8));
    let received_limit = |rng: &mut Rng| Some(5 + rng.below(8));
    let (v4, v6) = (accepted_limit(&mut rng), accepted_limit(&mut rng));
    let (r4, r6) = (received_limit(&mut rng), received_limit(&mut rng));
    let f = fixture_with(vrps(vec![]), chain(0), |config| {
        config.local_revalidation = false;
        config.retain_pre_policy = retain;
        config.peer.families = vec![V4, V6];
        config.max_prefix_action = action;
        config.peer.paths_limit_receive_max = u16::from(one_path);
        config.max_prefixes_ipv4 = v4;
        config.max_prefixes_ipv6 = v6;
        if received {
            config.max_prefixes_received_ipv4 = r4;
            config.max_prefixes_received_ipv6 = r6;
        }
    })
    .await;
    let mut m = Model::new(f, enhanced, add_path);
    let mut reached = [0; 3];
    for step in 0..STEPS {
        let of = usize::from(rng.below(3) == 0);
        let key = |rng: &mut Rng| {
            let multipath = add_path && of == 0;
            let path_id = if multipath { 1 + rng.below(2) } else { 0 };
            (model_prefix(of, rng.below(KEYS)), path_id)
        };
        let op = rng.below(100);
        let context = format!(
            "seed {seed} {action:?} enhanced {enhanced} paths {add_path} retain {retain} step {step} op {op}"
        );
        let before = m.rib.clone();
        m.replayed = false;
        match op {
            0..=29 => {
                let count = 1 + rng.below(4);
                let keys: BTreeSet<Key> = (0..count).map(|_| key(&mut rng)).collect();
                let keys: Vec<Key> = keys.into_iter().collect();
                m.announce(&keys, rng.below(3) == 0).await;
            }
            30..=47 => m.withdraw(key(&mut rng)).await,
            48..=53 => m.write(1),
            // The run loop replays kept routes between messages.
            54..=57 => m.turn().await,
            58..=79 => m.answer(of, &mut rng).await,
            80..=87 => {
                let accepted = accepted_limit(&mut rng);
                let all = received_limit(&mut rng);
                let percent = [None, Some(50), Some(80)][rng.below(3) as usize];
                let which = rng.below(4);
                set_limits(&mut m.f.session, |config| match which {
                    0 => config.max_prefixes_ipv4 = accepted,
                    1 => config.max_prefixes_ipv6 = accepted,
                    2 if received => {
                        config.max_prefixes_received_ipv4 = all;
                        config.max_prefixes_received_ipv6 = all;
                    }
                    _ => config.max_prefix_warning_percent = percent,
                })
                .await;
                reached[0] += 1;
            }
            88..=90 if action != MaxPrefixAction::Shutdown => {
                set_limits(&mut m.f.session, |config| {
                    config.max_prefix_action = match config.max_prefix_action {
                        MaxPrefixAction::Block => MaxPrefixAction::Warning,
                        _ => MaxPrefixAction::Block,
                    };
                })
                .await;
            }
            91..=94 if action != MaxPrefixAction::Shutdown => {
                m.policy = rng.below(3);
                m.f.session.install_import_policy(Some(chain(m.policy)));
                for family in [V4, V6] {
                    if !m.f.session.replay_retained_family(family) {
                        m.f.session.send_route_refresh(family.0, family.1).unwrap();
                    }
                }
            }
            95 | 96 => {
                m.f.session.elapse_refresh_windows_for_test();
                m.f.session.expire_refresh_accounting_windows().unwrap();
            }
            97 => {
                let stop = Event::ManualStop { reason: None };
                m.f.session.drive_fsm(stop).await;
                m.take();
                assert!(m.rib.is_empty(), "{context}: routes stay after the stop");
                let again = std::mem::take(&mut m.peer).standing;
                m.warned = [false; 4];
                negotiate(&mut m.f.session, enhanced, add_path);
                enter_test_fsm_established(&mut m.f.session);
                m.attach_writer();
                reached[1] += 1;
                for (key, (_, tagged)) in again {
                    let before = m.rib.clone();
                    m.announce(&[key], tagged).await;
                    m.check(&before, &context);
                    if m.closed {
                        break;
                    }
                }
            }
            _ => {}
        }
        if !m.closed {
            m.check(&before, &context);
        }
        if !m.closed && rng.below(30) == 0 {
            m.finish(&mut rng, &context).await;
        }
        if m.closed {
            reached[2] += 1;
            return reached;
        }
    }
    m.finish(&mut rng, &format!("seed {seed} {action:?} end"))
        .await;
    reached
}

/// `block` withholds a route and keeps it. Once the action is `warning` the
/// session owes it an evaluation, and an UPDATE past the received-prefix limit
/// drops it before that. The documentation says that the peer is asked then.
#[tokio::test]
async fn a_kept_route_dropped_before_its_evaluation_is_asked_for() {
    let f = fixture_with(vrps(vec![]), chain(0), |config| {
        config.local_revalidation = false;
        config.retain_pre_policy = true;
        config.peer.families = vec![V4, V6];
        config.max_prefix_action = MaxPrefixAction::Block;
        config.max_prefixes_ipv4 = Some(1);
        config.max_prefixes_received_ipv4 = Some(3);
    })
    .await;
    let mut m = Model::new(f, true, false);
    let key = |index| (model_prefix(0, index), 0);
    m.announce(&[key(0)], false).await;
    m.announce(&[key(1)], false).await;
    set_limits(&mut m.f.session, |config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
    })
    .await;
    assert!(m.f.session.revalidation_pending());
    m.announce(&[key(2), key(3)], false).await;
    while m.f.session.revalidation_pending() {
        m.turn().await;
    }
    m.write(usize::MAX);
    m.take();
    assert!(
        m.rib.contains_key(&key(1)) || !m.peer.asked.is_empty(),
        "the route is missing and nobody asks for it: {:?}",
        m.rib
    );
}

/// `block` withholds a second path of a prefix. `warning` lets it in, so the
/// peer is asked for it unless it is kept.
#[tokio::test]
async fn a_path_withheld_but_not_kept_is_asked_for_when_the_path_limit_rises() {
    use MaxPrefixAction::{Shutdown, Warning};
    for retain in [false, true] {
        for received in [None, Some(5)] {
            for (paths, action) in [(1, Warning), (2, Warning), (1, Shutdown), (2, Shutdown)] {
                let context = format!("{retain} {received:?} {paths} {action:?}");
                let f = fixture_with(vrps(vec![]), chain(0), |config| {
                    config.local_revalidation = false;
                    config.retain_pre_policy = retain;
                    config.peer.families = vec![V4, V6];
                    config.peer.paths_limit_receive_max = 1;
                    config.max_prefix_action = MaxPrefixAction::Block;
                    config.max_prefixes_received_ipv4 = received;
                })
                .await;
                let mut m = Model::new(f, true, true);
                for path_id in 1..=paths {
                    m.announce(&[(model_prefix(0, 0), path_id)], false).await;
                }
                let kept = retain && received.is_none();
                set_limits(&mut m.f.session, |config| config.max_prefix_action = action).await;
                m.write(usize::MAX);
                m.take();
                let asks = paths == 2 && action == Warning && !kept;
                assert_eq!(m.peer.asked, vec![0; usize::from(asks)], "{context}");
                if action == Warning {
                    m.finish(&mut Rng(1), &context).await;
                    assert_eq!(m.rib.len(), m.peer.standing.len(), "{context}");
                }
            }
        }
    }
}

#[tokio::test]
async fn limits_admit_what_they_say_after_any_input() {
    let seeds = std::env::var("LIMIT_HISTORY_SEEDS").map_or(0..SEEDS, |range| {
        let (first, end) = range.split_once("..").expect("FIRST..END");
        first.parse().unwrap()..end.parse().unwrap()
    });
    let count = seeds.end - seeds.start;
    let mut reached = [0; 3];
    let mut failed = Vec::new();
    for seed in seeds {
        // A failed history prints its own context.
        match tokio::spawn(history(seed)).await {
            Ok(one) => {
                for (all, one) in reached.iter_mut().zip(one) {
                    *all += one;
                }
            }
            Err(_) => failed.push(seed),
        }
    }
    eprintln!(
        "{count} histories, {} failed; limit changes, resets, closes: {reached:?}",
        failed.len()
    );
    assert!(failed.is_empty(), "seeds {failed:?}");
    assert!(
        count < SEEDS || reached.iter().all(|count| *count > 20),
        "{reached:?}"
    );
}
