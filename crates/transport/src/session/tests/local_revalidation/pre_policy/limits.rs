//! Kept input together with prefix limits. Import policy runs over it in an
//! order of our own, so for a while old and new results are accepted together.

use rustbgpd_fsm::SessionState;

use super::replay::{deny, owed};
use super::*;
use crate::PeerCommandError;
use crate::handle::{ImportLimits, ImportPolicyInstall};
use crate::session::MaxPrefixScope;

const ONE: [u8; 4] = VALID;
const TWO: [u8; 4] = INVALID;
const THREE: [u8; 4] = OTHER;
/// Origin AS of the VRPs from `covering`.
const HOLDER: u32 = 65099;

fn v4(addr: [u8; 4]) -> Prefix {
    Prefix::V4(prefix(addr))
}

/// VRPs that make `routes` Invalid from any origin but [`HOLDER`].
fn covering(routes: &[[u8; 4]]) -> Vec<VrpEntry> {
    routes.iter().map(|&route| vrp(route, HOLDER)).collect()
}

/// A peer that cannot be asked to send anything again.
fn without_refresh(session: &mut PeerSession) {
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    install_test_negotiated_session(session, negotiated);
}

/// Such a peer, with an accepted IPv4 limit.
async fn limited(action: MaxPrefixAction, limit: u32, chain: PolicyChain) -> Fixture {
    let mut f = fixture_with(vrps(vec![]), chain, |config| {
        config.local_revalidation = false;
        config.retain_pre_policy = true;
        config.max_prefix_action = action;
        config.max_prefixes_ipv4 = Some(limit);
    })
    .await;
    without_refresh(&mut f.session);
    f
}

impl Fixture {
    async fn install_with(
        &mut self,
        chain: PolicyChain,
        limits: ImportLimits,
    ) -> Result<(), PeerCommandError> {
        let (reply, answer) = oneshot::channel();
        let _ = self
            .session
            .handle_command(PeerCommand::UpdateImportPolicy {
                policy: Some(Box::new(chain)),
                limits: Some(Box::new(limits)),
                install: ImportPolicyInstall::Change,
                reply,
            })
            .await;
        answer.await.unwrap()
    }

    /// Install a chain and an IPv4 limit in one change.
    async fn install_limit(&mut self, chain: PolicyChain, limit: u32) {
        let mut limits = ImportLimits::from(&self.session.config);
        limits.max_prefixes_ipv4 = Some(limit);
        self.install_with(chain, limits).await.unwrap();
    }

    /// Have both families replayed, and run it all.
    async fn finish(&mut self) {
        self.replay(V4).await.unwrap();
        self.replay(V6).await.unwrap();
        self.drain().await;
    }

    fn survives(&self, accepted: usize, why: &str) {
        assert_eq!(self.session.fsm.state(), SessionState::Established, "{why}");
        assert_eq!(self.session.known_unicast_v4, accepted, "{why}");
        assert!(
            self.session.import_hold.is_none() && self.session.import_excess.is_none(),
            "{why}: the limits apply as configured again"
        );
    }
}

/// The new chain swaps which of two kept routes is accepted, and the one it
/// newly accepts comes first.
async fn swap(action: MaxPrefixAction) -> Fixture {
    let mut f = limited(action, 1, deny(&[v4(ONE)])).await;
    f.announce(ONE).await;
    f.session
        .process_update(announce_from(TWO, vec![65002, 65003]))
        .await;
    assert_eq!(f.rib_routes().0, vec![v4(TWO)]);
    f.install(deny(&[v4(TWO)])).await.unwrap();
    f.finish().await;
    f
}

#[tokio::test]
async fn a_swap_at_a_blocking_limit_keeps_the_newly_accepted_route() {
    let mut f = swap(MaxPrefixAction::Block).await;
    assert_eq!(f.rib_routes(), (vec![v4(ONE)], vec![v4(TWO)]));
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
}

#[tokio::test]
async fn a_swap_at_a_shutdown_limit_keeps_the_session() {
    let mut f = swap(MaxPrefixAction::Shutdown).await;
    f.survives(1, "the new policy accepts one route");
    f.announce(THREE).await;
    assert_eq!(
        f.session.fsm.state(),
        SessionState::Idle,
        "one more is over the limit"
    );
}

/// A route that turns Invalid is withdrawn from a peer without Route Refresh,
/// also while a limit withholds another route at either stage.
#[tokio::test]
async fn a_withheld_route_does_not_stop_local_revalidation() {
    for (received, retain) in [(false, false), (false, true), (true, false), (true, true)] {
        let why = format!("received {received} retain_pre_policy {retain}");
        let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
            config.retain_pre_policy = retain;
            config.max_prefix_action = MaxPrefixAction::Block;
            if received {
                config.max_prefixes_received_ipv4 = Some(1);
            } else {
                config.max_prefixes_ipv4 = Some(1);
            }
        })
        .await;
        without_refresh(&mut f.session);
        f.announce(ONE).await;
        f.announce(TWO).await;
        assert_eq!(f.rib_routes().0, vec![v4(ONE)], "{why}");
        f.validation.send_replace(vrps(covering(&[ONE])));
        let delta = ValidationDelta::Rpki(Some(Arc::from(covering(&[ONE]))));
        let answer = f.session.revalidate_import(&delta);
        assert!(
            matches!(answer, ImportRevalidation::Local { .. }),
            "{why}: {answer:?}"
        );
        f.drain().await;
        let (announced, withdrawn) = f.rib_routes();
        assert_eq!(withdrawn, vec![v4(ONE)], "{why}");
        // Only a kept route can take the room. The peer has to send any other
        // again.
        let takes_room = if retain && !received {
            vec![v4(TWO)]
        } else {
            vec![]
        };
        assert_eq!(announced, takes_room, "{why}");
    }
}

#[tokio::test]
async fn a_withheld_route_takes_the_room_a_refused_one_leaves() {
    let mut f = limited(MaxPrefixAction::Block, 2, deny_invalid(true)).await;
    f.validation.send_replace(vrps(covering(&[TWO])));
    f.session
        .process_update(announce_from(TWO, vec![65002, HOLDER]))
        .await;
    f.announce(THREE).await;
    f.announce(ONE).await;
    assert_eq!(f.rib_routes().0, vec![v4(TWO), v4(THREE)]);
    assert_eq!(f.retained(ONE), Some(false), "kept, not accepted");
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    assert!(f.session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert!(!f.session.revalidation_pending(), "no room, no work");

    f.announce(TWO).await;
    f.drain().await;
    assert_eq!(f.rib_routes(), (vec![v4(ONE)], vec![v4(TWO)]));
    assert!(!f.session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    f.assert_wire_silent().await;
}

/// Two kept routes, and a policy that permits both. The limit withholds one,
/// which the next change can still count on.
#[tokio::test]
async fn a_replay_that_withholds_a_route_leaves_the_policy_changeable() {
    let refused = [v4(ONE), v4(TWO)];
    let mut f = limited(MaxPrefixAction::Block, 1, deny(&refused)).await;
    f.announce(ONE).await;
    f.announce(TWO).await;
    f.install(deny(&[])).await.unwrap();
    f.finish().await;
    assert_eq!(f.rib_routes(), (vec![v4(ONE)], vec![]));
    assert_eq!(f.retained(TWO), Some(false));
    assert!(f.session.import_replay_available());
    assert!(!owed(&f.session));
}

/// At the received stage a route is withheld for good, but the kept ones, all
/// accepted routes among them, still follow a policy change.
#[tokio::test]
async fn a_route_withheld_as_received_leaves_the_policy_changeable() {
    let mut f = limited(MaxPrefixAction::Block, 5, deny(&[v4(TWO)])).await;
    set_limits(&mut f.session, |config| {
        config.max_prefixes_received_ipv4 = Some(2);
    })
    .await;
    f.announce(ONE).await;
    f.announce(TWO).await;
    f.install(deny(&[v4(ONE)])).await.unwrap();
    // Between a change and its replay.
    f.announce(THREE).await;
    assert_eq!(
        coverage(&f.session, Afi::Ipv4),
        Coverage::Partial(PrePolicyGap::LimitWithheld)
    );
    assert!(f.session.import_replay_available());
    f.rib_routes();
    f.finish().await;
    assert_eq!(f.rib_routes(), (vec![v4(TWO)], vec![v4(ONE)]));
    assert!(!owed(&f.session));
    // The replay does not hide what is missing.
    assert_eq!(
        coverage(&f.session, Afi::Ipv4),
        Coverage::Partial(PrePolicyGap::LimitWithheld)
    );
    assert_eq!(f.retained(THREE), None);
    assert!(
        f.session
            .max_prefix_scope_blocking(MaxPrefixScope::Ipv4Received)
    );
}

/// The lower limit comes with a policy that still accepts too much. Validation
/// data that ends that arrives before the session is told of it, and after the
/// last kept route had its result.
#[tokio::test]
async fn data_that_changes_as_a_replay_ends_still_counts() {
    let mut f = limited(MaxPrefixAction::Shutdown, 2, deny(&[])).await;
    f.announce(ONE).await;
    f.announce(TWO).await;
    f.install_limit(deny_invalid(true), 1).await;
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    while f.session.revalidation_pending() {
        f.session.advance_retention(true).await;
    }
    assert_eq!(f.session.known_unicast_v4, 2);
    f.validation.send_replace(vrps(covering(&[TWO])));
    f.drain().await;
    f.survives(1, "the new data refuses the other route");
}

/// A route that flaps at a full limit costs one evaluation of a withheld
/// route, however many wait.
#[tokio::test]
async fn a_flap_at_a_full_limit_evaluates_one_withheld_route() {
    let mut f = limited(MaxPrefixAction::Block, 1, deny_invalid(true)).await;
    let routes: Vec<_> = (0..50).map(|last| [10, 1, last, 0]).collect();
    for &route in &routes {
        f.announce(route).await;
    }
    f.rib_routes();
    let evaluated = |f: &Fixture| {
        let counters = &f.session.config.neighbor_counters;
        counters.import_policy_routes_permitted() + counters.import_policy_routes_denied()
    };
    for accepted in 0..3 {
        let before = evaluated(&f);
        f.session
            .process_update(ipv4_withdraw(prefix(routes[accepted]), 0, false))
            .await;
        f.drain().await;
        assert_eq!(evaluated(&f) - before, 1);
        assert_eq!(f.rib_routes().0, vec![v4(routes[accepted + 1])]);
    }
}

/// The policy and a lower limit arrive together. Before the replay starts, and
/// between its families, the peer announces a route the new policy accepts.
#[tokio::test]
async fn an_announcement_during_a_replay_keeps_the_session() {
    for started in [false, true] {
        let mut f = limited(MaxPrefixAction::Shutdown, 2, deny(&[])).await;
        f.announce(ONE).await;
        f.install_limit(deny(&[v4(ONE)]), 1).await;
        if started {
            f.replay(V6).await.unwrap();
            f.drain().await;
        }
        f.announce(TWO).await;
        f.finish().await;
        f.survives(1, "the new policy accepts one route");
    }
}

/// Validation data is in use before the session is told to look again.
#[tokio::test]
async fn an_announcement_ahead_of_a_validation_change_keeps_the_session() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.retain_pre_policy = true;
        config.max_prefixes = Some(1);
    })
    .await;
    without_refresh(&mut f.session);
    f.announce(ONE).await;
    f.validation.send_replace(vrps(covering(&[ONE])));
    f.session
        .process_update(ipv6_announce(v6_prefix(1), 0))
        .await;
    let delta = ValidationDelta::Rpki(Some(Arc::from(covering(&[ONE]))));
    f.session.revalidate_import(&delta);
    f.drain().await;
    f.survives(0, "the IPv4 route is Invalid now");
    assert_eq!(f.session.known_unicast_v6, 1);
}

/// The peer starts a refresh while the replay runs, and sends a new route
/// first. A route the new policy refuses leaves at once, and stays kept until
/// the refresh shows whether the peer still announces it.
#[tokio::test]
async fn a_refresh_during_a_replay_keeps_the_session() {
    for refused in [false, true] {
        let mut f = limited(MaxPrefixAction::Shutdown, 1, deny(&[])).await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        let denied = if refused { ONE } else { THREE };
        f.install(deny(&[v4(denied)])).await.unwrap();
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.announce(TWO).await;
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        assert_eq!(f.session.known_unicast_v4, if refused { 1 } else { 2 });
        assert_eq!(f.retained(ONE), Some(!refused));
        let store = f.session.validation_retention.as_ref().unwrap();
        assert!(store.awaits_refresh(&(v4(ONE), 0)));
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.finish_sweep().await;
        f.drain().await;
        f.survives(1, "the peer no longer announces the first route");
        assert_eq!(f.retained(ONE), None);
    }
}

/// Only the newer policy accepts the first route, and the older one returns.
#[tokio::test]
async fn a_policy_that_returns_during_its_replay_keeps_the_session() {
    let old = || deny(&[v4(ONE), v4(TWO)]);
    let mut f = limited(MaxPrefixAction::Shutdown, 1, old()).await;
    f.announce(TWO).await;
    f.install(deny(&[v4(TWO)])).await.unwrap();
    f.announce(ONE).await;
    f.install(old()).await.unwrap();
    f.announce(THREE).await;
    f.finish().await;
    f.survives(1, "the older policy refuses the first two");
}

/// As above, with a limit that goes down and up again with the policy.
#[tokio::test]
async fn a_limit_that_returns_during_a_replay_keeps_the_session() {
    let old = || deny(&[v4(ONE)]);
    let mut f = limited(MaxPrefixAction::Shutdown, 2, old()).await;
    f.announce(TWO).await;
    f.install_limit(deny(&[]), 1).await;
    f.announce(ONE).await;
    f.install_limit(old(), 2).await;
    f.announce(THREE).await;
    f.finish().await;
    f.survives(2, "two routes and a limit of two");
}

/// More routes than old and new results explain close the session at once.
/// One the new policy leaves over the limit closes it when the replay ends.
#[tokio::test]
async fn a_replay_does_not_hide_a_route_leak() {
    for at_once in [false, true] {
        let mut f = limited(MaxPrefixAction::Shutdown, 1, deny(&[v4([10, 9, 9, 0])])).await;
        f.announce(ONE).await;
        f.install(deny(&[])).await.unwrap();
        f.announce(TWO).await;
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        if at_once {
            f.announce(THREE).await;
        } else {
            f.finish().await;
        }
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{at_once}");
    }
}

/// Changes that keep coming raise what a replay may hold, never how long.
#[tokio::test]
async fn later_changes_do_not_extend_the_allowance() {
    let mut f = limited(MaxPrefixAction::Shutdown, 1, deny(&[])).await;
    f.announce(ONE).await;
    f.install(deny(&[v4(THREE)])).await.unwrap();
    let deadline = |f: &Fixture| f.session.import_hold.as_ref().unwrap().deadline;
    let first = deadline(&f);
    f.announce(TWO).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    f.install(deny(&[])).await.unwrap();
    assert_eq!(deadline(&f), first);
    f.announce(THREE).await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    // What the run loop does at the deadline, with the replay still owed.
    f.session.end_import_hold(false).await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// A random import policy. Local preference shows which policy, and which
/// validation outcome, a route in the RIB went through.
#[derive(Clone, Copy, Debug)]
struct Rules {
    /// One bit per model prefix.
    denied: u32,
    rpki: bool,
    aspa: bool,
    prefer_valid: bool,
    preference: u32,
}

const VALID_BONUS: u32 = 1_000_000;

impl Rules {
    fn draw(rng: &mut Rng, preference: u32) -> Self {
        Self {
            denied: rng.below(1 << 16) & rng.below(1 << 16),
            rpki: rng.below(3) != 0,
            aspa: rng.below(3) == 0,
            prefer_valid: rng.below(3) == 0,
            preference,
        }
    }

    fn chain(self) -> PolicyChain {
        let denied = (0..2 * PREFIXES)
            .filter(|bit| self.denied & (1 << bit) != 0)
            .map(|bit| PolicyStatement {
                prefix: Some(model_prefix((bit / PREFIXES) as usize, bit % PREFIXES)),
                match_rpki_validation: None,
                ..deny_invalid_statement(true)
            });
        let permit = |preference| PolicyStatement {
            action: PolicyAction::Permit,
            match_rpki_validation: None,
            modifications: RouteModifications {
                set_local_pref: Some(preference),
                ..RouteModifications::default()
            },
            ..deny_invalid_statement(true)
        };
        let valid = PolicyStatement {
            match_rpki_validation: Some(rustbgpd_wire::RpkiValidation::Valid),
            ..permit(self.preference + VALID_BONUS)
        };
        let validation = [
            self.rpki.then(|| deny_invalid_statement(true)),
            self.aspa.then(|| deny_invalid_statement(false)),
            self.prefer_valid.then_some(valid),
        ];
        import_chain(
            denied
                .chain(validation.into_iter().flatten())
                .chain([permit(self.preference)])
                .collect(),
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct Sent {
    med: u32,
    origin: u32,
}

fn sent_as_path(origin: u32) -> AsPath {
    AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65002, origin])],
    }
}

fn family_of(key: &Key) -> usize {
    usize::from(matches!(key.0, Prefix::V6(_)))
}

fn sent_message((prefix, path_id): Key, sent: Sent, add_path: bool) -> UpdateMessage {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(sent_as_path(sent.origin)),
        PathAttribute::Med(sent.med),
    ];
    let mut body = Vec::new();
    match prefix {
        Prefix::V4(prefix) => {
            attributes.push(PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)));
            body.push(Ipv4NlriEntry { path_id, prefix });
        }
        Prefix::V6(_) => attributes.push(v6_reach(vec![NlriEntry { path_id, prefix }])),
    }
    UpdateMessage::build(
        &body,
        &[],
        &attributes,
        true,
        add_path && matches!(prefix, Prefix::V4(_)),
        Ipv4UnicastMode::Body,
    )
}

fn random_vrps(rng: &mut Rng) -> Vec<VrpEntry> {
    let mut entries = Vec::new();
    for bit in 0..2 * PREFIXES {
        if rng.below(3) != 0 {
            continue;
        }
        // Some cover several of the prefixes.
        let wide = rng.below(4) == 0;
        let (prefix, prefix_len, max_len) =
            match model_prefix((bit / PREFIXES) as usize, bit % PREFIXES) {
                Prefix::V4(p) => {
                    let len = if wide { 8 } else { p.len };
                    (IpAddr::V4(Ipv4Prefix::new(p.addr, len).addr), len, p.len)
                }
                Prefix::V6(p) => {
                    let len = if wide { 32 } else { p.len };
                    let covering = rustbgpd_wire::Ipv6Prefix::new(p.addr, len);
                    (IpAddr::V6(covering.addr), len, p.len)
                }
            };
        entries.push(VrpEntry {
            prefix,
            prefix_len,
            max_len,
            origin_asn: 65010 + rng.below(2),
        });
    }
    entries.sort();
    entries.dedup();
    entries
}

/// Unique prefixes of each family.
fn unique<'a>(keys: impl IntoIterator<Item = &'a Key>) -> [usize; 2] {
    let mut prefixes = [BTreeSet::new(), BTreeSet::new()];
    for key in keys {
        prefixes[family_of(key)].insert(key.0);
    }
    prefixes.map(|family| family.len())
}

/// Path IDs of the prefix that has the most.
fn most_paths<'a>(keys: impl IntoIterator<Item = &'a Key>) -> usize {
    let mut paths: HashMap<Prefix, usize> = HashMap::new();
    for key in keys {
        *paths.entry(key.0).or_default() += 1;
    }
    paths.into_values().max().unwrap_or(0)
}

/// The peer, the RIB and the peer manager around one session.
struct World {
    f: Fixture,
    rng: Rng,
    add_path: bool,
    /// The peer supports (enhanced) route refresh.
    refresh: bool,
    rules: Rules,
    table: Vec<VrpEntry>,
    /// What the peer announces.
    sent: BTreeMap<Key, Sent>,
    /// The Adj-RIB-In: MED and local preference.
    rib: BTreeMap<Key, (u32, u32)>,
    stale: [Option<BTreeSet<Key>>; 2],
    /// A refresh the peer was asked for, and what it still sends for one.
    asked: [bool; 2],
    sending: [Option<Vec<Key>>; 2],
    blocking: [bool; 2],
    /// Replays, without Route Refresh, of a family that lacked routes withheld
    /// as received since the change.
    replayed_short: u32,
}

impl World {
    async fn new(seed: u64, configure: impl FnOnce(&mut TransportConfig)) -> Self {
        let mut rng = Rng(seed + 1);
        // The rest of the seed picks the limits.
        let (add_path, refresh) = (seed % 2 == 1, seed / 24 % 3 == 1);
        let rules = Rules::draw(&mut rng, 1);
        let table = random_vrps(&mut rng);
        let mut f = fixture_with(vrps(table.clone()), rules.chain(), |config| {
            config.retain_pre_policy = true;
            config.peer.families = vec![V4, V6];
            config.peer.paths_limit_receive_max = 4;
            configure(config);
        })
        .await;
        negotiate(&mut f.session, true, add_path);
        if !refresh {
            let mut negotiated = f.session.negotiated.as_deref().unwrap().clone();
            negotiated.peer_route_refresh = false;
            negotiated.peer_enhanced_route_refresh = false;
            install_test_negotiated_session(&mut f.session, negotiated);
        }
        // Nobody reads requests: `asked` stands in for them.
        f.session.writer_priority_tx = None;
        Self {
            f,
            rng,
            add_path,
            refresh,
            rules,
            table,
            sent: BTreeMap::new(),
            rib: BTreeMap::new(),
            stale: [None, None],
            asked: [false; 2],
            sending: [None, None],
            blocking: [false; 2],
            replayed_short: 0,
        }
    }

    fn up(&self) -> bool {
        self.f.session.fsm.state() == SessionState::Established
    }

    /// Whether a new session accepts the route, and with what preference.
    fn verdict(&self, key: &Key) -> Option<(u32, u32)> {
        let sent = self.sent.get(key)?;
        let family = family_of(key);
        let index = (0..PREFIXES)
            .find(|&index| model_prefix(family, index) == key.0)
            .unwrap();
        let tables = self.f.validation.borrow();
        let rpki = tables.validate_rpki(&key.0, Some(sent.origin));
        let aspa = tables
            .validate_aspa_detailed(
                Some(&sent_as_path(sent.origin)),
                [V4, V6][family],
                self.f.session.aspa_validation_context(),
            )
            .state;
        let bit = index + PREFIXES * u32::try_from(family).unwrap();
        if self.rules.denied & (1 << bit) != 0
            || self.rules.rpki && rpki == rustbgpd_wire::RpkiValidation::Invalid
            || self.rules.aspa && aspa == rustbgpd_wire::AspaValidation::Invalid
        {
            return None;
        }
        let bonus = self.rules.prefer_valid && rpki == rustbgpd_wire::RpkiValidation::Valid;
        let preference = self.rules.preference + if bonus { VALID_BONUS } else { 0 };
        Some((sent.med, preference))
    }

    /// Whether accepting exactly `keys` is over a limit.
    fn over(&self, keys: &BTreeSet<Key>) -> bool {
        let config = &self.f.session.config;
        let exceeds = |count: usize, bound: Option<u32>| bound.is_some_and(|b| count > b as usize);
        let count = unique(keys);
        exceeds(count[0], config.max_prefixes_ipv4)
            || exceeds(count[1], config.max_prefixes_ipv6)
            || exceeds(count[0] + count[1], config.max_prefixes)
            || most_paths(keys) > usize::from(config.peer.paths_limit_receive_max)
    }

    /// Whether everything the peer announces is over a received-stage limit.
    fn received_over(&self) -> bool {
        let config = &self.f.session.config;
        let count = unique(self.sent.keys());
        let bounds = [
            config.max_prefixes_received_ipv4,
            config.max_prefixes_received_ipv6,
        ];
        let tracked = bounds[0].is_some();
        count
            .iter()
            .zip(bounds)
            .any(|(&count, bound)| bound.is_some_and(|b| count > b as usize))
            || tracked
                && most_paths(self.sent.keys()) > usize::from(config.peer.paths_limit_receive_max)
    }

    fn kept(&self) -> BTreeSet<Key> {
        let Some(store) = self.f.session.validation_retention.as_ref() else {
            return BTreeSet::new();
        };
        let kept = |key: &&Key| store.retained(key).is_some() && !store.is_dead(key);
        self.sent.keys().filter(kept).copied().collect()
    }

    fn drain_rib(&mut self) {
        let mut settle = |rib: &mut BTreeMap<_, _>, key: Key, route: Option<(u32, u32)>| {
            if let Some(stale) = &mut self.stale[family_of(&key)] {
                stale.remove(&key);
            }
            match route {
                Some(route) => rib.insert(key, route),
                None => rib.remove(&key),
            };
        };
        while let Ok(update) = self.f.rib_rx.try_recv() {
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = update
            else {
                continue;
            };
            for &key in &withdrawn {
                settle(&mut self.rib, key, None);
            }
            for route in &announced {
                let (mut med, mut preference) = (0, 0);
                for attr in route.attributes.iter() {
                    match attr {
                        PathAttribute::Med(value) => med = *value,
                        PathAttribute::LocalPref(value) => preference = *value,
                        _ => {}
                    }
                }
                let key = (route.prefix, route.path_id);
                settle(&mut self.rib, key, Some((med, preference)));
            }
        }
        // The end of a blocking episode asks for a family that is not kept.
        for family in 0..2 {
            let scopes = [
                [MaxPrefixScope::Ipv4, MaxPrefixScope::Ipv4Received],
                [MaxPrefixScope::Ipv6, MaxPrefixScope::Ipv6Received],
            ][family];
            let blocking = scopes.map(|scope| self.f.session.max_prefix_scope_blocking(scope));
            let blocking = blocking[0] || blocking[1];
            let kept = self.f.session.validation_retention.as_ref();
            let kept = kept.is_some_and(|store| store.holds_family([V4, V6][family].0));
            if self.blocking[family] && !blocking && self.refresh && !kept {
                self.asked[family] = true;
            }
            self.blocking[family] = blocking;
        }
    }

    /// Whether the session may close: what a new session would accept is over
    /// a limit. The Add-Path receive limit also counts what is accepted now.
    fn may_close(&self) -> bool {
        self.over(&self.accepted()) || self.received_over() || self.paths_are_short()
    }

    fn paths_are_short(&self) -> bool {
        let limit = self.f.session.config.peer.paths_limit_receive_max;
        most_paths(self.sent.keys()) > usize::from(limit)
    }

    async fn announce(&mut self, key: Key, context: &str) {
        let update = sent_message(key, self.sent[&key], self.add_path);
        self.f.session.process_update(update).await;
        self.drain_rib();
        assert!(
            self.up() || self.may_close(),
            "{context}: closed within its limits"
        );
        assert!(
            !self.up()
                || self.received_over()
                || self.paths_are_short()
                || self.kept().contains(&key),
            "{context}: not kept"
        );
    }

    /// One run-loop turn on the kept input. It never drops input, and ends the
    /// session only for a result that is over a limit.
    async fn turn(&mut self, context: &str) -> bool {
        self.f.session.settle_import_hold().await;
        assert!(
            self.up() || self.may_close(),
            "{context}: closed when settled"
        );
        let (replaying, sweeping) = self.f.session.begin_retention_turn();
        if !replaying && !sweeping {
            return false;
        }
        let before = self.kept();
        self.f.session.advance_retention(replaying).await;
        self.drain_rib();
        assert!(
            self.up() || self.may_close(),
            "{context}: closed by a replay"
        );
        if self.up() && !self.paths_are_short() {
            assert_eq!(self.kept(), before, "{context}: a replay lost input");
        }
        true
    }

    /// The peer announces a route, mostly one that fits the limits, or few
    /// sessions would last.
    async fn announce_any(&mut self, med: u32, context: &str) {
        let family = self.rng.below(2) as usize;
        let path_id = if self.add_path && family == 0 {
            1 + self.rng.below(3)
        } else {
            0
        };
        let key = (model_prefix(family, self.rng.below(PREFIXES)), path_id);
        let sent = Sent {
            med,
            origin: 65010 + self.rng.below(2),
        };
        let fit = !self.may_close();
        let before = self.sent.insert(key, sent);
        if fit && self.may_close() && self.rng.below(20) != 0 {
            match before {
                Some(before) => self.sent.insert(key, before),
                None => self.sent.remove(&key),
            };
            return;
        }
        self.announce(key, &format!("{context} announces {key:?}"))
            .await;
    }

    /// The peer and the run loop go on between two steps of a change.
    async fn meanwhile(&mut self, med: u32, context: &str) {
        for _ in 0..self.rng.below(3) {
            if !self.up() {
                return;
            }
            if self.rng.below(2) == 0 {
                self.announce_any(med, context).await;
            } else {
                self.turn(context).await;
            }
        }
    }

    /// What the peer manager does for a change the session does not answer
    /// itself. The run loop may take turns between two requests.
    async fn replay_all(&mut self, med: u32, context: &str) {
        for (family, name) in [V4, V6].into_iter().enumerate() {
            let gap = |world: &Self| {
                let store = world.f.session.validation_retention.as_ref();
                store.and_then(|store| store.gap(name.0))
            };
            let before = gap(self);
            self.meanwhile(med, context).await;
            if !self.up() {
                return;
            }
            let short = gap(self) == Some(PrePolicyGap::LimitWithheld);
            let covered = self.f.session.retained_input_covers(name);
            let answer = self.f.replay(name).await;
            if covered {
                answer.unwrap();
                self.replayed_short += u32::from(short && before.is_none());
            } else {
                assert!(self.refresh, "{context}: nobody can replay {name:?}");
                self.asked[family] = true;
            }
        }
    }

    /// A new policy, sometimes with other limits, and most often one whose
    /// result is within them.
    async fn change_policy(&mut self, step: u32, context: &str) {
        let before = self.rules;
        let config = self.f.session.config.clone();
        let mut limits = ImportLimits::from(&config);
        if self.rng.below(2) == 0 {
            // Blocking never removes an accepted route, so it starts where the
            // count is.
            let block = config.max_prefix_action == MaxPrefixAction::Block;
            let count = unique(self.rib.keys()).map(|count| if block { count } else { 0 });
            for (limit, count) in [
                (&mut limits.max_prefixes, 0),
                (&mut limits.max_prefixes_ipv4, count[0]),
                (&mut limits.max_prefixes_ipv6, count[1]),
            ] {
                if limit.is_some() {
                    let count = u32::try_from(count).unwrap();
                    *limit = Some((2 + self.rng.below(4)).max(count));
                }
            }
        }
        limits.apply(&mut self.f.session.config);
        for _ in 0..8 {
            self.rules = Rules::draw(&mut self.rng, step);
            if !self.over(&self.accepted()) {
                break;
            }
        }
        self.f.session.config = config;
        if self
            .f
            .install_with(self.rules.chain(), limits)
            .await
            .is_err()
        {
            assert!(!self.refresh, "{context}: refused");
            self.rules = before;
            return;
        }
        self.drain_rib();
        assert!(
            self.up() || self.may_close(),
            "{context}: closed by the change"
        );
        self.replay_all(step, context).await;
    }

    fn accepted(&self) -> BTreeSet<Key> {
        let accepted = |key: &&Key| self.verdict(key).is_some();
        self.sent.keys().filter(accepted).copied().collect()
    }

    async fn change_validation(&mut self, med: u32, context: &str) {
        let before = self.f.validation.borrow().clone();
        let mut deltas = Vec::new();
        let table = self.table.clone();
        for _ in 0..8 {
            deltas.clear();
            let mut snapshot = before.clone();
            self.table.clone_from(&table);
            if self.rng.below(3) != 0 {
                self.table = random_vrps(&mut self.rng);
                let only = |a: &[VrpEntry], b: &[VrpEntry]| -> Vec<_> {
                    a.iter().filter(|e| !b.contains(e)).cloned().collect()
                };
                let mut changed = only(&table, &self.table);
                changed.extend(only(&self.table, &table));
                snapshot.vrp_table = vrps(self.table.clone()).vrp_table;
                deltas.push(ValidationDelta::Rpki(
                    (self.rng.below(3) != 0).then(|| Arc::from(changed)),
                ));
            }
            if self.rng.below(3) != 0 {
                snapshot.aspa_table = Some(Arc::new(AspaTable::new(vec![AspaRecord {
                    customer_asn: 65010 + self.rng.below(2),
                    provider_asns: vec![65002 + self.rng.below(2)],
                }])));
                deltas.push(ValidationDelta::Aspa(
                    (self.rng.below(3) != 0)
                        .then(|| Arc::new([65010, 65011].into_iter().collect())),
                ));
            }
            self.f.validation.send_replace(snapshot);
            if !self.over(&self.accepted()) {
                break;
            }
        }
        for delta in deltas {
            // The new tables are in use before the session is told of them.
            self.meanwhile(med, context).await;
            if !self.up() {
                return;
            }
            let depends = match &delta {
                ValidationDelta::Rpki(_) => self.rules.rpki || self.rules.prefer_valid,
                ValidationDelta::Aspa(_) => self.rules.aspa,
            };
            if !depends {
                continue;
            }
            let answer = self.f.session.revalidate_import(&delta);
            if !matches!(answer, ImportRevalidation::Local { .. }) {
                assert!(self.refresh, "{context}: nobody can re-evaluate {delta:?}");
                self.replay_all(med, context).await;
            }
        }
    }

    /// The peer works on its answer to a refresh request.
    async fn step_refresh(&mut self, family: usize, context: &str) {
        let (afi, safi) = [V4, V6][family];
        let of_family = |key: &Key| family_of(key) == family;
        let Some(left) = self.sending[family].as_mut() else {
            if std::mem::take(&mut self.asked[family]) {
                self.f.session.begin_refresh_accounting(afi, safi);
                self.drain_rib();
                self.stale[family] = Some(self.rib.keys().copied().filter(of_family).collect());
                self.sending[family] = Some(self.sent.keys().copied().filter(of_family).collect());
            }
            return;
        };
        if let Some(key) = left.pop() {
            if self.sent.contains_key(&key) {
                self.announce(key, context).await;
            }
            return;
        }
        self.sending[family] = None;
        self.f.session.end_refresh_accounting(afi, safi);
        for key in self.stale[family].take().into_iter().flatten() {
            self.rib.remove(&key);
        }
        self.drain_rib();
    }

    async fn step(&mut self, step: u32, context: &str) {
        let family = self.rng.below(2) as usize;
        let multipath = self.add_path && family == 0;
        let path_id = if multipath { 1 + self.rng.below(3) } else { 0 };
        let key = (model_prefix(family, self.rng.below(PREFIXES)), path_id);
        let context = format!("{context} step {step} {key:?}");
        match self.rng.below(100) {
            0..=34 => self.announce_any(step, &context).await,
            35..=42 => {
                self.sent.remove(&key);
                self.f
                    .session
                    .process_update(model_withdraw(key, multipath))
                    .await;
                self.drain_rib();
            }
            43..=52 => self.change_policy(step, &context).await,
            53..=62 => self.change_validation(step, &context).await,
            63..=65 if self.refresh => self.asked[family] = true,
            66..=78 if self.refresh => self.step_refresh(family, &context).await,
            _ => {
                self.turn(&context).await;
            }
        }
    }

    /// Let the peer and the run loop finish what is left.
    async fn settle(&mut self, context: &str) {
        for round in 0.. {
            assert!(round < 1000, "{context}: never settles");
            let mut worked = self.turn(context).await;
            for family in 0..2 {
                if self.up() && (self.asked[family] || self.sending[family].is_some()) {
                    self.step_refresh(family, context).await;
                    worked = true;
                }
            }
            if !worked || !self.up() {
                return;
            }
        }
    }

    /// What holds once nothing is left to do.
    fn check(&self, context: &str) {
        let session = &self.f.session;
        let kept = self.kept();
        for (key, route) in &self.rib {
            assert_eq!(Some(*route), self.verdict(key), "{context}: {key:?}");
        }
        let accepted: BTreeSet<_> = self.rib.keys().copied().collect();
        assert!(!self.over(&accepted), "{context}: over a limit");
        let counted = [session.known_unicast_v4, session.known_unicast_v6];
        assert_eq!(counted, unique(&accepted), "{context}: accepted count");
        assert!(!owed(session), "{context}: a replay is still owed");
        let config = &session.config;
        // Only a limit that also bounds the store can leave it incomplete.
        let store = session.validation_retention.as_ref().unwrap();
        let bounded =
            config.max_prefixes_received_ipv4.is_some() || config.peer.paths_limit_receive_max < 3;
        assert!(store.is_complete() || bounded, "{context}: incomplete");
        // A family that lacks a route says so, also after a replay.
        for (family, (afi, _)) in [V4, V6].into_iter().enumerate() {
            if store.gap(afi).is_none() {
                let of_family =
                    |keys: usize, key: &Key| keys + usize::from(family_of(key) == family);
                assert_eq!(
                    kept.iter().fold(0, of_family),
                    self.sent.keys().fold(0, of_family),
                    "{context}: kept routes"
                );
            }
        }
        if config.max_prefix_action != MaxPrefixAction::Block {
            assert_eq!(accepted, self.accepted(), "{context}: accepted routes");
            return;
        }
        // Which routes a full limit withholds depends on their order, in a new
        // session too. None is withheld while there is room, though: not one
        // that is kept, nor any other the peer can be asked for.
        let count = unique(&accepted);
        let sent = unique(self.sent.keys());
        let bounds = [
            (config.max_prefixes_ipv4, config.max_prefixes_received_ipv4),
            (config.max_prefixes_ipv6, config.max_prefixes_received_ipv6),
        ];
        let mut withheld = [false; 2];
        for key in self.accepted().difference(&accepted) {
            let family = family_of(key);
            let (bound, received) = bounds[family];
            let full = bound.is_some_and(|b| count[family] == b as usize)
                && accepted.iter().all(|other| other.0 != key.0);
            if kept.contains(key) {
                assert!(full, "{context}: {key:?} is withheld with room left");
                withheld[family] = true;
            } else if self.refresh && !self.add_path {
                assert!(
                    full || received.is_some_and(|b| sent[family] > b as usize),
                    "{context}: {key:?} is missing with room left"
                );
            }
        }
        for (family, scope) in [MaxPrefixScope::Ipv4, MaxPrefixScope::Ipv6]
            .into_iter()
            .enumerate()
        {
            if store.holds_family([V4, V6][family].0) {
                assert_eq!(
                    session.max_prefix_scope_blocking(scope),
                    withheld[family],
                    "{context}: the reported episode"
                );
            }
        }
    }
}

/// Random updates, withdrawals, policy and validation changes, refreshes and
/// run-loop turns in every order, with and without each kind of limit. The
/// session ends as a new one would, and only a result that is over a limit
/// closes it or withholds a route.
#[tokio::test]
async fn a_replay_ends_as_a_new_session_whatever_its_order() {
    let (mut settled, mut closed, mut withheld, mut replayed_short) = (0, 0, 0, 0);
    for seed in 0..1440_u64 {
        let block = seed % 4 < 2;
        let limit = seed / 4 % 6;
        let mut world = World::new(seed, |config| {
            config.max_prefix_action = if block {
                MaxPrefixAction::Block
            } else {
                MaxPrefixAction::Shutdown
            };
            match limit {
                0 => {}
                1 => {
                    config.max_prefixes_ipv4 = Some(3);
                    config.max_prefixes_ipv6 = Some(3);
                }
                2 if !block => config.max_prefixes = Some(5),
                2 => config.max_prefixes_ipv6 = Some(2),
                3 => {
                    config.max_prefixes_received_ipv4 = Some(5);
                    config.max_prefixes_received_ipv6 = Some(5);
                }
                4 => config.peer.paths_limit_receive_max = 1,
                _ => {
                    config.max_prefixes_ipv4 = Some(3);
                    config.max_prefixes_received_ipv4 = Some(5);
                    config.peer.paths_limit_receive_max = 2;
                }
            }
        })
        .await;
        let context = format!(
            "seed {seed} block {block} limit {limit} add_path {} refresh {}",
            world.add_path, world.refresh
        );
        let steps = 20 + world.rng.below(120);
        for step in 2..steps {
            world.step(step, &context).await;
            if !world.up() {
                break;
            }
        }
        if world.up() {
            world.settle(&context).await;
        }
        replayed_short += world.replayed_short;
        if world.up() {
            world.check(&context);
            settled += 1;
            withheld += u32::from(world.rib.len() < world.accepted().len());
        } else {
            assert!(!block, "{context}: blocking never closes a session");
            closed += 1;
        }
    }
    assert!(settled > 1000, "only {settled} sessions lasted");
    assert!(closed > 100, "only {closed} sessions met a shutdown limit");
    assert!(
        withheld > 30,
        "only {withheld} sessions met a blocking limit"
    );
    assert!(
        replayed_short > 2,
        "only {replayed_short} incomplete replays"
    );
}
