//! `retain_pre_policy`: the retained-input store keeps every unicast route
//! given to import policy, and says when it does not.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::config::MaxPrefixAction;
use crate::session::validation_retention::Coverage;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

/// Deny `denied` under every validation outcome, and RPKI-Invalid routes.
fn static_deny(denied: &[Prefix]) -> PolicyChain {
    let mut entries: Vec<_> = denied
        .iter()
        .map(|&prefix| PolicyStatement {
            prefix: Some(prefix),
            match_rpki_validation: None,
            ..deny_invalid_statement(true)
        })
        .collect();
    entries.push(deny_invalid_statement(true));
    import_chain(entries)
}

/// A dual-stack session that retains pre-policy input from the start and
/// statically denies `INVALID`.
async fn retaining(configure: impl FnOnce(&mut TransportConfig)) -> Fixture {
    let mut f = fixture_with(
        vrps(vec![]),
        static_deny(&[Prefix::V4(prefix(INVALID))]),
        |config| {
            config.local_revalidation = false;
            config.retain_pre_policy = true;
            configure(config);
        },
    )
    .await;
    negotiate(&mut f.session, true, false);
    f
}

fn negotiate(session: &mut PeerSession, enhanced: bool, add_path: bool) {
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = enhanced;
    if add_path {
        negotiated
            .add_path_families
            .insert(V4, AddPathMode::Receive);
    }
    install_test_negotiated_session(session, negotiated);
}

fn coverage(session: &PeerSession, afi: Afi) -> Coverage {
    session
        .validation_retention
        .as_ref()
        .expect("retention is on")
        .coverage(afi)
}

impl Fixture {
    /// One whole IPv4 refresh in which the peer re-sends `routes`.
    async fn refresh_v4(&mut self, routes: &[[u8; 4]]) {
        self.session.begin_refresh_accounting(V4.0, V4.1);
        for &route in routes {
            self.announce(route).await;
        }
        self.session.end_refresh_accounting(V4.0, V4.1);
    }

    async fn next_refresh_request(&mut self) -> Option<Afi> {
        let message = tokio::time::timeout(
            Duration::from_secs(1),
            read_single_bgp_message(&mut self.server),
        )
        .await
        .expect("a ROUTE-REFRESH is requested");
        match message {
            Message::RouteRefresh(refresh) => refresh.afi(),
            other => panic!("unexpected message to the peer: {other:?}"),
        }
    }
}

/// The RPKI rule forgets a reject no validation outcome can reverse. An
/// import-policy change can, so this rule keeps it.
#[tokio::test]
async fn a_reject_independent_of_validation_is_retained() {
    let mut f = retaining(|_| {}).await;
    f.announce(INVALID).await;
    f.announce(VALID).await;
    assert_eq!(f.retained(INVALID), Some(false));
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);

    f.session
        .process_update(ipv4_withdraw(prefix(INVALID), 0, false))
        .await;
    assert_eq!(f.retained(INVALID), None);
}

/// A loop never reaches import policy: the route it replaces is forgotten
/// and nothing is missing from the input.
#[tokio::test]
async fn a_route_stopped_before_import_policy_is_forgotten_without_a_gap() {
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.session
        .process_update(announce_from(VALID, vec![65002, 65001]))
        .await;
    assert_eq!(f.retained(VALID), None);
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
}

/// RFC 7606 attribute-discard: the route goes on to import policy without the
/// malformed attribute, and is retained that way.
#[tokio::test]
async fn a_discarded_attribute_is_not_retained() {
    let mut f = retaining(|_| {}).await;
    f.session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0xC0, 7, 5, 0, 0, 0xFD, 0xEA, 1]),
            &[prefix(VALID)],
        ))
        .await;
    let store = f.session.validation_retention.as_ref().unwrap();
    let attrs = store
        .retained_attrs(&(Prefix::V4(prefix(VALID)), 0))
        .expect("the route is retained");
    assert!(attrs.iter().all(|attr| attr.type_code() != 7), "{attrs:?}");
}

/// A route policy evaluated and a limit then withheld would be re-sent by a
/// Route Refresh, but cannot be replayed from the store.
#[tokio::test]
async fn a_withheld_route_leaves_the_family_partial_until_a_clean_refresh() {
    type Configure = fn(&mut TransportConfig);
    let limits: [(&str, Configure); 2] = [
        ("accepted", |config| config.max_prefixes_ipv4 = Some(1)),
        ("received", |config| {
            config.max_prefixes_received_ipv4 = Some(1);
        }),
    ];
    for (limit, configure) in limits {
        let mut f = retaining(|config| {
            config.max_prefix_action = MaxPrefixAction::Block;
            configure(config);
        })
        .await;
        let state = |f: &Fixture| coverage(&f.session, Afi::Ipv4);
        f.announce(VALID).await;
        f.announce(OTHER).await;
        assert_eq!(f.retained(OTHER), None, "{limit}");
        assert_eq!(state(&f), Coverage::Partial, "{limit}");
        assert_eq!(coverage(&f.session, Afi::Ipv6), Coverage::Complete);
        assert_eq!(f.retained(VALID), Some(true), "{limit}: kept input stays");
        assert_eq!(
            f.session.revalidate_import(&ValidationDelta::Rpki(None)),
            ImportRevalidation::Incomplete,
            "{limit}: a partial set must not be replayed"
        );

        f.refresh_v4(&[VALID, OTHER]).await;
        assert_eq!(state(&f), Coverage::Partial, "{limit}: withheld again");
        f.refresh_v4(&[VALID]).await;
        assert_eq!(state(&f), Coverage::Complete, "{limit}");
    }
}

#[tokio::test]
async fn an_add_path_beyond_the_receive_limit_leaves_the_family_partial() {
    let mut f = retaining(|config| {
        config.max_prefix_action = MaxPrefixAction::Block;
        config.peer.paths_limit_receive_max = 1;
    })
    .await;
    negotiate(&mut f.session, true, true);
    for (path_id, expected) in [(1, Coverage::Complete), (2, Coverage::Partial)] {
        f.session
            .process_update(ipv4_announce(prefix(VALID), path_id, true))
            .await;
        assert_eq!(coverage(&f.session, Afi::Ipv4), expected, "path {path_id}");
    }
    assert_eq!(f.retained_path(VALID, 1), Some(true));
    assert_eq!(f.retained_path(VALID, 2), None);
}

/// Retention enabled on a live session asks for the enhanced refresh that
/// completes it, and only the peer's `EoRR` of a window opened afterwards does.
#[tokio::test]
async fn enabling_mid_session_completes_at_each_familys_end_of_refresh() {
    let mut f = retaining(|config| config.retain_pre_policy = false).await;
    f.announce(VALID).await;
    assert!(f.session.validation_retention.is_none());
    // This window is already open, so its boundary proves nothing.
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session.set_retain_pre_policy(true);
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv6));
    f.announce(OTHER).await;
    assert_eq!(f.retained(OTHER), None);
    f.session.end_refresh_accounting(V4.0, V4.1);
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Missing);

    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Refilling);
    f.session.end_refresh_accounting(V4.0, V4.1);
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(coverage(&f.session, Afi::Ipv6), Coverage::Missing);
    assert_eq!(
        f.session.revalidate_import(&ValidationDelta::Rpki(None)),
        ImportRevalidation::Incomplete
    );
}

/// A plain Route Refresh has no end marker: the peer is not asked, and what it
/// re-sends does not complete the store.
#[tokio::test]
async fn a_plain_refresh_peer_stays_incomplete_until_the_session_resets() {
    let mut f = retaining(|config| config.retain_pre_policy = false).await;
    negotiate(&mut f.session, false, false);
    f.announce(VALID).await;
    f.session.set_retain_pre_policy(true);
    f.assert_wire_silent().await;
    f.announce(VALID).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Missing);

    f.session
        .drive_fsm(Event::ManualStop { reason: None })
        .await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    let store = f.session.validation_retention.as_ref().unwrap();
    assert_eq!(store.len(), (0, 0));
}

/// The deadline sweeps what the peer has not re-sent yet; it does not say the
/// peer finished.
#[tokio::test]
async fn a_timed_out_refresh_does_not_complete_the_store() {
    let mut f = retaining(|config| config.retain_pre_policy = false).await;
    f.session.set_retain_pre_policy(true);
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    f.session.elapse_refresh_windows_for_test();
    f.session.expire_refresh_accounting_windows().unwrap();
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Partial);
    assert_eq!(f.retained(VALID), Some(true));
}

/// Over the ceiling, one family is dropped and says so. The other keeps its
/// input, nothing is requested unprompted, and a refresh that fits refills it.
#[tokio::test]
async fn overflow_empties_one_family_until_a_refresh_fits() {
    let mut f = retaining(|config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
        config.max_prefixes_received_ipv4 = Some(2);
    })
    .await;
    f.session
        .process_update(ipv6_announce(v6_prefix(1), 0))
        .await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    // A replacement is not growth, even once the limit is below the table.
    f.session.config.max_prefixes_received_ipv4 = Some(1);
    f.announce(VALID).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);

    f.session.config.max_prefixes_received_ipv4 = Some(2);
    f.announce(OTHER).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Overflowed);
    assert_eq!(coverage(&f.session, Afi::Ipv6), Coverage::Complete);
    let store = f.session.validation_retention.as_ref().unwrap();
    assert_eq!(store.len(), (1, 0), "only the IPv6 route is left");
    f.announce(VALID).await;
    assert_eq!(f.retained(VALID), None);
    f.assert_wire_silent().await;

    f.refresh_v4(&[VALID, INVALID, OTHER]).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Overflowed);
    f.refresh_v4(&[VALID, INVALID]).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    assert_eq!(f.retained(INVALID), Some(false));
}

/// Queued replay work cannot be honored once its input is dropped, so the
/// session owes the peer's replay. That is asked for once.
#[tokio::test]
async fn overflow_with_queued_replay_requests_one_refresh() {
    let mut f = retaining(|config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
        config.max_prefixes_received_ipv4 = Some(1);
    })
    .await;
    f.announce(VALID).await;
    assert!(matches!(
        f.session.revalidate_import(&ValidationDelta::Rpki(None)),
        ImportRevalidation::Local { .. }
    ));
    f.announce(OTHER).await;
    assert!(!f.session.revalidation_pending());
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv6));
    f.refresh_v4(&[VALID, OTHER]).await;
    f.assert_wire_silent().await;
}

/// Switching the setting on a peer the RPKI rule also covers keeps the input
/// that is still good, and never calls the validation subset whole.
#[tokio::test]
async fn switching_rules_keeps_input_but_not_unproved_completeness() {
    let mut f = retaining(|config| {
        config.retain_pre_policy = false;
        config.local_revalidation = true;
    })
    .await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    assert_eq!(f.retained(INVALID), None, "not validation-dependent");
    let answer = |f: &mut Fixture| f.session.revalidate_import(&ValidationDelta::Rpki(None));
    assert!(matches!(answer(&mut f), ImportRevalidation::Local { .. }));

    f.session.set_retain_pre_policy(true);
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Partial);
    assert_eq!(f.retained(VALID), Some(true));
    assert!(f.session.revalidation_pending(), "queued work survives");
    assert_eq!(answer(&mut f), ImportRevalidation::Incomplete);
    f.refresh_v4(&[VALID, INVALID]).await;
    f.session.begin_refresh_accounting(V6.0, V6.1);
    f.session.end_refresh_accounting(V6.0, V6.1);
    assert_eq!(f.retained(INVALID), Some(false));

    // Everything the RPKI rule needs is in the complete store.
    f.session.set_retain_pre_policy(false);
    assert!(matches!(answer(&mut f), ImportRevalidation::Local { .. }));

    // Without that rule, turning the setting off frees the store.
    f.session.install_import_policy(None);
    f.session.set_retain_pre_policy(true);
    f.session.set_retain_pre_policy(false);
    assert!(f.session.validation_retention.is_none());
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u32) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from(self.0 >> 33).unwrap() % n
    }
}

type Key = (Prefix, u32);

/// One family's reference state.
#[derive(Default)]
struct Reference {
    /// The routes import policy was given that still stand, with the MED that
    /// tells one announcement of an identity from the next.
    standing: BTreeMap<Key, u32>,
    /// The store must say Complete exactly while this holds.
    whole: bool,
    window: Option<Window>,
}

struct Window {
    /// Identities announced before the window and not re-sent in it.
    stale: BTreeSet<Key>,
    /// Retention saw the whole window, and nothing was lost during it.
    clean: bool,
}

impl Reference {
    fn pair() -> [Self; 2] {
        let whole = || Self {
            whole: true,
            ..Self::default()
        };
        [whole(), whole()]
    }

    fn lose(&mut self) {
        self.whole = false;
        if let Some(window) = &mut self.window {
            window.clean = false;
        }
    }

    /// The peer sent something for `key`: no window boundary sweeps it now.
    fn touch(&mut self, key: &Key) {
        if let Some(window) = &mut self.window {
            window.stale.remove(key);
        }
    }

    fn close(&mut self, finished: bool) {
        let Some(window) = self.window.take() else {
            return;
        };
        for key in window.stale {
            self.standing.remove(&key);
        }
        self.whole |= window.clean && finished;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limits {
    None,
    /// The received limit only warns, so the store's ceiling is what trips.
    Ceiling,
    /// Limits withhold routes policy evaluated.
    Block,
}

const PREFIXES: u32 = 10;
/// Prefix indexes below this are denied by import policy.
const DENIED: u32 = 3;
/// The store's per-family ceiling under [`Limits::Ceiling`].
const CEILING: u32 = 6;

fn model_prefix(family: usize, index: u32) -> Prefix {
    if family == 0 {
        Prefix::V4(v4_prefix(u8::try_from(index).unwrap()))
    } else {
        Prefix::V6(v6_prefix(u16::try_from(index).unwrap()))
    }
}

fn denied_prefixes() -> Vec<Prefix> {
    (0..DENIED)
        .flat_map(|index| [model_prefix(0, index), model_prefix(1, index)])
        .collect()
}

fn model_announce((prefix, path_id): Key, med: u32, looped: bool, add_path: bool) -> UpdateMessage {
    let mut as_path = vec![65002];
    if looped {
        as_path.push(65001);
    }
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(as_path)],
        }),
        PathAttribute::Med(med),
    ];
    let mut body = Vec::new();
    match prefix {
        Prefix::V4(prefix) => {
            attributes.push(PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)));
            body.push(Ipv4NlriEntry { path_id, prefix });
        }
        Prefix::V6(_) => attributes.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop: "2001:db8::2".parse().unwrap(),
            link_local_next_hop: None,
            announced: vec![NlriEntry { path_id, prefix }],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        }))),
    }
    UpdateMessage::build(
        &body,
        &[],
        &attributes,
        true,
        add_path,
        Ipv4UnicastMode::Body,
    )
}

fn model_withdraw((prefix, path_id): Key, add_path: bool) -> UpdateMessage {
    let unreach = match prefix {
        Prefix::V4(prefix) => return ipv4_withdraw(prefix, path_id, add_path),
        Prefix::V6(_) => rustbgpd_wire::MpUnreachNlri {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            withdrawn: vec![NlriEntry { path_id, prefix }],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        },
    };
    UpdateMessage::build(
        &[],
        &[],
        &[PathAttribute::MpUnreachNlri(Box::new(unreach))],
        true,
        false,
        Ipv4UnicastMode::Body,
    )
}

/// Every retained identity of a family: its MED and whether policy accepted it.
fn stored(session: &PeerSession, family: usize) -> BTreeMap<Key, (u32, bool)> {
    let store = session.validation_retention.as_ref().unwrap();
    let mut found = BTreeMap::new();
    for index in 0..PREFIXES {
        for path_id in 0..4 {
            let key = (model_prefix(family, index), path_id);
            let Some(accepted) = store.retained(&key) else {
                continue;
            };
            let attrs = store.retained_attrs(&key).unwrap();
            let med = attrs.iter().find_map(|attr| match attr {
                PathAttribute::Med(med) => Some(*med),
                _ => None,
            });
            found.insert(key, (med.expect("every model route has a MED"), accepted));
        }
    }
    found
}

/// Random announcements, replacements, withdrawals, loops, Add-Path siblings,
/// refresh windows (finished, timed out, restarted), session resets, live
/// toggles and full replays, checked after every step against a reference that
/// only remembers what the peer currently announces.
///
/// The property local replay depends on: a store that says Complete holds
/// exactly the routes import policy was given that still stand. The reference
/// decides on its own when that must be said, so a store that never says it
/// fails too.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one model loop keeps the session and reference state in step"
)]
async fn random_input_matches_a_reference_and_complete_means_exact() {
    let mut seen: HashMap<Coverage, u32> = HashMap::new();
    let mut replays = 0;
    let shapes = [Limits::None, Limits::Ceiling, Limits::Block]
        .into_iter()
        .flat_map(|limits| [(limits, false), (limits, true)])
        .flat_map(|(limits, add_path)| [(limits, add_path, false), (limits, add_path, true)])
        .cycle();
    let denied = denied_prefixes();
    for (seed, (limits, add_path, local_revalidation)) in (0..24_u64).zip(shapes) {
        let mut f = fixture_with(vrps(vec![]), static_deny(&denied), |config| {
            config.local_revalidation = local_revalidation;
            config.retain_pre_policy = true;
            config.peer.families = vec![V4, V6];
            match limits {
                Limits::None => {}
                Limits::Ceiling => {
                    config.max_prefix_action = MaxPrefixAction::Warning;
                    config.peer.paths_limit_receive_max = 1;
                    config.max_prefixes_received_ipv4 = Some(CEILING);
                    config.max_prefixes_received_ipv6 = Some(CEILING);
                }
                Limits::Block => {
                    config.max_prefix_action = MaxPrefixAction::Block;
                    config.peer.paths_limit_receive_max = 2;
                    config.max_prefixes_received_ipv4 = Some(7);
                    config.max_prefixes_ipv6 = Some(4);
                }
            }
        })
        .await;
        negotiate(&mut f.session, true, add_path);
        // Requests to the peer are not under test here, and nobody reads them.
        f.session.writer_priority_tx = None;
        let mut rng = Rng(seed);
        let mut enabled = true;
        let mut model = Reference::pair();

        for step in 0..600 {
            let family = usize::try_from(rng.below(2)).unwrap();
            let afi = [Afi::Ipv4, Afi::Ipv6][family];
            let multipath = add_path && family == 0;
            let path_id = if multipath { 1 + rng.below(3) } else { 0 };
            let key = (model_prefix(family, rng.below(PREFIXES)), path_id);
            let op = rng.below(100);
            let context = format!("seed {seed} {limits:?} step {step} op {op} {key:?}");
            f.rib_routes();
            match op {
                0..=47 => {
                    let feeding = enabled
                        && !matches!(
                            coverage(&f.session, afi),
                            Coverage::Missing | Coverage::Overflowed
                        );
                    let before = feeding.then(|| stored(&f.session, family));
                    f.session
                        .process_update(model_announce(key, step, false, multipath))
                        .await;
                    model[family].standing.insert(key, step);
                    model[family].touch(&key);
                    if let Some(before) = before
                        && !stored(&f.session, family).contains_key(&key)
                    {
                        match limits {
                            Limits::None => panic!("{context}: an evaluated route was not kept"),
                            Limits::Ceiling => assert!(
                                !before.contains_key(&key) && before.len() >= CEILING as usize,
                                "{context}: dropped with {} held",
                                before.len()
                            ),
                            Limits::Block => {}
                        }
                        model[family].lose();
                    }
                }
                48..=62 => {
                    f.session
                        .process_update(model_withdraw(key, multipath))
                        .await;
                    model[family].standing.remove(&key);
                    model[family].touch(&key);
                }
                63..=67 => {
                    f.session
                        .process_update(model_announce(key, step, true, multipath))
                        .await;
                    model[family].standing.remove(&key);
                    model[family].touch(&key);
                }
                68..=75 => {
                    f.session.begin_refresh_accounting(afi, Safi::Unicast);
                    model[family].window = Some(Window {
                        stale: model[family].standing.keys().copied().collect(),
                        clean: enabled,
                    });
                }
                76..=85 => {
                    f.session.end_refresh_accounting(afi, Safi::Unicast);
                    model[family].close(true);
                }
                86 | 87 => {
                    f.session.elapse_refresh_windows_for_test();
                    f.session.expire_refresh_accounting_windows().unwrap();
                    for family in &mut model {
                        family.close(false);
                    }
                }
                88 => {
                    f.session
                        .drive_fsm(Event::ManualStop { reason: None })
                        .await;
                    negotiate(&mut f.session, true, add_path);
                    enter_test_fsm_established(&mut f.session);
                    model = Reference::pair();
                }
                89..=92 => {
                    enabled = !enabled;
                    f.session.set_retain_pre_policy(enabled);
                    for family in &mut model {
                        family.lose();
                    }
                }
                _ if enabled => {
                    let before = [0, 1].map(|family| stored(&f.session, family));
                    let answer = f.session.revalidate_import(&ValidationDelta::Rpki(None));
                    let whole = model.iter().all(|family| family.whole);
                    assert_eq!(
                        matches!(answer, ImportRevalidation::Local { .. }),
                        whole,
                        "{context}: exactly a whole store may be replayed"
                    );
                    while f.session.revalidation_pending() {
                        f.session.advance_revalidation().await;
                    }
                    let (_, withdrawn) = f.rib_routes();
                    assert_eq!(withdrawn, vec![], "{context}: unchanged policy withdraws");
                    let after = [0, 1].map(|family| stored(&f.session, family));
                    assert_eq!(after, before, "{context}: unchanged policy moves input");
                    replays += u32::from(whole);
                }
                _ => {}
            }
            if !enabled {
                continue;
            }
            for (family, reference) in model.iter().enumerate() {
                let state = coverage(&f.session, [Afi::Ipv4, Afi::Ipv6][family]);
                *seen.entry(state).or_default() += 1;
                assert_eq!(
                    state == Coverage::Complete,
                    reference.whole,
                    "{context}: family {family} says {state:?}"
                );
                let kept = stored(&f.session, family);
                for (key, &(med, accepted)) in &kept {
                    assert_eq!(
                        reference.standing.get(key),
                        Some(&med),
                        "{context}: {key:?} is not what the peer announces"
                    );
                    assert_eq!(accepted, !denied.contains(&key.0), "{context}: {key:?}");
                }
                if state != Coverage::Complete {
                    continue;
                }
                assert_eq!(
                    kept.keys().collect::<Vec<_>>(),
                    reference.standing.keys().collect::<Vec<_>>(),
                    "{context}: family {family} says Complete but is not exact"
                );
                let accepted: BTreeSet<Prefix> = kept
                    .iter()
                    .filter(|(_, (_, accepted))| *accepted)
                    .map(|(key, _)| key.0)
                    .collect();
                let known = [f.session.known_unicast_v4, f.session.known_unicast_v6][family];
                assert_eq!(accepted.len(), known, "{context}: accepted in Adj-RIB-In");
            }
        }
    }
    for state in [
        Coverage::Missing,
        Coverage::Refilling,
        Coverage::Partial,
        Coverage::Complete,
        Coverage::Overflowed,
    ] {
        assert!(
            seen.get(&state).copied().unwrap_or(0) > 100,
            "{state:?} was hardly exercised: {seen:?}"
        );
    }
    assert!(replays > 50, "only {replays} replays ran");
}
