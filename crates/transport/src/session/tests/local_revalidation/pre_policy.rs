//! `retain_pre_policy`: the retained-input store keeps every unicast route
//! given to import policy, and says when it does not.

use std::collections::{BTreeMap, BTreeSet};
use std::mem::discriminant;

use super::*;
use crate::config::MaxPrefixAction;
use crate::session::pre_policy::PrePolicyGap;
use crate::session::validation_retention::{Coverage, VALIDATION_REJECT_LIMIT};

mod bmp_histories;
mod data_changes;
mod limit_histories;
mod limits;
mod replay;
mod sweep;
mod view;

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
        self.finish_sweep().await;
    }

    /// Run every page of a refresh sweep, as the run loop would.
    async fn finish_sweep(&mut self) {
        while self.session.retention_sweeping() {
            self.session.advance_retention(false).await;
        }
    }

    /// Run all queued re-evaluation, as the run loop would.
    async fn drain(&mut self) {
        loop {
            self.session.settle_import_replay().await;
            if !self.session.begin_retention_turn().0 {
                return;
            }
            self.session.advance_retention(true).await;
        }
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

/// A route an accepted limit withholds is kept like a rejected one. The
/// received limit also bounds the store, so a route it withholds is a gap: only
/// the peer can send it again. Neither keeps a validation change from running
/// over the accepted routes, which are all kept.
#[tokio::test]
async fn only_the_received_limit_leaves_the_family_partial_until_a_clean_refresh() {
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
        let (kept, expected) = if limit == "accepted" {
            (Some(false), Coverage::Complete)
        } else {
            (None, Coverage::Partial(PrePolicyGap::LimitWithheld))
        };
        f.announce(VALID).await;
        f.announce(OTHER).await;
        assert_eq!(f.retained(OTHER), kept, "{limit}");
        assert_eq!(state(&f), expected, "{limit}");
        assert_eq!(coverage(&f.session, Afi::Ipv6), Coverage::Complete);
        assert_eq!(f.retained(VALID), Some(true), "{limit}: kept input stays");
        let answer = f.session.revalidate_import(&ValidationDelta::Rpki(None));
        assert!(
            matches!(answer, ImportRevalidation::Local { .. }),
            "{limit}: every accepted route is kept"
        );
        f.drain().await;

        f.refresh_v4(&[VALID, OTHER]).await;
        assert_eq!(f.retained(OTHER), kept, "{limit}: withheld again");
        assert_eq!(state(&f), expected, "{limit}: withheld again");
        f.refresh_v4(&[VALID]).await;
        assert_eq!(state(&f), Coverage::Complete, "{limit}");
    }
}

/// A path over the Add-Path receive limit is kept too, unless a received limit
/// bounds the store.
#[tokio::test]
async fn an_add_path_beyond_the_receive_limit_is_a_gap_under_a_received_limit() {
    for received in [None, Some(5)] {
        let mut f = retaining(|config| {
            config.max_prefix_action = MaxPrefixAction::Block;
            config.max_prefixes_received_ipv4 = received;
            config.peer.paths_limit_receive_max = 1;
        })
        .await;
        negotiate(&mut f.session, true, true);
        for path_id in [1, 2] {
            f.session
                .process_update(ipv4_announce(prefix(VALID), path_id, true))
                .await;
        }
        assert_eq!(f.retained_path(VALID, 1), Some(true));
        let (kept, expected) = if received.is_none() {
            (Some(false), Coverage::Complete)
        } else {
            (None, Coverage::Partial(PrePolicyGap::LimitWithheld))
        };
        assert_eq!(f.retained_path(VALID, 2), kept);
        assert_eq!(coverage(&f.session, Afi::Ipv4), expected);
    }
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

/// A peer that negotiated only IPv4 unicast has no IPv6 input to miss:
/// finishing its refresh completes both families of the store and lets a
/// validation change replay locally instead of asking the peer.
#[tokio::test]
async fn enabling_mid_session_completes_an_ipv4_only_peer_at_end_of_refresh() {
    let mut f = retaining(|config| config.retain_pre_policy = false).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4];
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    install_test_negotiated_session(&mut f.session, negotiated);
    f.announce(VALID).await;
    f.session.set_retain_pre_policy(true);
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    f.session.end_refresh_accounting(V4.0, V4.1);
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    assert_eq!(
        coverage(&f.session, Afi::Ipv6),
        Coverage::Complete,
        "a family the session did not negotiate has no input to miss"
    );
    assert!(matches!(
        f.session.revalidate_import(&ValidationDelta::Rpki(None)),
        ImportRevalidation::Local { .. }
    ));
}

/// The same when a received limit withholds a route in that refresh: the
/// accepted routes are all kept, so a validation change replays locally.
#[tokio::test]
async fn enabling_mid_session_covers_an_ipv4_only_peer_over_its_received_limit() {
    let mut f = retaining(|config| {
        config.retain_pre_policy = false;
        config.max_prefix_action = MaxPrefixAction::Block;
        config.max_prefixes_received_ipv4 = Some(1);
    })
    .await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4];
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    install_test_negotiated_session(&mut f.session, negotiated);
    f.announce(VALID).await;
    f.session.set_retain_pre_policy(true);
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    f.refresh_v4(&[VALID, OTHER]).await;
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(f.retained(OTHER), None);
    assert_eq!(
        coverage(&f.session, Afi::Ipv4),
        Coverage::Partial(PrePolicyGap::LimitWithheld)
    );
    assert!(matches!(
        f.session.revalidate_import(&ValidationDelta::Rpki(None)),
        ImportRevalidation::Local { .. }
    ));
}

/// RFC 7313 §4 ignores `BoRR` before End-of-RIB from a peer that advertised
/// Graceful Restart, whatever we advertised. RFC 4724 §4 has that peer send
/// End-of-RIB; a refresh after it completes the store and removes what the
/// peer left out.
#[tokio::test]
async fn a_refresh_counts_from_end_of_rib_with_graceful_restart_off_here() {
    async fn marker(f: &mut Fixture, subtype: RouteRefreshSubtype) {
        buffer_route_refresh(&mut f.session, V4.0, V4.1, subtype);
        f.session.process_read_buffer().await;
    }
    let mut f = retaining(|config| {
        config.retain_pre_policy = false;
        config.peer.graceful_restart = false;
    })
    .await;
    let mut negotiated = f.session.negotiated.as_deref().unwrap().clone();
    negotiated
        .peer_capabilities
        .push(rustbgpd_wire::Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 120,
            families: vec![],
        });
    install_test_negotiated_session(&mut f.session, negotiated);
    f.announce(VALID).await;
    f.announce(OTHER).await;
    f.session.set_retain_pre_policy(true);

    marker(&mut f, RouteRefreshSubtype::BoRR).await;
    assert_eq!(f.session.refresh_accounting_stale_count(V4), None);
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Missing);

    f.session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    marker(&mut f, RouteRefreshSubtype::BoRR).await;
    assert_eq!(f.session.refresh_accounting_stale_count(V4), Some(2));
    f.announce(VALID).await;
    marker(&mut f, RouteRefreshSubtype::EoRR).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    assert_eq!(f.session.known_prefix_count(), 1, "OTHER was not re-sent");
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
    assert_eq!(
        coverage(&f.session, Afi::Ipv4),
        Coverage::Partial(PrePolicyGap::RefreshTimedOut)
    );
    assert_eq!(f.retained(VALID), Some(true));
}

/// A timeout sweeps the Adj-RIB-In as an `EoRR` does. A family that was
/// complete when the window opened still equals what stands there.
#[tokio::test]
async fn a_timeout_keeps_a_complete_family_equal_to_the_adj_rib_in() {
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.announce(OTHER).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    f.session.elapse_refresh_windows_for_test();
    f.session.expire_refresh_accounting_windows().unwrap();
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    f.finish_sweep().await;
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(f.retained(OTHER), None);
    assert_eq!(f.session.known_unicast_v4, 1, "swept there too");
}

/// A safety rejection replaces what the peer announced for an identity, also
/// when the path cap withholds the rejection itself.
#[tokio::test]
async fn a_capped_safety_rejection_forgets_the_route_it_replaced() {
    let mut f = retaining(|config| {
        config.peer.local_role = Some(BgpRole::Provider);
        config.max_prefix_action = MaxPrefixAction::Block;
        config.peer.paths_limit_receive_max = 1;
    })
    .await;
    f.session
        .install_import_policy(Some(tagged_or_invalid_deny()));
    negotiate(&mut f.session, true, true);
    let key = |path_id| (Prefix::V4(prefix(VALID)), path_id);
    // Without a received limit a denied path takes no slot, so both fit.
    for (path_id, tagged) in [(1, true), (2, false)] {
        let route = Announcement {
            tagged,
            ..Announcement::default()
        };
        f.session
            .process_update(model_announce(key(path_id), route, true))
            .await;
    }
    assert_eq!(f.retained_path(VALID, 1), Some(false));
    assert_eq!(f.retained_path(VALID, 2), Some(true));
    set_limits(&mut f.session, |config| {
        config.max_prefixes_received_ipv4 = Some(100);
    })
    .await;
    let leaked = Announcement {
        otc: true,
        ..Announcement::default()
    };
    f.session
        .process_update(model_announce(key(1), leaked, true))
        .await;
    assert_eq!(f.retained_path(VALID, 1), None);
    assert_eq!(f.retained_path(VALID, 2), Some(true));
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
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
    // Nor is one that the same UPDATE also withdraws.
    let again = Announcement {
        withdrawn: true,
        ..Announcement::default()
    };
    let key = (Prefix::V4(prefix(VALID)), 0);
    f.session
        .process_update(model_announce(key, again, false))
        .await;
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
/// session owes that family's replay from the peer. It is asked for once.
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
    f.assert_wire_silent().await;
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
    assert_eq!(
        coverage(&f.session, Afi::Ipv4),
        Coverage::Partial(PrePolicyGap::StartedLate)
    );
    assert_eq!(f.retained(VALID), Some(true));
    assert!(f.session.revalidation_pending(), "queued work survives");
    assert!(matches!(answer(&mut f), ImportRevalidation::Local { .. }));
    f.refresh_v4(&[VALID, INVALID]).await;
    f.session.begin_refresh_accounting(V6.0, V6.1);
    f.session.end_refresh_accounting(V6.0, V6.1);
    f.drain().await;
    assert_eq!(f.retained(INVALID), Some(false));

    // Everything the RPKI rule needs is in the complete store. The reject no
    // validation change can reverse leaves it, and its reject budget.
    let store = f.session.validation_retention.as_mut().unwrap();
    store.set_reject_limit(0);
    f.session.set_retain_pre_policy(false);
    assert_eq!(f.retained(INVALID), None);
    assert_eq!(f.retained(VALID), Some(true));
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

/// What import policy makes of a model route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Accepted,
    DeniedByValidation,
    Denied,
}

/// One family's reference state.
#[derive(Default)]
struct Reference {
    /// The routes import policy was given that still stand, with the MED that
    /// tells one announcement of an identity from the next.
    standing: BTreeMap<Key, (u32, Verdict)>,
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

    /// Both endings sweep the same routes from the Adj-RIB-In and from here,
    /// so an exact family stays exact. Only a finished one starts coverage.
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
    /// Limits and their action change while the session is up.
    Live,
}

const PREFIXES: u32 = 8;
/// The prefix index whose routes are RPKI-Invalid.
const RPKI_INVALID: u32 = 0;
/// The community that import policy denies under every validation outcome.
const DENY: u32 = 0xFDEA_0001;

fn model_prefix(family: usize, index: u32) -> Prefix {
    if family == 0 {
        Prefix::V4(v4_prefix(u8::try_from(index).unwrap()))
    } else {
        Prefix::V6(v6_prefix(u16::try_from(index).unwrap()))
    }
}

/// VRPs that make every [`RPKI_INVALID`] route Invalid.
fn model_vrps() -> ValidationSnapshot {
    let entry = |family| {
        let (prefix, prefix_len) = match model_prefix(family, RPKI_INVALID) {
            Prefix::V4(p) => (IpAddr::V4(p.addr), p.len),
            Prefix::V6(p) => (IpAddr::V6(p.addr), p.len),
        };
        VrpEntry {
            prefix,
            prefix_len,
            max_len: prefix_len,
            origin_asn: 64_999,
        }
    };
    vrps(vec![entry(0), entry(1)])
}

fn tagged_or_invalid_deny() -> PolicyChain {
    let tagged = PolicyStatement {
        match_rpki_validation: None,
        match_community: vec![rustbgpd_policy::CommunityMatch::Standard { value: DENY }],
        ..deny_invalid_statement(true)
    };
    import_chain(vec![tagged, deny_invalid_statement(true)])
}

/// Apply limit changes the way a live reload does.
async fn set_limits(session: &mut PeerSession, change: impl FnOnce(&mut TransportConfig)) {
    let mut config = session.config.clone();
    change(&mut config);
    let (reply, done) = tokio::sync::oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateRuntimeConfig {
            refusable: true,
            config: Box::new(crate::handle::PeerRuntimeConfigUpdate {
                max_prefixes: config.max_prefixes,
                max_prefixes_ipv4: config.max_prefixes_ipv4,
                max_prefixes_ipv6: config.max_prefixes_ipv6,
                max_prefixes_received_ipv4: config.max_prefixes_received_ipv4,
                max_prefixes_received_ipv6: config.max_prefixes_received_ipv6,
                max_prefixes_family: config.max_prefixes_family,
                max_prefix_action: config.max_prefix_action,
                max_prefix_warning_percent: config.max_prefix_warning_percent,
                gr_stale_routes_time: config.gr_stale_routes_time,
                gr_peer_restart_time_max: config.gr_peer_restart_time_max,
                local_ipv6_nexthop: config.local_ipv6_nexthop,
                remove_private_as: config.remove_private_as,
                retain_pre_policy: config.retain_pre_policy,
            }),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    done.await.unwrap().unwrap();
}

#[derive(Clone, Copy, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent features of one test route"
)]
struct Announcement {
    med: u32,
    /// Our ASN is in the path: stopped before import policy.
    looped: bool,
    /// Carries OTC from a customer: stopped before import policy.
    otc: bool,
    /// Carries [`DENY`].
    tagged: bool,
    /// The same UPDATE also withdraws the identity.
    withdrawn: bool,
}

fn model_announce((prefix, path_id): Key, route: Announcement, add_path: bool) -> UpdateMessage {
    let mut as_path = vec![65002];
    if route.looped {
        as_path.push(65001);
    }
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(as_path)],
        }),
        PathAttribute::Med(route.med),
    ];
    if route.tagged {
        attributes.push(PathAttribute::Communities(vec![DENY]));
    }
    if route.otc {
        attributes.push(PathAttribute::OnlyToCustomer(65002));
    }
    let mut body = Vec::new();
    let mut withdrawn = Vec::new();
    match prefix {
        Prefix::V4(prefix) => {
            attributes.push(PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)));
            body.push(Ipv4NlriEntry { path_id, prefix });
            if route.withdrawn {
                withdrawn.push(Ipv4NlriEntry { path_id, prefix });
            }
        }
        Prefix::V6(_) => {
            if route.withdrawn {
                attributes.push(v6_unreach(prefix, path_id));
            }
            attributes.push(v6_reach(vec![NlriEntry { path_id, prefix }]));
        }
    }
    UpdateMessage::build(
        &body,
        &withdrawn,
        &attributes,
        true,
        add_path,
        Ipv4UnicastMode::Body,
    )
}

fn v6_reach(announced: Vec<NlriEntry>) -> PathAttribute {
    PathAttribute::MpReachNlri(Box::new(MpReachNlri {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
        next_hop: "2001:db8::2".parse().unwrap(),
        link_local_next_hop: None,
        announced,
        flowspec_announced: vec![],
        evpn_announced: vec![],
        bgpls_announced: vec![],
        labeled_announced: vec![],
        vpn_announced: vec![],
        rtc_announced: vec![],
        vpn_flowspec_announced: vec![],
    }))
}

fn v6_unreach(prefix: Prefix, path_id: u32) -> PathAttribute {
    v6_unreach_all(vec![NlriEntry { path_id, prefix }])
}

/// Without a prefix, End-of-RIB.
fn v6_unreach_all(withdrawn: Vec<NlriEntry>) -> PathAttribute {
    PathAttribute::MpUnreachNlri(Box::new(rustbgpd_wire::MpUnreachNlri {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
        withdrawn,
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        labeled_withdrawn: vec![],
        vpn_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    }))
}

fn model_withdraw((prefix, path_id): Key, add_path: bool) -> UpdateMessage {
    if let Prefix::V4(prefix) = prefix {
        return ipv4_withdraw(prefix, path_id, add_path);
    }
    UpdateMessage::build(
        &[],
        &[],
        &[v6_unreach(prefix, path_id)],
        true,
        false,
        Ipv4UnicastMode::Body,
    )
}

/// The most routes the store keeps in one family under the current limits.
fn ceiling(session: &PeerSession, family: usize) -> usize {
    let config = &session.config;
    let paths = match (family, session.receives_add_path_for_family(V4)) {
        (0, true) => usize::from(config.peer.paths_limit_receive_max),
        _ => 1,
    };
    [
        config.max_prefixes_received_ipv4,
        config.max_prefixes_received_ipv6,
    ][family]
        .map_or(usize::MAX, |bound| bound as usize * paths)
}

/// Every retained identity of a family the peer still announces: its MED and
/// whether policy accepted it, even if a limit withholds it.
fn stored(session: &PeerSession, family: usize) -> BTreeMap<Key, (u32, bool)> {
    let store = session.validation_retention.as_ref().unwrap();
    let mut found = BTreeMap::new();
    for (key, route) in store.rows(Some([Afi::Ipv4, Afi::Ipv6][family]), None) {
        if store.is_dead(key) {
            continue;
        }
        let med = route.input().0.iter().find_map(|attr| match attr {
            PathAttribute::Med(med) => Some(*med),
            _ => None,
        });
        found.insert(
            *key,
            (med.expect("every model route has a MED"), route.permitted()),
        );
    }
    found
}

/// Random announcements, replacements, withdrawals, routes stopped before
/// policy, Add-Path siblings, refresh windows (finished, timed out,
/// restarted) with their sweeps still running, session resets, live limit
/// changes, live toggles, full replays and import policy changes, checked
/// after every step against a reference that only remembers what the peer
/// currently announces.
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
    let mut seen = HashMap::new();
    let mut replays = 0;
    let mut late_replays = 0;
    let mut changed = 0;
    let mut dropped_denials = 0;
    let mut sweeping = 0;
    let mut rollovers = 0;
    let shapes = [Limits::None, Limits::Ceiling, Limits::Block, Limits::Live]
        .into_iter()
        .flat_map(|limits| [(limits, false), (limits, true)])
        .flat_map(|(limits, add_path)| [(limits, add_path, false), (limits, add_path, true)])
        .cycle();
    for (seed, (limits, add_path, local_revalidation)) in (0..96_u64).zip(shapes) {
        let mut f = fixture_with(model_vrps(), tagged_or_invalid_deny(), |config| {
            config.local_revalidation = local_revalidation;
            config.retain_pre_policy = true;
            config.peer.families = vec![V4, V6];
            config.peer.local_role = Some(BgpRole::Provider);
            config.peer.paths_limit_receive_max = 1;
            config.max_prefix_action = MaxPrefixAction::Warning;
            match limits {
                Limits::None => config.peer.paths_limit_receive_max = 4,
                Limits::Ceiling => {
                    config.max_prefixes_received_ipv4 = Some(5);
                    config.max_prefixes_received_ipv6 = Some(5);
                }
                Limits::Block => {
                    config.max_prefix_action = MaxPrefixAction::Block;
                    config.peer.paths_limit_receive_max = 2;
                    config.max_prefixes_received_ipv4 = Some(6);
                    config.max_prefixes_ipv6 = Some(4);
                }
                Limits::Live => config.max_prefix_action = MaxPrefixAction::Block,
            }
        })
        .await;
        negotiate(&mut f.session, true, add_path);
        // Requests to the peer are not under test here, and nobody reads them.
        f.session.writer_priority_tx = None;
        let mut rng = Rng(seed);
        let mut enabled = true;
        let mut model = Reference::pair();
        let mut last_window = [false; 2];

        for step in 0..600 {
            let family = usize::try_from(rng.below(2)).unwrap();
            let afi = [Afi::Ipv4, Afi::Ipv6][family];
            let multipath = add_path && family == 0;
            let path_id = if multipath { 1 + rng.below(3) } else { 0 };
            let index = rng.below(PREFIXES);
            let key = (model_prefix(family, index), path_id);
            let route = Announcement {
                med: step,
                tagged: rng.below(3) == 0,
                withdrawn: rng.below(8) == 0,
                ..Announcement::default()
            };
            let op = rng.below(100);
            let context = format!("seed {seed} {limits:?} step {step} op {op} {key:?} {route:?}");
            f.rib_routes();
            // A sweep in small pages, so every event also lands inside one.
            if rng.below(2) == 0
                && let Some(store) = f.session.validation_retention.as_mut()
            {
                store.sweep_page(1 + rng.below(3) as usize);
            }
            match op {
                0..=45 => {
                    let feeding = enabled
                        && !matches!(
                            coverage(&f.session, afi),
                            Coverage::Missing | Coverage::Overflowed
                        );
                    let before = feeding.then(|| stored(&f.session, family));
                    f.session
                        .process_update(model_announce(key, route, multipath))
                        .await;
                    let verdict = if route.tagged {
                        Verdict::Denied
                    } else if index == RPKI_INVALID {
                        Verdict::DeniedByValidation
                    } else {
                        Verdict::Accepted
                    };
                    model[family].standing.insert(key, (step, verdict));
                    model[family].touch(&key);
                    if let Some(before) = before
                        && !stored(&f.session, family).contains_key(&key)
                    {
                        // Only a received or path limit withholds a route the
                        // store then has no room for, and only growth past the
                        // ceiling drops one.
                        assert!(
                            f.session.config.max_prefix_action == MaxPrefixAction::Block
                                || !before.contains_key(&key)
                                    && before.len() >= ceiling(&f.session, family),
                            "{context}: an evaluated route was dropped with {} held",
                            before.len()
                        );
                        model[family].lose();
                    }
                }
                46..=57 => {
                    f.session
                        .process_update(model_withdraw(key, multipath))
                        .await;
                    model[family].standing.remove(&key);
                    model[family].touch(&key);
                }
                58..=65 => {
                    let stopped = Announcement {
                        looped: op < 60,
                        otc: op >= 60,
                        ..route
                    };
                    f.session
                        .process_update(model_announce(key, stopped, multipath))
                        .await;
                    model[family].standing.remove(&key);
                    model[family].touch(&key);
                }
                66..=69 if limits == Limits::Live => {
                    let (v4, v6) = (rng.below(8), rng.below(8));
                    let block = rng.below(2) == 0;
                    set_limits(&mut f.session, |config| {
                        config.max_prefixes_received_ipv4 = (v4 > 2).then_some(v4);
                        config.max_prefixes_received_ipv6 = (v6 > 2).then_some(v6);
                        config.max_prefix_action = if block {
                            MaxPrefixAction::Block
                        } else {
                            MaxPrefixAction::Warning
                        };
                    })
                    .await;
                }
                70..=76 => {
                    f.session.begin_refresh_accounting(afi, Safi::Unicast);
                    if std::mem::take(&mut last_window[family]) {
                        // Rollover starts this family empty, even if it was
                        // complete. Only the new window can prove coverage.
                        let store = f.session.validation_retention.as_ref().unwrap();
                        assert_eq!(store.held(afi), 0, "{context}: rollover");
                        assert_eq!(store.coverage(afi), Coverage::Refilling, "{context}");
                        model[family].lose();
                        rollovers += 1;
                    }
                    model[family].window = Some(Window {
                        stale: model[family].standing.keys().copied().collect(),
                        clean: enabled,
                    });
                }
                77..=86 => {
                    f.session.end_refresh_accounting(afi, Safi::Unicast);
                    model[family].close(true);
                }
                87 | 88 => {
                    f.session.elapse_refresh_windows_for_test();
                    f.session.expire_refresh_accounting_windows().unwrap();
                    for family in &mut model {
                        family.close(false);
                    }
                }
                89 => {
                    f.session
                        .drive_fsm(Event::ManualStop { reason: None })
                        .await;
                    negotiate(&mut f.session, true, add_path);
                    enter_test_fsm_established(&mut f.session);
                    model = Reference::pair();
                    // With both rules available and no overflow, this store
                    // survives toggles until the next reset.
                    if local_revalidation && limits == Limits::None {
                        let store = f.session.validation_retention.as_mut().unwrap();
                        store.start_at_last_window();
                        last_window = [true; 2];
                    }
                }
                90..=92 => {
                    let mut denials = 0;
                    if enabled {
                        // Exactly the budget the validation rule needs.
                        let mut needed = 0;
                        for (family, reference) in model.iter().enumerate() {
                            for key in stored(&f.session, family).keys() {
                                match reference.standing[key].1 {
                                    Verdict::Accepted => {}
                                    Verdict::DeniedByValidation => needed += 1,
                                    Verdict::Denied => denials += 1,
                                }
                            }
                        }
                        let store = f.session.validation_retention.as_mut().unwrap();
                        store.set_reject_limit(needed);
                    }
                    enabled = !enabled;
                    f.session.set_retain_pre_policy(enabled);
                    // Turned off, it first gives withheld routes the room there is.
                    while f.session.begin_retention_turn().0 {
                        f.session.advance_revalidation().await;
                    }
                    for family in &mut model {
                        family.lose();
                    }
                    if let Some(store) = f.session.validation_retention.as_mut() {
                        store.set_reject_limit(VALIDATION_REJECT_LIMIT);
                        dropped_denials += denials;
                    }
                }
                93.. if enabled => {
                    let before = [0, 1].map(|family| stored(&f.session, family));
                    let answer = f.session.revalidate_import(&ValidationDelta::Rpki(None));
                    let whole = model.iter().all(|family| family.whole);
                    let covers = [0, 1].into_iter().all(|family| {
                        model[family].whole
                            || model[family].window.is_none()
                                && matches!(
                                    coverage(&f.session, [Afi::Ipv4, Afi::Ipv6][family]),
                                    Coverage::Partial(
                                        PrePolicyGap::LimitWithheld | PrePolicyGap::StartedLate
                                    )
                                )
                    });
                    assert_eq!(
                        matches!(answer, ImportRevalidation::Local { .. }),
                        covers,
                        "{context}: exactly what covers all accepted routes may be replayed"
                    );
                    if covers && !whole {
                        for (key, (_, verdict)) in model.iter().flat_map(|family| &family.standing)
                        {
                            let needed = match verdict {
                                Verdict::Accepted => {
                                    f.session.known_paths.contains(key)
                                        || f.session.known_plain_prefixes.contains(&key.0)
                                }
                                Verdict::DeniedByValidation => limits == Limits::None,
                                Verdict::Denied => false,
                            };
                            let kept = before.iter().any(|family| family.contains_key(key));
                            assert!(kept || !needed, "{context}: {key:?} is not kept");
                        }
                        late_replays += 1;
                    }
                    while f.session.revalidation_pending() {
                        f.session.advance_revalidation().await;
                    }
                    let (_, withdrawn) = f.rib_routes();
                    assert_eq!(withdrawn, vec![], "{context}: unchanged policy withdraws");
                    let after = [0, 1].map(|family| stored(&f.session, family));
                    if whole {
                        assert_eq!(after, before, "{context}: unchanged policy moves input");
                    }
                    replays += u32::from(whole);

                    // A chain that permits all, then the first one again. Only
                    // a family without a gap runs through either. A blocking
                    // limit could withhold what the first permits.
                    let blocks = f.session.config.max_prefix_action == MaxPrefixAction::Block;
                    let before = after;
                    let settled = [Afi::Ipv4, Afi::Ipv6].map(|afi| {
                        let store = f.session.validation_retention.as_ref().unwrap();
                        store.gap(afi).is_none()
                    });
                    let chains = [
                        (import_chain(vec![]), true),
                        (tagged_or_invalid_deny(), false),
                    ];
                    for (chain, permits) in chains.into_iter().filter(|_| !blocks) {
                        f.session.install_import_policy(Some(chain));
                        for (family, settled) in [V4, V6].into_iter().zip(settled) {
                            assert_eq!(f.session.replay_retained_family(family), settled);
                        }
                        while f.session.revalidation_pending() {
                            f.session.advance_revalidation().await;
                        }
                        for (family, settled) in settled.into_iter().enumerate() {
                            let after = stored(&f.session, family);
                            if permits && settled {
                                assert!(after.values().all(|(_, accepted)| *accepted));
                                changed += u32::from(after != before[family]);
                            } else {
                                assert_eq!(after, before[family], "{context}");
                            }
                        }
                    }
                    f.rib_routes();
                }
                _ => {}
            }
            if !enabled && !local_revalidation {
                assert!(f.session.validation_retention.is_none(), "{context}");
                continue;
            }
            let mut rejects = 0;
            for (family, reference) in model.iter().enumerate() {
                let state = coverage(&f.session, [Afi::Ipv4, Afi::Ipv6][family]);
                let kept = stored(&f.session, family);
                let store = f.session.validation_retention.as_ref().unwrap();
                for (key, &(med, accepted)) in &kept {
                    rejects += usize::from(store.retained(key) != Some(true));
                    let standing = reference.standing.get(key).copied();
                    assert_eq!(
                        standing.map(|(med, verdict)| (med, verdict == Verdict::Accepted)),
                        Some((med, accepted)),
                        "{context}: {key:?} is not what the peer announces"
                    );
                    assert!(
                        enabled || standing.unwrap().1 != Verdict::Denied,
                        "{context}: {key:?} uses the validation rule's budget"
                    );
                }
                let afi = [Afi::Ipv4, Afi::Ipv6][family];
                assert_eq!(store.held(afi), kept.len(), "{context}: dead routes count");
                // One rule for readers: only a family holding exactly what the
                // peer announces, in no window and no sweep, has no gap.
                let dead = store.rows(Some(afi), None).count() - kept.len();
                if enabled {
                    let settled = reference.whole && reference.window.is_none() && dead == 0;
                    assert_eq!(store.gap(afi).is_none(), settled, "{context}: gap");
                    sweeping += u32::from(dead > 0);
                }
                if enabled {
                    *seen.entry(discriminant(&state)).or_default() += 1;
                    assert_eq!(
                        state == Coverage::Complete,
                        reference.whole,
                        "{context}: family {family} says {state:?}"
                    );
                } else {
                    assert_ne!(state, Coverage::Overflowed, "{context}");
                }
                if state != Coverage::Complete {
                    continue;
                }
                // The validation rule covers no static reject, and does not
                // track routes a blocking limit withheld.
                if enabled || matches!(limits, Limits::None | Limits::Ceiling) {
                    let covered = reference
                        .standing
                        .iter()
                        .filter(|(_, (_, verdict))| enabled || *verdict != Verdict::Denied);
                    assert_eq!(
                        kept.keys().collect::<Vec<_>>(),
                        covered.map(|(key, _)| key).collect::<Vec<_>>(),
                        "{context}: family {family} says Complete but is not exact"
                    );
                }
                let accepted: BTreeSet<Prefix> = kept
                    .keys()
                    .filter(|key| store.retained(key) == Some(true))
                    .map(|key| key.0)
                    .collect();
                let known = [f.session.known_unicast_v4, f.session.known_unicast_v6][family];
                assert_eq!(accepted.len(), known, "{context}: accepted in Adj-RIB-In");
            }
            let store = f.session.validation_retention.as_ref().unwrap();
            assert_eq!(store.len().1, rejects, "{context}: live reject charge");
        }
    }
    for state in [
        Coverage::Missing,
        Coverage::Refilling,
        Coverage::Partial(PrePolicyGap::LimitWithheld),
        Coverage::Complete,
        Coverage::Overflowed,
    ] {
        assert!(
            seen.get(&discriminant(&state)).copied().unwrap_or(0) > 100,
            "{state:?} was hardly exercised: {seen:?}"
        );
    }
    assert!(rollovers > 20, "only {rollovers} window rollovers");
    assert!(sweeping > 1000, "only {sweeping} steps inside a sweep");
    assert!(replays > 50, "only {replays} replays ran");
    assert!(
        late_replays > 20,
        "only {late_replays} replays of partial input"
    );
    assert!(
        changed > 50,
        "only {changed} policy changes moved a verdict"
    );
    assert!(dropped_denials > 50, "only {dropped_denials} denials left");
}
