//! An import policy change over kept input: the session re-evaluates what it
//! holds, and asks the peer only when that is not everything.

use super::sweep::{fill, mid_sweep, nth, store};
use super::*;
use crate::PeerCommandError;
use crate::handle::{ImportPolicyInstall, RefreshAnswer};
use crate::session::validation_retention::REPLAY_CHUNK;

/// Deny these prefixes and permit the rest.
pub(super) fn deny(denied: &[Prefix]) -> PolicyChain {
    import_chain(
        denied
            .iter()
            .map(|&prefix| PolicyStatement {
                prefix: Some(prefix),
                match_rpki_validation: None,
                ..deny_invalid_statement(true)
            })
            .collect(),
    )
}

pub(super) fn owed(session: &PeerSession) -> bool {
    session.gr_retained_connection.import_retention_claim()
}

impl Fixture {
    /// Install a changed import chain, as the peer manager does first.
    pub(super) async fn install(&mut self, chain: PolicyChain) -> Result<(), PeerCommandError> {
        let (reply, answer) = oneshot::channel();
        let _ = self
            .session
            .handle_command(PeerCommand::UpdateImportPolicy {
                policy: Some(Box::new(chain)),
                limits: None,
                install: ImportPolicyInstall::Change,
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await;
        answer.await.unwrap()
    }

    /// Ask for one family's replay, as it does second.
    pub(super) async fn replay(&mut self, family: (Afi, Safi)) -> Result<(), PeerCommandError> {
        self.replay_family(family, false).await.map(|_| ())
    }

    /// Ask only for a replay the connection still owes, as a changed import
    /// chain does.
    async fn replay_owed(
        &mut self,
        family: (Afi, Safi),
    ) -> Result<RefreshAnswer, PeerCommandError> {
        self.replay_family(family, true).await
    }

    async fn replay_family(
        &mut self,
        (afi, safi): (Afi, Safi),
        only_if_owed: bool,
    ) -> Result<RefreshAnswer, PeerCommandError> {
        let (reply, answer) = oneshot::channel();
        let _ = self
            .session
            .handle_command(PeerCommand::SendRouteRefresh {
                afi,
                safi,
                replay_retained: true,
                only_if_owed,
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await;
        answer.await.unwrap()
    }
}

/// `pages` pages of IPv4 routes, kept as accepted.
async fn table(pages: usize, configure: impl FnOnce(&mut TransportConfig)) -> Fixture {
    let mut f = retaining(configure).await;
    fill(&mut f.session, Afi::Ipv4, 0..pages * REPLAY_CHUNK);
    f
}

/// Both directions of a changed verdict reach the RIB, in both families, with
/// nothing on the wire. The change owes its replay until the last route.
#[tokio::test]
async fn a_changed_chain_runs_over_kept_input_without_the_peer() {
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    f.session
        .process_update(ipv6_announce(v6_prefix(1), 0))
        .await;
    let v6 = Prefix::V6(v6_prefix(1));
    let [valid, invalid] = [VALID, INVALID].map(|addr| Prefix::V4(prefix(addr)));
    assert_eq!(f.rib_routes().0, vec![valid, v6]);

    f.install(deny(&[valid, v6])).await.unwrap();
    assert!(owed(&f.session));
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    assert_eq!(f.rib_routes(), (vec![], vec![]), "left to the run loop");
    assert!(owed(&f.session));
    f.drain().await;
    let (announced, withdrawn) = f.rib_routes();
    assert_eq!(announced, vec![invalid]);
    assert_eq!(BTreeSet::from_iter(withdrawn), BTreeSet::from([valid, v6]));
    assert_eq!(f.retained(VALID), Some(false));
    assert_eq!(f.retained(INVALID), Some(true));
    assert!(!owed(&f.session), "every route went through the new chain");
    f.assert_wire_silent().await;
}

#[tokio::test]
async fn otc_rs_client_replay_and_refresh_do_not_restore_a_leak() {
    let mut f = retaining(|config| config.peer.local_role = Some(BgpRole::RouteServerClient)).await;
    let valid = Prefix::V4(prefix(VALID));
    let member = Prefix::V4(prefix(OTHER));
    let leak = || {
        UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: prefix(VALID),
            }],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![64512])],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
                PathAttribute::OnlyToCustomer(64512),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    };
    f.announce(VALID).await;
    f.announce(OTHER).await;
    assert_eq!(f.rib_routes().0, [valid, member]);
    f.session.process_update(leak()).await;
    assert_eq!(f.rib_routes(), (vec![], vec![valid]));
    assert_eq!(f.retained(VALID), None);

    // A policy edit replays the other route, but cannot resurrect the replacement.
    f.install(deny(&[member])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.drain().await;
    assert_eq!(f.rib_routes(), (vec![], vec![member]));
    f.install(deny(&[])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.drain().await;
    assert_eq!(f.rib_routes(), (vec![member], vec![]));

    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session.process_update(leak()).await;
    f.announce(OTHER).await;
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.finish_sweep().await;
    assert_eq!(f.rib_routes(), (vec![member], vec![]));
    assert_eq!(f.retained(VALID), None);
    assert_eq!(f.retained(OTHER), Some(true));
}

/// Input that is not everything the Adj-RIB-In was made from never stands in
/// for the peer: a request goes out, no route is re-evaluated and none is
/// withdrawn. An operator's soft reset asks the peer even when it is complete.
#[tokio::test]
async fn incomplete_input_asks_the_peer_and_touches_no_route() {
    async fn asks(f: &mut Fixture, gap: &str) {
        f.rib_routes();
        f.install(deny(&[])).await.unwrap();
        f.replay(V4).await.unwrap();
        assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4), "{gap}");
        assert!(!f.session.revalidation_pending(), "{gap}");
        assert_eq!(f.rib_routes(), (vec![], vec![]), "{gap}");
        assert!(owed(&f.session), "{gap}: the peer's replay settles it");
    }

    let mut f = retaining(|config| config.retain_pre_policy = false).await;
    f.announce(VALID).await;
    f.session.set_retain_pre_policy(true);
    for _ in [V4, V6] {
        f.next_refresh_request().await;
    }
    f.announce(OTHER).await;
    asks(&mut f, "started late").await;

    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    asks(&mut f, "refreshing").await;

    let mut f = mid_sweep(2, |_| {}).await;
    asks(&mut f, "sweeping").await;

    let mut f = retaining(|config| config.retain_pre_policy = false).await;
    f.session.set_retain_pre_policy(true);
    for _ in [V4, V6] {
        f.next_refresh_request().await;
    }
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    f.session.elapse_refresh_windows_for_test();
    f.session.expire_refresh_accounting_windows().unwrap();
    asks(&mut f, "refresh timed out").await;

    for (action, gap) in [
        (MaxPrefixAction::Block, "limit withheld"),
        (MaxPrefixAction::Warning, "ceiling exceeded"),
    ] {
        let mut f = retaining(|config| {
            config.max_prefix_action = action;
            config.max_prefixes_received_ipv4 = Some(1);
        })
        .await;
        f.announce(VALID).await;
        f.announce(OTHER).await;
        asks(&mut f, gap).await;
    }

    let mut f = retaining(|config| config.peer.graceful_restart = true).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    negotiated.peer_route_refresh = true;
    negotiated.peer_restart_state = true;
    negotiated.peer_gr_families = vec![rustbgpd_wire::GracefulRestartFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: true,
    }];
    install_test_negotiated_session(&mut f.session, negotiated);
    f.announce(VALID).await;
    asks(&mut f, "graceful restart").await;

    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.session.answer_route_refresh(V4.0, V4.1, false).unwrap();
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    assert!(!f.session.revalidation_pending());
}

/// Without Route Refresh, a peer's import policy can change exactly when every
/// family that would need one is kept whole.
#[tokio::test]
async fn a_peer_without_route_refresh_can_change_policy_when_all_input_is_kept() {
    fn without_refresh(session: &mut PeerSession, families: &[(Afi, Safi)]) {
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = families.to_vec();
        install_test_negotiated_session(session, negotiated);
    }
    async fn refused(f: &mut Fixture, why: &str) {
        let before = f.session.import_policy.clone();
        assert!(!f.session.import_replay_available(), "{why}");
        let change = deny(&[Prefix::V4(prefix(OTHER))]);
        assert!(
            matches!(
                f.install(change).await,
                Err(PeerCommandError::RouteRefreshUnsupported)
            ),
            "{why}"
        );
        assert!(f.session.import_policy == before, "{why}: chain unchanged");
        assert!(!f.session.revalidation_pending(), "{why}");
    }
    let valid = Prefix::V4(prefix(VALID));
    let mut f = retaining(|_| {}).await;
    without_refresh(&mut f.session, &[V4, V6]);
    f.announce(VALID).await;
    f.rib_routes();
    assert!(f.session.import_replay_available());
    f.install(deny(&[valid])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    f.drain().await;
    assert_eq!(f.rib_routes(), (vec![], vec![valid]));
    assert!(!owed(&f.session));

    without_refresh(&mut f.session, &[V4]);
    assert!(f.session.import_replay_available());
    assert!(matches!(
        f.replay(V6).await,
        Err(PeerCommandError::FamilyNotNegotiated { .. })
    ));
    without_refresh(&mut f.session, &[V4, (Afi::Ipv4, Safi::FlowSpec)]);
    refused(&mut f, "another family").await;
    without_refresh(&mut f.session, &[V4, V6]);
    f.session.begin_refresh_accounting(V4.0, V4.1);
    refused(&mut f, "one family incomplete").await;
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.finish_sweep().await;
    assert!(f.session.import_replay_available());
    f.session.set_retain_pre_policy(false);
    refused(&mut f, "the setting off").await;
}

/// With Graceful Restart off here, no route outlives its connection, so a
/// policy change need not wait for a restarted peer's End-of-RIB.
#[tokio::test]
async fn a_restarted_peer_replays_locally_when_graceful_restart_is_off_here() {
    let mut f = retaining(|config| config.peer.graceful_restart = false).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    negotiated.peer_restart_state = true;
    negotiated.peer_gr_families = [V4, V6]
        .map(|(afi, safi)| rustbgpd_wire::GracefulRestartFamily {
            afi,
            safi,
            forwarding_preserved: true,
        })
        .to_vec();
    install_test_negotiated_session(&mut f.session, negotiated);
    f.announce(VALID).await;
    f.rib_routes();

    let valid = Prefix::V4(prefix(VALID));
    f.install(deny(&[valid])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.drain().await;
    assert_eq!(f.rib_routes(), (vec![], vec![valid]));
}

/// Families other than IPv4 and IPv6 unicast are not kept.
#[tokio::test]
async fn another_family_still_asks_the_peer() {
    let mut f = retaining(|_| {}).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, (Afi::Ipv4, Safi::FlowSpec)];
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut f.session, negotiated);
    f.replay((Afi::Ipv4, Safi::FlowSpec)).await.unwrap();
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    assert!(!f.session.revalidation_pending());
}

/// A chain that arrives mid-replay is applied to every route, those the replay
/// had passed included.
#[tokio::test]
async fn a_second_change_mid_replay_starts_over() {
    let mut f = table(3, |_| {}).await;
    let [first, last] = [0, 3 * REPLAY_CHUNK - 1].map(|index| nth(Afi::Ipv4, index).0);
    f.install(deny(&[last])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.session.advance_retention(true).await;
    assert_eq!(f.rib_routes().0.len(), REPLAY_CHUNK, "one page a turn");

    f.install(deny(&[first])).await.unwrap();
    f.session.advance_retention(true).await;
    let (announced, withdrawn) = f.rib_routes();
    assert_eq!(announced.len(), REPLAY_CHUNK - 1, "from the first route on");
    assert_eq!(withdrawn, vec![first]);
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    f.drain().await;
    assert_eq!(f.rib_routes().0.last(), Some(&last));
    assert!(!owed(&f.session));
}

/// A replay that finishes between a second install and its request ran partly
/// through the first chain, so it proves nothing.
#[tokio::test]
async fn an_older_replay_does_not_settle_a_newer_change() {
    let mut f = table(2, |_| {}).await;
    f.install(deny(&[])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    f.session.advance_retention(true).await;
    f.install(deny(&[nth(Afi::Ipv4, 0).0])).await.unwrap();
    f.drain().await;
    assert!(owed(&f.session));
}

/// The peer keeps sending during a replay. What it withdraws is not brought
/// back.
#[tokio::test]
async fn a_withdrawal_during_a_replay_stands() {
    let mut f = table(2, |_| {}).await;
    f.install(deny(&[])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.session.advance_retention(true).await;
    f.rib_routes();
    let gone = nth(Afi::Ipv4, 2 * REPLAY_CHUNK - 1);
    f.session.process_update(model_withdraw(gone, false)).await;
    f.drain().await;
    let (announced, _) = f.rib_routes();
    assert_eq!(announced.len(), REPLAY_CHUNK - 1);
    assert!(!announced.contains(&gone.0));
    assert!(store(&f).retained(&gone).is_none());
}

/// A refresh the peer starts mid-replay takes over: the replay skips routes
/// not re-sent yet, and only the peer's end marker settles the change.
#[tokio::test]
async fn a_refresh_mid_replay_takes_over() {
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.announce(OTHER).await;
    f.install(deny(&[])).await.unwrap();
    f.replay(V6).await.unwrap();
    f.replay(V4).await.unwrap();
    f.rib_routes();
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.drain().await;
    assert_eq!(f.rib_routes(), (vec![], vec![]), "neither is confirmed yet");
    assert!(owed(&f.session));
    f.announce(VALID).await;
    f.session.end_refresh_accounting(V4.0, V4.1);
    assert!(!owed(&f.session));
    f.finish_sweep().await;
    assert_eq!(f.retained(OTHER), None);
}

/// Kept input dropped mid-replay leaves the rest of it to the peer.
#[tokio::test]
async fn an_overflow_mid_replay_asks_the_peer_for_the_rest() {
    let bound = u32::try_from(2 * REPLAY_CHUNK).unwrap();
    let mut f = table(2, |config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
        config.max_prefixes_received_ipv4 = Some(bound);
    })
    .await;
    f.install(deny(&[])).await.unwrap();
    f.replay(V6).await.unwrap();
    f.replay(V4).await.unwrap();
    f.session.advance_retention(true).await;
    f.announce(VALID).await;
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Overflowed);
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    f.drain().await;
    assert!(owed(&f.session));
}

/// A peer that cannot send the dropped input again is reset: the change was
/// acknowledged, and nothing else would take the rest of its routes off the old
/// chain. An overflow that costs no replay leaves the session alone, as does
/// one the peer can make good.
///
/// Mutant: logging the loss and going on.
#[tokio::test]
async fn an_overflow_that_loses_a_replay_for_good_resets_the_session() {
    let bound = u32::try_from(2 * REPLAY_CHUNK).unwrap();
    for (refresh, replaying, resets) in [
        (false, true, true),
        (false, false, false),
        (true, true, false),
    ] {
        let mut f = table(2, |config| {
            config.max_prefix_action = MaxPrefixAction::Warning;
            config.max_prefixes_received_ipv4 = Some(bound);
        })
        .await;
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![V4];
        negotiated.peer_route_refresh = refresh;
        install_test_negotiated_session(&mut f.session, negotiated);
        f.install(deny(&[])).await.unwrap();
        f.replay(V4).await.unwrap();
        f.session.advance_retention(true).await;
        if !replaying {
            f.drain().await;
        }
        f.announce(VALID).await;
        assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Overflowed);
        f.drain().await;
        assert_eq!(f.session.fsm.state() != SessionState::Established, resets);
        if refresh {
            assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
        } else if resets {
            let message = read_single_bgp_message(&mut f.server).await;
            let Message::Notification(sent) = message else {
                panic!("expected a NOTIFICATION, got {message:?}");
            };
            assert_eq!(sent.code, NotificationCode::Cease);
            assert_eq!(sent.subcode, cease_subcode::ADMINISTRATIVE_RESET);
            assert!(!f.session.stop_requested, "the session comes back");
            assert!(!f.session.revalidation_pending());
        } else {
            f.assert_wire_silent().await;
        }
    }
}

/// Losing one family's input is no reason to reset a session that still has
/// everything a lookup in the other family needs.
///
/// Mutant: an unfinished lookup counted for both families.
#[tokio::test]
async fn an_overflow_in_the_family_a_lookup_does_not_reach_keeps_the_session() {
    let mut f = table(2, |config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
        config.max_prefixes_received_ipv6 = Some(1);
    })
    .await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    install_test_negotiated_session(&mut f.session, negotiated);
    f.session
        .process_update(ipv6_announce(v6_prefix(1), 0))
        .await;
    let ipv4 = VrpEntry {
        prefix: "0.0.0.0".parse().unwrap(),
        prefix_len: 0,
        max_len: 32,
        origin_asn: 65002,
    };
    f.session.revalidate_import(&changed_vrps(vec![ipv4]));
    f.rib_routes();
    f.session
        .process_update(ipv6_announce(v6_prefix(2), 0))
        .await;
    assert_eq!(coverage(&f.session, Afi::Ipv6), Coverage::Overflowed);
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    let mut replayed = f.rib_routes().0;
    replayed.retain(|prefix| matches!(prefix, Prefix::V4(_)));
    assert_eq!(replayed.len(), 2 * REPLAY_CHUNK, "the lookup went on");
}

/// Validation data that changes faster than one pass takes does not hold a
/// policy change back, in either family: the pass under way ends, and one more
/// follows for the data that arrived since.
///
/// Mutant: every request starting the family over.
#[tokio::test]
async fn validation_changes_do_not_starve_a_policy_change() {
    let mut f = table(3, |_| {}).await;
    f.session
        .process_update(ipv6_announce(v6_prefix(1), 0))
        .await;
    let last = nth(Afi::Ipv4, 3 * REPLAY_CHUNK - 1).0;
    let v6 = Prefix::V6(v6_prefix(1));
    f.rib_routes();
    f.install(deny(&[last, v6])).await.unwrap();
    let mut turns = 0;
    while owed(&f.session) {
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        f.session.advance_retention(true).await;
        f.rib_routes();
        turns += 1;
        assert!(turns <= 10, "one pass of each family is due by now");
    }
    for denied in [last, v6] {
        assert_eq!(store(&f).retained(&(denied, 0)), Some(false));
    }

    // Whatever a request arrived too late for is run once more.
    f.drain().await;
    f.rib_routes();
    f.replay(V4).await.unwrap();
    f.session.advance_retention(true).await;
    f.replay(V4).await.unwrap();
    f.replay(V4).await.unwrap();
    f.drain().await;
    assert_eq!(f.rib_routes().0.len(), 2 * (3 * REPLAY_CHUNK - 1));
}

/// A connection that ends mid-replay leaves rows of two chains behind, so
/// graceful restart must not keep them. The next session starts clean.
#[tokio::test]
async fn a_session_that_ends_mid_replay_still_owes_it() {
    let mut f = table(2, |_| {}).await;
    f.install(deny(&[])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.session.advance_retention(true).await;
    assert!(owed(&f.session));
    f.session.drive_fsm(Event::TcpConnectionFails).await;
    assert!(!f.session.revalidation_pending());
    assert_eq!(store(&f).len().0, 0);
    assert!(store(&f).is_complete());
    assert!(f.session.gr_retained_connection.get().is_none());
}

/// One reload can change the policy and turn the setting off. The kept input
/// stays until the replay that needs it is over, then goes, or shrinks to
/// what the RPKI rule keeps.
#[tokio::test]
async fn the_setting_turned_off_mid_replay_lets_it_finish() {
    for validating in [false, true] {
        let mut f = table(2, |config| config.local_revalidation = validating).await;
        let first = nth(Afi::Ipv4, 0).0;
        let chain = if validating {
            static_deny(&[first])
        } else {
            deny(&[first])
        };
        f.install(chain).await.unwrap();
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        f.session.set_retain_pre_policy(false);
        assert_eq!(store(&f).len().0, 2 * REPLAY_CHUNK);
        assert!(owed(&f.session));
        f.drain().await;
        assert!(!owed(&f.session));
        let (announced, _) = f.rib_routes();
        assert_eq!(announced.len(), 2 * REPLAY_CHUNK - 1);
        assert!(!announced.contains(&first));
        assert_eq!(f.session.validation_retention.is_some(), validating);
        if validating {
            assert_eq!(store(&f).len(), (2 * REPLAY_CHUNK - 1, 0));
        }
        f.assert_wire_silent().await;
    }
}

/// The input an overflow drops can be the last a turned-off setting waited
/// for. The other family's goes too.
///
/// Mutant: settling the setting only after a replay turn.
#[tokio::test]
async fn an_overflow_ends_the_wait_of_a_setting_turned_off() {
    let mut f = table(2, |config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
        config.max_prefixes_received_ipv4 = Some(u32::try_from(2 * REPLAY_CHUNK).unwrap());
    })
    .await;
    f.session
        .process_update(ipv6_announce(v6_prefix(1), 0))
        .await;
    f.install(deny(&[])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.session.advance_retention(true).await;
    f.session.set_retain_pre_policy(false);
    f.announce(VALID).await;
    f.drain().await;
    assert!(f.session.validation_retention.is_none());
}

/// With the setting off and no RPKI re-evaluation a session has no store at
/// all, and a chain change asks the peer as before.
#[tokio::test]
async fn the_setting_off_keeps_nothing_and_asks_the_peer() {
    let mut f = retaining(|config| config.retain_pre_policy = false).await;
    f.announce(VALID).await;
    f.install(deny(&[])).await.unwrap();
    f.replay(V4).await.unwrap();
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    assert!(f.session.validation_retention.is_none());
    assert!(!f.session.revalidation_pending() && !f.session.retention_sweeping());
}

#[tokio::test]
async fn only_the_primary_publishes_retention_before_establishment() {
    let metrics = BgpMetrics::new();
    let gauge = || {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_import_retained_routes")
            .map(|family| family.get_metric()[0].get_gauge().get_value())
    };
    let (mut primary, _rx) =
        make_test_session_with_metrics_and_identity(metrics.clone(), SessionIdentity::primary(1));
    primary.set_retain_pre_policy(true);
    primary.begin_retention_turn();
    assert_eq!(gauge(), Some(0.0));
    metrics.set_import_retained_routes(&primary.peer_label, Some(7));
    let (mut candidate, _rx) = make_test_session_with_metrics_and_identity(
        metrics.clone(),
        SessionIdentity::inbound_candidate(2),
    );
    candidate.set_retain_pre_policy(true);
    candidate.begin_retention_turn();
    candidate.set_retain_pre_policy(false);
    candidate.begin_retention_turn();
    drop(candidate);
    assert_eq!(gauge(), Some(7.0));
    primary.set_retain_pre_policy(false);
    primary.begin_retention_turn();
    assert_eq!(gauge(), None);
}

#[tokio::test]
async fn replacement_disables_retention_before_its_first_open() {
    let metrics = BgpMetrics::new();
    let (mut session, _rx) =
        make_test_session_with_metrics_and_identity(metrics.clone(), SessionIdentity::primary(2));
    // The prior actor published zero. The replacement inherited the config,
    // but has not published a count itself.
    metrics.set_import_retained_routes(&session.peer_label, Some(0));
    session.config.retain_pre_policy = true;
    session.apply_configured_retention();
    session.set_retain_pre_policy(false);
    assert!(
        !metrics
            .registry()
            .gather()
            .iter()
            .any(|f| f.name() == "bgp_import_retained_routes")
    );
}
/// The gauge follows the store and exists only with the setting on.
#[tokio::test]
async fn the_gauge_follows_the_setting() {
    fn is(session: &mut PeerSession, expected: Option<f64>) {
        session.publish_retained_routes();
        let families = session.metrics.registry().gather();
        let found = families
            .iter()
            .find(|family| family.name() == "bgp_import_retained_routes")
            .map(|family| {
                assert_eq!(family.get_metric().len(), 1);
                family.get_metric()[0].get_gauge().get_value()
            });
        assert!(found == expected, "{found:?}, expected {expected:?}");
    }
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    is(&mut f.session, Some(2.0));
    // A refresh that ends without them ends them, before the sweep.
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session.end_refresh_accounting(V4.0, V4.1);
    is(&mut f.session, Some(0.0));
    f.session.set_retain_pre_policy(false);
    is(&mut f.session, None);

    let mut f = retaining(|config| {
        config.retain_pre_policy = false;
        config.local_revalidation = true;
    })
    .await;
    f.announce(VALID).await;
    assert_eq!(f.retained(VALID), Some(true));
    is(&mut f.session, None);

    // A replay under way keeps the store a little longer, but not the series.
    let mut f = table(2, |_| {}).await;
    f.install(deny(&[])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.session.set_retain_pre_policy(false);
    f.session.begin_retention_turn();
    assert_eq!(store(&f).held(V4.0), 2 * REPLAY_CHUNK);
    is(&mut f.session, None);
}

/// Losing the first family's coverage before the refresh command arrives
/// leaves the other family fully replayable and the connection established.
#[tokio::test]
async fn unasked_family_overflow_does_not_discard_the_other_family() {
    let mut f = table(2, |config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
        config.max_prefixes_received_ipv4 = Some(u32::try_from(2 * REPLAY_CHUNK).unwrap());
    })
    .await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    negotiated.peer_route_refresh = false;
    install_test_negotiated_session(&mut f.session, negotiated);
    assert!(f.session.import_replay_available());
    let v6 = Prefix::V6(v6_prefix(1));
    f.session
        .process_update(ipv6_announce(v6_prefix(1), 0))
        .await;
    assert_eq!(f.rib_routes().0, vec![v6]);
    f.install(deny(&[v6])).await.unwrap();
    let _ = f.session.gr_retained_connection.commit_import_claim();
    f.announce(VALID).await;
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Overflowed);
    assert!(!f.session.import_data_replay_available());
    assert!(!f.session.import_replay_awaits_end_of_rib());
    assert!(!f.rib_routes().1.contains(&v6));
    assert!(matches!(
        f.replay_owed(V4).await,
        Err(PeerCommandError::RouteRefreshUnsupported)
    ));
    assert_eq!(f.replay_owed(V6).await.unwrap(), RefreshAnswer::KeptRoutes);
    f.drain().await;
    assert!(f.rib_routes().1.contains(&v6));
    assert_eq!(
        f.replay_owed(V6).await.unwrap(),
        RefreshAnswer::NothingToSend,
        "IPv6 finished its owed replay"
    );
    assert!(
        f.session
            .gr_retained_connection
            .import_replay_owed(|family| family == V4),
        "IPv4 still owes its refresh"
    );
    assert!(
        !f.session
            .gr_retained_connection
            .import_replay_owed(|family| family == V6)
    );
}
