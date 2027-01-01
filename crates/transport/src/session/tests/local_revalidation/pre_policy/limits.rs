//! Kept input together with prefix limits. Import policy runs over it in an
//! order of our own, so for a while old and new results are accepted together.

use rustbgpd_fsm::SessionState;
use rustbgpd_policy::NamedPolicy;
use rustbgpd_policy::datasets::{DatasetBindings, DatasetHandle, DatasetKind};
use rustbgpd_policy::rpol::{RpolFile, parse_dataset_text};
use rustbgpd_policy::sets::SetStore;

use super::replay::{deny, owed};
use super::sweep::{fill, nth};
use super::*;
use crate::PeerCommandError;
use crate::handle::{ImportLimits, ImportPolicyInstall};
use crate::session::MaxPrefixScope;
use crate::session::tests::max_prefix::add_path_receive_attempts;
use crate::session::validation_retention::{
    REPLAY_CHUNK, ROOM_PROBES, SIBLING_VISITS, ValidationRetention,
};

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

/// The same with Add-Path receive.
fn without_refresh_for_paths(session: &mut PeerSession) {
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated.peer_route_refresh = false;
    negotiated.peer_enhanced_route_refresh = false;
    install_test_negotiated_session(session, negotiated);
}

/// When what the limits allow during a replay ends.
fn deadline(session: &PeerSession) -> Option<tokio::time::Instant> {
    let allowance = session.import_allowance.as_ref()?;
    (!allowance.expired).then_some(allowance.deadline)
}

/// What the run loop does if that time has come.
async fn expire(session: &mut PeerSession) -> bool {
    let due = deadline(session).is_some_and(|at| at <= tokio::time::Instant::now());
    if due {
        session.expire_import_allowance().await;
    }
    due
}

/// Change the action to `"shutdown"`, and nothing else.
async fn stop_at_limits(session: &mut PeerSession) {
    set_limits(session, |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
    })
    .await;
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
                ticket: crate::CommandTicket::default(),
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
            deadline(&self.session).is_none(),
            "{why}: the limits apply as configured again"
        );
    }
}

/// Lowering a blocking limit leaves existing slots in place. A replacement
/// must keep its slot and its new input, even when the peer also withdraws it.
async fn body_replacement(received: bool, denied: bool, med: u32) {
    let chain = if denied { deny(&[v4(ONE)]) } else { deny(&[]) };
    let mut f = limited(MaxPrefixAction::Block, 2, chain).await;
    let bound = |config: &mut TransportConfig, limit| {
        if received {
            config.max_prefixes_received_ipv4 = Some(limit);
        } else {
            config.max_prefixes_ipv4 = Some(limit);
        }
    };
    if received {
        set_limits(&mut f.session, |config| bound(config, 2)).await;
    }
    for addr in [ONE, TWO] {
        f.session
            .process_update(model_announce(
                (v4(addr), 0),
                Announcement::default(),
                false,
            ))
            .await;
    }
    f.rib_routes();
    set_limits(&mut f.session, |config| bound(config, 1)).await;
    let key = (v4(ONE), 0);
    let replacement = Announcement {
        withdrawn: true,
        med,
        ..Announcement::default()
    };
    f.session
        .process_update(model_announce(key, replacement, false))
        .await;
    f.drain().await;
    let (up, down) = f.rib_routes();
    assert!(down.is_empty(), "{down:?}");
    assert_eq!(up, if denied { vec![] } else { vec![v4(ONE)] });
    for restore in [false, true] {
        if restore {
            set_limits(&mut f.session, |config| bound(config, 2)).await;
            f.drain().await;
        }
        assert_eq!(f.session.received_unicast_v4(), 2);
        assert_eq!(f.session.known_unicast_v4, 2 - usize::from(denied));
        assert_eq!(stored(&f.session, 0)[&key], (med, !denied));
    }
    assert_eq!(f.rib_routes(), (vec![], vec![]), "no readmission on undo");
}

#[tokio::test]
async fn body_repeat_above_the_accepted_limit_keeps_its_slot() {
    body_replacement(false, false, 0).await;
}

#[tokio::test]
async fn body_replacement_above_the_accepted_limit_updates_the_route() {
    body_replacement(false, false, 42).await;
}

#[tokio::test]
async fn body_replacement_above_the_received_limit_keeps_the_input() {
    body_replacement(true, false, 42).await;
}

#[tokio::test]
async fn body_repeat_above_the_received_limit_keeps_a_denial() {
    body_replacement(true, true, 0).await;
}

#[tokio::test]
async fn body_replacement_keeps_an_id_admitted_under_warning() {
    let mut f = limited(MaxPrefixAction::Warning, 10, deny(&[])).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    let p = v4(ONE);
    for id in [1, 2] {
        f.announce_path((p, id), 1).await;
    }
    assert_eq!(f.delivered_paths(p), [1, 2]);
    set_limits(&mut f.session, |c| {
        c.max_prefix_action = MaxPrefixAction::Block;
    })
    .await;
    let replacement = Announcement {
        withdrawn: true,
        med: 2,
        ..Announcement::default()
    };
    f.session
        .process_update(model_announce((p, 2), replacement, true))
        .await;
    f.drain().await;
    assert_eq!(f.session.counted_paths(p), 2);
    assert_eq!(f.retained_path(ONE, 2), Some(true));
    assert_eq!(f.rib_routes(), (vec![p], vec![]));
}

#[tokio::test]
async fn mixed_body_withdraws_only_unmatched_prefixes_and_path_ids() {
    let mut f = limited(MaxPrefixAction::Block, 10, deny(&[])).await;
    negotiate(&mut f.session, true, true);
    let entry = |addr, path_id| Ipv4NlriEntry {
        prefix: prefix(addr),
        path_id,
    };
    let keep = entry(ONE, 1);
    let sibling = entry(ONE, 2);
    let other = entry(TWO, 1);
    for key in [keep, sibling, other] {
        f.announce_path((Prefix::V4(key.prefix), key.path_id), 1)
            .await;
    }
    f.rib_routes();
    let update = UpdateMessage::build(
        &[entry(THREE, 3), keep],
        &[other, keep, sibling, keep],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        true,
        Ipv4UnicastMode::Body,
    );
    f.session.process_update(update).await;
    let RibUpdate::RoutesReceived { withdrawn, .. } = f.rib_rx.try_recv().unwrap() else {
        panic!("expected a mixed update");
    };
    assert_eq!(withdrawn, [(v4(TWO), 1), (v4(ONE), 2)]);
    assert_eq!(f.retained_path(ONE, 1), Some(true));
    assert_eq!(f.retained_path(ONE, 2), None);
    assert_eq!(f.retained_path(TWO, 1), None);
    assert_eq!(f.retained_path(THREE, 3), Some(true));
}

/// RFC 4760 §3 leaves this overlap undefined. One of each attribute
/// is not a duplicate attribute under RFC 7606 §3(g). Preserve MP ordering.
#[tokio::test]
async fn mp_unreach_still_releases_the_slot_before_mp_reach() {
    let mut f = limited(MaxPrefixAction::Block, 2, deny(&[])).await;
    set_limits(&mut f.session, |c| c.max_prefixes_received_ipv6 = Some(2)).await;
    let [p, q] = [0, 1].map(|index| nth(Afi::Ipv6, index));
    for key in [p, q] {
        f.session
            .process_update(model_announce(key, Announcement::default(), false))
            .await;
    }
    f.rib_routes();
    set_limits(&mut f.session, |c| c.max_prefixes_received_ipv6 = Some(1)).await;
    let replacement = Announcement {
        withdrawn: true,
        med: 1,
        ..Announcement::default()
    };
    f.session
        .process_update(model_announce(p, replacement, false))
        .await;
    f.drain().await;
    assert_eq!(f.rib_routes(), (vec![], vec![p.0]));
    assert_eq!(f.session.received_unicast_v6(), 1);
    assert_eq!(f.session.fsm.state(), SessionState::Established);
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

/// The replay does not renew an allowance that ran out, though the session was
/// within its limits then.
#[tokio::test]
async fn an_unfinished_replay_gets_no_second_allowance() {
    for lower_aggregate in [false, true] {
        let mut f = limited(MaxPrefixAction::Shutdown, 1, deny(&[v4(TWO)])).await;
        f.announce(ONE).await;
        tokio::time::pause();
        f.install(deny(&[v4(ONE)])).await.unwrap();
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
        assert!(expire(&mut f.session).await);
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        // Another edit does not renew it either.
        let mut limits = ImportLimits::from(&f.session.config);
        limits.max_prefixes = lower_aggregate.then_some(0);
        f.install_with(deny(&[v4(ONE)]), limits).await.unwrap();
        if !lower_aggregate {
            f.replay(V4).await.unwrap();
            f.replay(V6).await.unwrap();
            f.announce(TWO).await;
        }
        assert_eq!(f.session.fsm.state(), SessionState::Idle);
        tokio::time::resume();
    }
}

/// A refresh in which the count drops below the bound ends the reported
/// episode. It starts again if routes are still withheld after that.
#[tokio::test]
async fn a_refresh_leaves_the_reported_episode_right() {
    let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
    negotiate(&mut f.session, true, false);
    f.announce(ONE).await;
    f.announce(TWO).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session
        .process_update(model_withdraw((v4(ONE), 0), false))
        .await;
    for route in [TWO, THREE, [10, 9, 0, 0]] {
        f.announce(route).await;
    }
    f.session
        .process_update(model_withdraw((v4(TWO), 0), false))
        .await;
    let reported = |f: &Fixture| f.session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4);
    assert!(!reported(&f));
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.drain().await;
    assert_eq!(f.session.known_unicast_v4, 1);
    assert!(reported(&f), "one more is withheld");
}

/// One change makes `shutdown` the action and swaps which kept route is
/// accepted, while a received-prefix limit withholds a third. The peer sends
/// the one now allowed before the replay starts.
#[tokio::test]
async fn an_announcement_after_a_switch_to_shutdown_keeps_the_session() {
    let mut f = limited(MaxPrefixAction::Block, 1, deny(&[v4(ONE)])).await;
    set_limits(&mut f.session, |config| {
        config.max_prefixes_received_ipv4 = Some(2);
    })
    .await;
    for route in [ONE, TWO, THREE] {
        f.announce(route).await;
    }
    assert_eq!(
        coverage(&f.session, Afi::Ipv4),
        Coverage::Partial(PrePolicyGap::LimitWithheld)
    );
    let mut limits = ImportLimits::from(&f.session.config);
    limits.max_prefix_action = MaxPrefixAction::Shutdown;
    f.install_with(deny(&[v4(TWO)]), limits).await.unwrap();
    f.announce(ONE).await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    f.finish().await;
    f.survives(1, "the new policy accepts one route");
}

/// A refused path does not make room for the withheld paths of its prefix.
#[tokio::test]
async fn a_refused_path_at_a_full_limit_costs_no_evaluation() {
    let chain = import_chain(vec![PolicyStatement {
        match_rpki_validation: None,
        match_med_ge: Some(2),
        ..deny_invalid_statement(true)
    }]);
    let mut f = limited(MaxPrefixAction::Block, 1, chain).await;
    negotiate(&mut f.session, true, true);
    for (route, id) in [(ONE, 1), (TWO, 1), (TWO, 2)] {
        let sent = Sent {
            med: id,
            origin: 65010,
        };
        f.session
            .process_update(sent_message((v4(route), id), sent, true))
            .await;
    }
    assert_eq!(f.retained_path(TWO, 1), Some(false), "withheld");
    assert_eq!(f.retained_path(TWO, 2), Some(false), "refused");
    assert!(!f.session.revalidation_pending());
}

impl Fixture {
    async fn announce_path(&mut self, key: Key, med: u32) {
        let sent = Sent { med, origin: 65010 };
        self.session
            .process_update(sent_message(key, sent, true))
            .await;
    }

    /// Path IDs of `prefix`, in the order they reached the RIB.
    fn delivered_paths(&mut self, prefix: Prefix) -> Vec<u32> {
        let mut paths = Vec::new();
        while let Ok(message) = self.rib_rx.try_recv() {
            if let RibUpdate::RoutesReceived { announced, .. } = message {
                let of_prefix = announced.iter().filter(|route| route.prefix == prefix);
                paths.extend(of_prefix.map(|route| route.path_id));
            }
        }
        paths
    }
}

/// A replay reaches both withheld paths of a prefix, so neither is queued on
/// top once the other is accepted.
#[tokio::test]
async fn a_replay_admits_the_withheld_paths_of_a_prefix_once() {
    let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
    negotiate(&mut f.session, true, true);
    for key in [(v4(ONE), 1), (v4(TWO), 1), (v4(TWO), 2)] {
        f.announce_path(key, 1).await;
    }
    assert_eq!(f.rib_routes().0, [v4(ONE)]);
    f.install_limit(deny(&[v4(THREE)]), 2).await;
    f.finish().await;
    assert_eq!(f.delivered_paths(v4(TWO)), [1, 2]);
}

/// The replay has passed a path it had no room for when another path of the
/// prefix gets room. It is offered again.
#[tokio::test]
async fn a_replay_offers_a_withheld_path_again_once_its_prefix_is_accepted() {
    let [low, high] = [1, 2].map(|index| Prefix::V4(v4_prefix(index)));
    let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
    negotiate(&mut f.session, true, true);
    // The accepted route shares an UPDATE with the second path.
    for (key, med) in [((high, 1), 2), ((low, 1), 1), ((low, 2), 2)] {
        f.announce_path(key, med).await;
    }
    assert_eq!(f.rib_routes().0, [high]);
    f.install(deny(&[high])).await.unwrap();
    f.finish().await;
    assert_eq!(f.delivered_paths(low), [2, 1]);
}

/// The paths a replay admits leave no second replay behind it, also where a
/// page ends between two paths of a prefix.
#[tokio::test]
async fn a_replay_of_many_withheld_paths_queues_none_of_them_again() {
    let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
    negotiate(&mut f.session, true, true);
    f.announce_path((nth(Afi::Ipv4, 0).0, 1), 1).await;
    for index in 1..=3 * REPLAY_CHUNK {
        for path_id in [1, 2] {
            f.announce_path((nth(Afi::Ipv4, index).0, path_id), 1).await;
        }
    }
    f.install_limit(deny(&[v4(THREE)]), 20_000).await;
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    f.rib_routes();
    for page in 0..6 {
        f.session.advance_retention(true).await;
        assert_eq!(f.rib_routes().0.len(), REPLAY_CHUNK, "page {page}");
    }
    f.drain().await;
    assert_eq!(f.rib_routes().0.len(), 1);
}

/// A refresh replaces the path that takes up the limit. The new one gets the
/// room when the refresh ends, also when its timeout ends it.
#[tokio::test]
async fn a_refresh_that_replaces_a_path_at_the_limit_admits_the_new_one() {
    for timeout in [false, true] {
        let mut f = limited(MaxPrefixAction::Block, 10, deny(&[])).await;
        f.session.config.peer.paths_limit_receive_max = 1;
        negotiate(&mut f.session, true, true);
        f.announce_path((v4(ONE), 1), 1).await;
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.announce_path((v4(ONE), 2), 1).await;
        f.drain().await;
        assert_eq!(f.retained_path(ONE, 2), Some(false), "no room yet");
        if timeout {
            tokio::time::pause();
            tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
            f.session.expire_refresh_accounting_windows().unwrap();
            tokio::time::resume();
        } else {
            f.session.end_refresh_accounting(V4.0, V4.1);
        }
        f.finish_sweep().await;
        f.drain().await;
        assert_eq!(f.retained_path(ONE, 1), None);
        assert_eq!(f.retained_path(ONE, 2), Some(true), "timeout {timeout}");
        assert_eq!(f.delivered_paths(v4(ONE)), [1, 2]);
    }
}

/// The deadline passes when the new path has room and only waits for its turn.
#[tokio::test]
async fn a_path_with_room_at_the_deadline_keeps_the_session() {
    let by_med = |med| {
        import_chain(vec![PolicyStatement {
            match_rpki_validation: None,
            match_med_ge: Some(med),
            match_med_le: Some(med),
            ..deny_invalid_statement(true)
        }])
    };
    let mut f = limited(MaxPrefixAction::Shutdown, 10, by_med(1)).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    f.announce_path((v4(ONE), 1), 1).await;
    f.announce_path((v4(ONE), 2), 2).await;
    tokio::time::pause();
    f.install(by_med(2)).await.unwrap();
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    f.session.advance_retention(true).await;
    assert_eq!(f.session.counted_paths(v4(ONE)), 0);
    assert!(f.session.revalidation_pending());
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    assert!(expire(&mut f.session).await);
    f.drain().await;
    f.survives(1, "one path is accepted");
    assert_eq!(f.retained_path(ONE, 1), Some(true));
}

/// The policy swaps the path of every prefix, and the new ones wait for the
/// room the old ones left. A replay of the other family leaves them alone, and
/// the deadline does not look at each of them.
#[tokio::test]
async fn many_paths_that_wait_for_their_turn_cost_a_page_at_the_deadline() {
    let by_med = |med| {
        import_chain(vec![PolicyStatement {
            match_rpki_validation: None,
            match_med_ge: Some(med),
            match_med_le: Some(med),
            ..deny_invalid_statement(true)
        }])
    };
    for prefixes in [REPLAY_CHUNK, 2 * REPLAY_CHUNK] {
        let mut f = limited(MaxPrefixAction::Shutdown, 50_000, by_med(1)).await;
        f.session.config.peer.paths_limit_receive_max = 1;
        negotiate(&mut f.session, true, true);
        for index in 0..prefixes {
            for path_id in [1, 2] {
                let key = (nth(Afi::Ipv4, index).0, path_id);
                f.announce_path(key, path_id).await;
            }
            f.rib_routes();
        }
        f.install(by_med(2)).await.unwrap();
        f.replay(V4).await.unwrap();
        for _ in 0..2 * prefixes / REPLAY_CHUNK {
            f.session.advance_retention(true).await;
            f.rib_routes();
        }
        assert_eq!(f.session.known_unicast_v4, 0, "the new paths wait");
        f.replay(V6).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
        ROOM_PROBES.set(0);
        assert!(expire(&mut f.session).await);
        assert!(ROOM_PROBES.get() <= REPLAY_CHUNK, "{}", ROOM_PROBES.get());
        tokio::time::resume();
        f.drain().await;
        f.survives(prefixes, "every new path has room");
    }
}

/// A prefix is full at the deadline while other work is left. The session
/// closes when that is done, and at once for another path over the limit.
#[tokio::test]
async fn a_full_prefix_closes_the_session_when_the_late_work_is_done() {
    for another in [false, true] {
        let mut f = limited(MaxPrefixAction::Shutdown, 50_000, deny(&[])).await;
        f.session.config.peer.paths_limit_receive_max = 1;
        negotiate(&mut f.session, true, true);
        for index in 0..2 * REPLAY_CHUNK {
            f.announce_path((nth(Afi::Ipv4, index).0, 1), 1).await;
            f.rib_routes();
        }
        f.install(deny(&[v4(THREE)])).await.unwrap();
        f.replay(V4).await.unwrap();
        f.announce_path((nth(Afi::Ipv4, 0).0, 2), 1).await;
        tokio::time::pause();
        tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
        assert!(expire(&mut f.session).await);
        tokio::time::resume();
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        if another {
            f.announce_path((nth(Afi::Ipv4, 1).0, 2), 1).await;
        } else {
            f.drain().await;
        }
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{another}");
        // Each path counts when it arrives, and not when it is evaluated again.
        let attempts = add_path_receive_attempts(&f.session, "ipv4_unicast", "shutdown");
        let sent = if another { 2.0 } else { 1.0 };
        assert!(
            (attempts - sent).abs() < f64::EPSILON,
            "{another}: {attempts}"
        );
    }
}

/// A prefix with more withheld paths than a page gets a slot, and has room for
/// one of them. Each is evaluated once, a page at a time.
#[tokio::test]
async fn many_withheld_paths_of_one_prefix_are_offered_in_pages() {
    let paths = 3 * REPLAY_CHUNK;
    let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    f.announce_path((v4(ONE), 1), 1).await;
    for path_id in 1..=paths {
        f.announce_path((v4(TWO), u32::try_from(path_id).unwrap()), 1)
            .await;
        f.rib_routes();
    }
    f.session
        .process_update(model_withdraw((v4(ONE), 1), true))
        .await;
    let evaluated = |f: &Fixture| {
        let counters = &f.session.config.neighbor_counters;
        usize::try_from(counters.import_policy_routes_permitted()).unwrap()
    };
    let start = evaluated(&f);
    let mut turns = 0;
    while f.session.revalidation_pending() {
        let before = evaluated(&f);
        SIBLING_VISITS.set(0);
        f.session.advance_retention(true).await;
        assert!(SIBLING_VISITS.get() <= REPLAY_CHUNK + 1, "turn {turns}");
        assert!(evaluated(&f) - before <= REPLAY_CHUNK, "turn {turns}");
        turns += 1;
    }
    assert_eq!(evaluated(&f) - start, paths, "each path once");
    assert!(turns <= paths / REPLAY_CHUNK + 2, "{turns} turns");
    assert_eq!(f.delivered_paths(v4(TWO)), [1]);
    let store = f.session.validation_retention.as_ref().unwrap();
    assert_eq!(store.withholds(Afi::Ipv4), Some(false));
}

/// A replay runs while a dataset changes, and the peer is asked for its routes.
/// The path over the limit was evaluated already, and the new contents refuse it.
#[tokio::test]
async fn a_dataset_change_during_a_replay_evaluates_the_capped_paths_again() {
    for asks in [false, true] {
        let refused = |asn| parse_dataset_text(asn, DatasetKind::Asn).unwrap();
        let dataset = DatasetHandle::new("refused", DatasetKind::Asn, refused("65098\n"));
        let dataset = Arc::new(dataset);
        let mut f = fixture_with(vrps(vec![]), deny_origins_in(&dataset), |config| {
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.peer.paths_limit_receive_max = 1;
        })
        .await;
        negotiate(&mut f.session, true, true);
        f.announce_path((v4(ONE), 1), 1).await;
        // A table that the session has yet to be told of: a replay starts.
        f.validation.send_replace(vrps(covering(&[THREE])));
        let sent = Sent {
            med: 1,
            origin: 65011,
        };
        f.session
            .process_update(sent_message((v4(ONE), 2), sent, true))
            .await;
        for n in 0..REPLAY_CHUNK {
            let [high, low] = u16::try_from(n).unwrap().to_be_bytes();
            f.announce_path((v4([223, high, low, 0]), 1), 1).await;
            f.rib_routes();
        }
        f.session.settle_import_replay().await;
        f.session.advance_retention(true).await;
        assert!(f.session.revalidation_pending());
        dataset.refresh(refused("65011\n")).unwrap();
        if asks {
            f.replay(V4).await.unwrap();
        }
        f.drain().await;
        assert_eq!(
            f.session.fsm.state(),
            SessionState::Established,
            "asks {asks}"
        );
        assert_eq!(f.retained_path(ONE, 1), Some(true));
    }
}

/// An edit of the action alone. `block` kept a path over the path limit, and
/// `warning` let one in: `shutdown` closes the session for either.
#[tokio::test]
async fn a_switch_to_shutdown_closes_over_a_path_from_before() {
    for action in [MaxPrefixAction::Block, MaxPrefixAction::Warning] {
        for paths in [1, 2] {
            let mut f = limited(action, 10, deny(&[])).await;
            f.session.config.peer.paths_limit_receive_max = 1;
            negotiate(&mut f.session, true, true);
            for path_id in 1..=paths {
                f.announce_path((v4(ONE), path_id), 1).await;
            }
            f.drain().await;
            stop_at_limits(&mut f.session).await;
            let within = f.session.fsm.state() == SessionState::Established;
            assert_eq!(within, paths == 1, "{action:?}, {paths} paths");
        }
    }
}

/// The same edit while kept routes wait for a new policy, or for data that the
/// session has yet to be told of. Only the result counts.
#[tokio::test]
async fn a_switch_to_shutdown_waits_for_a_replay_to_judge_the_paths() {
    for action in [MaxPrefixAction::Block, MaxPrefixAction::Warning] {
        for told in [true, false] {
            for refuses in [true, false] {
                let why = format!("{action:?}, told {told}, refuses {refuses}");
                let mut f = limited(action, 10, deny_invalid(true)).await;
                f.session.config.peer.paths_limit_receive_max = 1;
                negotiate(&mut f.session, true, true);
                f.announce_path((v4(ONE), 1), 1).await;
                let sent = Sent {
                    med: 1,
                    origin: HOLDER,
                };
                f.session
                    .process_update(sent_message((v4(ONE), 2), sent, true))
                    .await;
                f.drain().await;
                let covered = if refuses { ONE } else { THREE };
                f.validation.send_replace(vrps(covering(&[covered])));
                if told {
                    f.session.revalidate_import(&ValidationDelta::Rpki(None));
                }
                stop_at_limits(&mut f.session).await;
                assert_eq!(f.session.fsm.state(), SessionState::Established, "{why}");
                f.drain().await;
                if refuses {
                    f.survives(1, &why);
                } else {
                    assert_eq!(f.session.fsm.state(), SessionState::Idle, "{why}");
                }
            }
        }
    }
}

/// A policy that comes with the new action may refuse a path that the peer has
/// yet to send again. Another family that is done does not end that wait.
#[tokio::test]
async fn a_switch_to_shutdown_with_a_policy_leaves_paths_the_peer_owes() {
    let mut f = limited(MaxPrefixAction::Warning, 10, deny(&[])).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    f.announce_path(nth(Afi::Ipv6, 0), 1).await;
    for path_id in [1, 2] {
        f.announce_path((v4(ONE), path_id), 1).await;
    }
    let mut limits = ImportLimits::from(&f.session.config);
    limits.max_prefix_action = MaxPrefixAction::Shutdown;
    f.install_with(deny(&[v4(THREE)]), limits).await.unwrap();
    f.replay(V6).await.unwrap();
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    f.replay(V4).await.unwrap();
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// A peer whose graceful restart has not ended for IPv4: a policy change asks it
/// for that family, and evaluates the kept IPv6 routes. A prefix has two IPv4
/// paths, over a path limit of one, unless the action refused the second.
async fn split_replay(action: MaxPrefixAction) -> Fixture {
    let mut f = limited(action, 10, deny(&[])).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    f.session.config.peer.graceful_restart = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    negotiated.peer_restart_state = true;
    negotiated.peer_gr_families = vec![rustbgpd_wire::GracefulRestartFamily {
        afi: V4.0,
        safi: V4.1,
        forwarding_preserved: true,
    }];
    negotiated
        .add_path_families
        .insert(V4, AddPathMode::Receive);
    install_test_negotiated_session(&mut f.session, negotiated);
    f.announce_path(nth(Afi::Ipv6, 0), 1).await;
    let paths = if action == MaxPrefixAction::Shutdown {
        1
    } else {
        2
    };
    for id in 1..=paths {
        f.announce_path((v4(ONE), id), id).await;
    }
    f.drain().await;
    assert!(!f.session.retained_input_covers(V4));
    assert!(f.session.retained_input_covers(V6));
    f
}

/// The new policy refuses both paths of the family that the peer owes, and the
/// other family is done first, or after the peer has answered.
#[tokio::test]
async fn paths_that_the_new_policy_refuses_do_not_close_the_session() {
    for action in [MaxPrefixAction::Warning, MaxPrefixAction::Block] {
        for peer_first in [false, true] {
            let mut f = split_replay(action).await;
            let mut limits = ImportLimits::from(&f.session.config);
            limits.max_prefix_action = MaxPrefixAction::Shutdown;
            f.install_with(deny(&[v4(ONE)]), limits).await.unwrap();
            f.replay(V4).await.unwrap();
            assert_eq!(f.next_refresh_request().await, Some(V4.0));
            f.replay(V6).await.unwrap();
            if !peer_first {
                f.drain().await;
                let state = f.session.fsm.state();
                assert_eq!(state, SessionState::Established, "{action:?}");
            }
            f.session.begin_refresh_accounting(V4.0, V4.1);
            for id in [1, 2] {
                f.announce_path((v4(ONE), id), id).await;
            }
            f.session.end_refresh_accounting(V4.0, V4.1);
            f.finish_sweep().await;
            f.drain().await;
            f.survives(0, "neither path passes the new policy");
        }
    }
}

/// The action alone changes while a policy from before is still running over
/// IPv6. That policy is no reason to wait for the peer, and a newer one is.
#[tokio::test]
async fn a_later_switch_to_shutdown_does_not_wait_for_the_peer() {
    for (during, policy) in [(false, false), (true, false), (true, true)] {
        let mut f = split_replay(MaxPrefixAction::Warning).await;
        f.install(deny(&[v4(THREE)])).await.unwrap();
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        if !during {
            f.drain().await;
        }
        assert_eq!(f.session.revalidation_pending(), during);
        stop_at_limits(&mut f.session).await;
        let expected = if policy {
            f.install(deny(&[v4(ONE)])).await.unwrap();
            f.replay(V4).await.unwrap();
            f.replay(V6).await.unwrap();
            SessionState::Established
        } else {
            SessionState::Idle
        };
        f.drain().await;
        assert_eq!(f.session.fsm.state(), expected, "{during}, {policy}");
    }
}

/// The peer owes IPv4. Each family's request comes on its own, and what IPv6
/// is due can be done before the one for IPv4 comes.
#[tokio::test]
async fn kept_paths_of_an_owed_family_are_judged_by_the_new_policy() {
    for requests in [&[V4][..], &[V6], &[V4, V6]] {
        for refused in [None, Some(ONE)] {
            let why = format!("requests {requests:?}, refused {refused:?}");
            let mut f = split_replay(MaxPrefixAction::Block).await;
            let mut limits = ImportLimits::from(&f.session.config);
            limits.max_prefix_action = MaxPrefixAction::Shutdown;
            let chain = deny(&[v4(refused.unwrap_or(THREE))]);
            f.install_with(chain, limits).await.unwrap();
            for &family in requests {
                f.replay(family).await.unwrap();
            }
            f.drain().await;
            let up = f.session.fsm.state() == SessionState::Established;
            assert_eq!(up, refused.is_some(), "{why}");
        }
    }
}

/// The kept path is evaluated ahead of the accepted one, which the new policy
/// refuses: it gets the room, and the peer need not send anything.
#[tokio::test]
async fn a_kept_path_of_an_owed_family_waits_for_the_other_to_be_refused() {
    let mut f = split_replay(MaxPrefixAction::Block).await;
    // The second path is accepted, and the first comes back and waits.
    f.session
        .process_update(ipv4_withdraw(prefix(ONE), 1, true))
        .await;
    f.drain().await;
    f.announce_path((v4(ONE), 1), 1).await;
    assert_eq!(f.retained_path(ONE, 1), Some(false));
    f.rib_routes();
    let mut limits = ImportLimits::from(&f.session.config);
    limits.max_prefix_action = MaxPrefixAction::Shutdown;
    let refuses_second = import_chain(vec![PolicyStatement {
        match_rpki_validation: None,
        match_med_ge: Some(2),
        ..deny_invalid_statement(true)
    }]);
    f.install_with(refuses_second, limits).await.unwrap();
    f.replay(V4).await.unwrap();
    f.drain().await;
    f.survives(1, "one path is accepted");
    assert_eq!(f.delivered_paths(v4(ONE)), [1]);
}

/// The limit holds for what the peer sends while it owes IPv4.
#[tokio::test]
async fn a_path_sent_over_the_limit_in_an_owed_family_closes_the_session() {
    let mut f = split_replay(MaxPrefixAction::Shutdown).await;
    f.install(deny(&[v4(THREE)])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    f.announce_path((v4(ONE), 3), 1).await;
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// `warning` allows more paths than `block` and `shutdown`. The kept ones get
/// that room without anything new from the peer.
#[tokio::test]
async fn a_change_to_warning_admits_the_paths_over_the_limit() {
    let mut f = limited(MaxPrefixAction::Block, 10, deny(&[])).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    for path_id in 1..=3 {
        f.announce_path((v4(ONE), path_id), 1).await;
    }
    f.drain().await;
    assert_eq!(f.retained_path(ONE, 3), Some(false));
    set_limits(&mut f.session, |config| {
        config.max_prefix_action = MaxPrefixAction::Warning;
    })
    .await;
    f.drain().await;
    for path_id in 1..=3 {
        assert_eq!(f.retained_path(ONE, path_id), Some(true), "{path_id}");
    }
}

/// Under `warning`, paths are only withheld from a safety ceiling on. There
/// they get the room another one leaves, too.
#[tokio::test]
async fn a_path_over_the_safety_ceiling_takes_the_room_another_leaves() {
    let mut f = limited(MaxPrefixAction::Warning, 10, deny(&[])).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    let last = u32::from(crate::session::DEFAULT_ADD_PATH_RECEIVE_MAX) + 1;
    for path_id in 1..=last {
        f.announce_path((v4(ONE), path_id), 1).await;
    }
    assert_eq!(f.retained_path(ONE, last), Some(false));
    f.session
        .process_update(model_withdraw((v4(ONE), 1), true))
        .await;
    f.drain().await;
    assert_eq!(f.retained_path(ONE, last), Some(true));
}

/// A validation change swaps which of two routes is accepted, and the one it
/// newly accepts comes first.
#[tokio::test]
async fn a_validation_swap_at_a_shutdown_limit_keeps_the_session() {
    for retain in [false, true] {
        let mut f = fixture_with(vrps(covering(&[ONE])), deny_invalid(true), |config| {
            config.retain_pre_policy = retain;
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.max_prefixes_ipv4 = Some(1);
        })
        .await;
        without_refresh(&mut f.session);
        f.announce(ONE).await;
        f.session
            .process_update(announce_from(TWO, vec![65002, 65003]))
            .await;
        assert_eq!(f.rib_routes().0, vec![v4(TWO)]);
        f.revalidate(vrps(covering(&[TWO])), ValidationDelta::Rpki(None))
            .await;
        f.drain().await;
        f.survives(1, "one route is not Invalid");
        assert_eq!(f.retained(ONE), Some(true));
        assert_eq!(f.rib_routes().1, vec![v4(TWO)]);

        // Both are over the limit.
        f.revalidate(vrps(vec![]), ValidationDelta::Rpki(None))
            .await;
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{retain}");
    }
}

/// What `local_revalidation` kept answers a validation change also after
/// `retain_pre_policy` is turned on. It does not answer a policy change.
#[tokio::test]
async fn turning_the_setting_on_keeps_validation_changes_local() {
    let mut f = fixture(vrps(covering(&[ONE])), deny_invalid(true)).await;
    without_refresh(&mut f.session);
    f.announce(ONE).await;
    f.announce(TWO).await;
    assert_eq!(f.rib_routes().0, vec![v4(TWO)]);
    f.session.set_retain_pre_policy(true);
    f.validation.send_replace(vrps(covering(&[TWO])));
    let answer = f.session.revalidate_import(&ValidationDelta::Rpki(None));
    assert!(
        matches!(answer, ImportRevalidation::Local { .. }),
        "{answer:?}"
    );
    f.drain().await;
    assert_eq!(f.rib_routes(), (vec![v4(ONE)], vec![v4(TWO)]));
    assert_eq!(
        coverage(&f.session, Afi::Ipv4),
        Coverage::Partial(PrePolicyGap::StartedLate)
    );
    assert!(!f.session.import_replay_available());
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
        let delta = changed_vrps(covering(&[ONE]));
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

async fn one_path(action: MaxPrefixAction, policy: PolicyChain) -> Fixture {
    let mut f = limited(action, 10, policy).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    f
}

/// The path limit counts refused paths under a received-prefix limit, whichever
/// of the three came last: the paths, that limit or the action.
#[tokio::test]
async fn a_shutdown_path_limit_counts_the_refused_paths_in_any_order() {
    for order in [
        "paths last",
        "action last",
        "received limit last",
        "received limit with a policy",
    ] {
        let mut f = one_path(MaxPrefixAction::Warning, deny(&[v4(ONE)])).await;
        without_refresh_for_paths(&mut f.session);
        if order == "paths last" {
            receive_at_most(&mut f, Some(10)).await;
            stop_at_limits(&mut f.session).await;
        }
        for id in [1, 2] {
            f.announce_path((v4(ONE), id), id).await;
        }
        if order == "action last" {
            receive_at_most(&mut f, Some(10)).await;
            assert_eq!(f.session.counted_paths(v4(ONE)), 2);
            assert_eq!(f.session.fsm.state(), SessionState::Established);
            stop_at_limits(&mut f.session).await;
        } else if order == "received limit last" {
            stop_at_limits(&mut f.session).await;
            assert_eq!(f.session.fsm.state(), SessionState::Established);
            receive_at_most(&mut f, Some(10)).await;
        } else if order == "received limit with a policy" {
            stop_at_limits(&mut f.session).await;
            let mut limits = ImportLimits::from(&f.session.config);
            limits.max_prefixes_received_ipv4 = Some(10);
            let policy = deny(&[v4(ONE), v4(THREE)]);
            f.install_with(policy, limits).await.unwrap();
        }
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{order}");
    }
}

/// The peer has to send the family again for a new policy. Under a received-prefix
/// limit that policy cannot bring the number of paths down, so the edit that
/// brings the limit or `"shutdown"` closes the session.
#[tokio::test]
async fn a_policy_left_to_the_peer_does_not_hide_refused_paths() {
    for limit_last in [true, false] {
        let mut f = split_replay(MaxPrefixAction::Warning).await;
        f.install(deny(&[v4(ONE)])).await.unwrap();
        f.drain().await;
        assert!(!f.session.retained_input_covers(V4));
        let mut limits = ImportLimits::from(&f.session.config);
        if limit_last {
            // Refused, the paths do not count yet.
            f.session.begin_refresh_accounting(V4.0, V4.1);
            for id in [1, 2] {
                f.announce_path((v4(ONE), id), id).await;
            }
            stop_at_limits(&mut f.session).await;
            limits = ImportLimits::from(&f.session.config);
            limits.max_prefixes_received_ipv4 = Some(10);
        } else {
            receive_at_most(&mut f, Some(10)).await;
            limits.max_prefixes_received_ipv4 = Some(10);
            limits.max_prefix_action = MaxPrefixAction::Shutdown;
        }
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        let policy = deny(&[v4(ONE), v4(THREE)]);
        f.install_with(policy, limits).await.unwrap();
        assert_eq!(
            f.session.fsm.state(),
            SessionState::Idle,
            "limit last: {limit_last}"
        );
    }
}

/// A prefix counts as received until the last of its kept routes leaves.
#[tokio::test]
async fn a_prefix_counts_as_received_while_one_of_its_paths_is_kept() {
    for withdrawn in [2, 1] {
        let mut f = one_path(MaxPrefixAction::Block, deny(&[v4(ONE)])).await;
        without_refresh_for_paths(&mut f.session);
        for id in [1, 2] {
            f.announce_path((v4(ONE), id), id).await;
        }
        receive_at_most(&mut f, Some(1)).await;
        assert_eq!(received(&f), 1);
        f.session
            .process_update(model_withdraw((v4(ONE), withdrawn), true))
            .await;
        f.drain().await;
        let left = 3 - withdrawn;
        assert_eq!(f.retained_path(ONE, left), Some(false));
        let before = received(&f);
        f.announce_path((v4(TWO), 1), 1).await;
        f.drain().await;
        let delivered = f.delivered_paths(v4(TWO));
        f.install(deny(&[])).await.unwrap();
        f.finish().await;
        let after = f.retained_path(ONE, left);
        assert_eq!(
            (before, delivered, after),
            (1, vec![], Some(true)),
            "withdrew {withdrawn}"
        );
    }
}

/// Refused paths kept from before a received-prefix limit are more than the path
/// limit. One of them that import policy now accepts needs none of the others to
/// leave first.
#[tokio::test]
async fn a_kept_path_accepted_in_a_refresh_needs_no_other_to_leave() {
    for explicit in [true, false] {
        let chain = import_chain(vec![PolicyStatement {
            match_rpki_validation: None,
            match_med_ge: Some(3),
            ..deny_invalid_statement(true)
        }]);
        let mut f = one_path(MaxPrefixAction::Block, chain).await;
        for id in [1, 2] {
            f.announce_path((v4(ONE), id), 3).await;
        }
        receive_at_most(&mut f, Some(2)).await;
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.announce_path((v4(ONE), 2), 1).await;
        assert_eq!(f.retained_path(ONE, 2), Some(true));
        if explicit {
            f.session
                .process_update(model_withdraw((v4(ONE), 1), true))
                .await;
        }
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.finish_sweep().await;
        f.drain().await;
        assert_eq!(f.retained_path(ONE, 1), None);
        assert_eq!(
            f.delivered_paths(v4(ONE)),
            [2],
            "explicit={explicit}, received={}",
            received(&f)
        );
    }
}

/// `[rpki] local_revalidation` keeps the routes that validation refused, which
/// count at the change like those of `retain_pre_policy`.
#[tokio::test]
async fn a_received_limit_counts_the_routes_kept_for_validation() {
    for (limit, state) in [(2, SessionState::Established), (1, SessionState::Idle)] {
        let mut f = fixture_with(vrps(covering(&[TWO])), deny_invalid(true), |config| {
            config.max_prefix_action = MaxPrefixAction::Shutdown;
        })
        .await;
        without_refresh(&mut f.session);
        assert!(!f.session.config.retain_pre_policy);
        f.announce(ONE).await;
        f.announce(TWO).await;
        assert_eq!(f.retained(TWO), Some(false));
        assert_eq!(received(&f), 1);
        receive_at_most(&mut f, Some(limit)).await;
        assert_eq!(f.session.fsm.state(), state);
        if state == SessionState::Established {
            assert_eq!(received(&f), 2);
        }
    }
}

/// A policy that reads no validation state keeps no refused route. Changed with
/// it or after it, the limit counts none, until the peer sends them again.
#[tokio::test]
async fn a_received_limit_counts_what_the_new_policy_keeps() {
    for together in [true, false] {
        let mut f = fixture_with(vrps(covering(&[TWO])), deny_invalid(true), |config| {
            config.max_prefix_action = MaxPrefixAction::Shutdown;
        })
        .await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        f.announce(TWO).await;
        assert_eq!(f.retained(TWO), Some(false));
        let mut limits = ImportLimits::from(&f.session.config);
        if !together {
            f.install_with(deny(&[v4(TWO)]), limits).await.unwrap();
        }
        limits.max_prefixes_received_ipv4 = Some(1);
        f.install_with(deny(&[v4(TWO)]), limits).await.unwrap();
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        assert_eq!(f.next_refresh_request().await, Some(V4.0));
        f.announce(TWO).await;
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{together}");
    }
}

#[tokio::test]
async fn a_received_limit_counts_each_family_through_a_refresh_and_a_stop() {
    let v6 = nth(Afi::Ipv6, 0);
    let mut f = one_path(MaxPrefixAction::Block, deny(&[v4(ONE), v6.0])).await;
    f.session.config.peer.paths_limit_receive_max = 3;
    let mut negotiated = f.session.negotiated.as_deref().unwrap().clone();
    negotiated
        .add_path_families
        .insert(V6, AddPathMode::Receive);
    install_test_negotiated_session(&mut f.session, negotiated);
    for id in [1, 2] {
        f.announce_path((v4(ONE), id), 1).await;
        f.session
            .process_update(UpdateMessage::build(
                &[],
                &[],
                &[
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(sent_as_path(65010)),
                    v6_reach(vec![NlriEntry {
                        path_id: id,
                        prefix: v6.0,
                    }]),
                ],
                true,
                true,
                Ipv4UnicastMode::Body,
            ))
            .await;
    }
    for limit in [Some(2), None, Some(2)] {
        set_limits(&mut f.session, |c| {
            c.max_prefixes_received_ipv4 = limit;
            c.max_prefixes_received_ipv6 = limit;
        })
        .await;
        for p in [v4(ONE), v6.0] {
            assert_eq!(
                f.session.counted_paths(p),
                if limit.is_some() { 2 } else { 0 }
            );
        }
    }
    f.session.begin_refresh_accounting(V4.0, V4.1);
    receive_at_most(&mut f, None).await;
    receive_at_most(&mut f, Some(2)).await;
    f.announce_path((v4(ONE), 2), 1).await;
    f.session.end_refresh_accounting(V4.0, V4.1);
    assert_eq!(f.session.counted_paths(v4(ONE)), 1);
    assert_eq!(f.session.counted_paths(v6.0), 2);
    receive_at_most(&mut f, None).await;
    receive_at_most(&mut f, Some(2)).await;
    assert_eq!(f.session.counted_paths(v4(ONE)), 1);
    f.finish_sweep().await;
    f.session
        .process_update(model_withdraw((v4(ONE), 2), true))
        .await;
    f.session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &[v6_unreach(v6.0, 2)],
            true,
            true,
            Ipv4UnicastMode::Body,
        ))
        .await;
    assert_eq!(f.session.counted_paths(v6.0), 1);
    assert_eq!((received(&f), f.session.received_unicast_v6()), (0, 1));
    f.session
        .drive_fsm(Event::ManualStop { reason: None })
        .await;
    assert_eq!((received(&f), f.session.received_unicast_v6()), (0, 0));
    assert_eq!(
        f.session.validation_retention.as_ref().unwrap().len(),
        (0, 0)
    );
}

/// A route repeated in a refresh while there was no received-prefix limit is
/// still announced at the end of that refresh.
#[tokio::test]
async fn a_route_repeated_without_a_received_limit_counts_after_the_refresh() {
    for while_off in [false, true] {
        let mut f = limited(MaxPrefixAction::Block, 10, deny(&[v4(ONE)])).await;
        negotiate(&mut f.session, true, false);
        receive_at_most(&mut f, Some(1)).await;
        f.announce(ONE).await;
        assert_eq!(received(&f), 1);
        f.session.begin_refresh_accounting(V4.0, V4.1);
        receive_at_most(&mut f, None).await;
        if while_off {
            f.announce(ONE).await;
        }
        receive_at_most(&mut f, Some(1)).await;
        if !while_off {
            f.announce(ONE).await;
        }
        assert_eq!(received(&f), 1);
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.finish_sweep().await;
        f.drain().await;
        assert_eq!(f.retained(ONE), Some(false));
        let after = received(&f);
        f.announce(TWO).await;
        assert_eq!(
            (after, f.rib_routes().0),
            (1, vec![]),
            "replayed while untracked: {while_off}"
        );
    }
}

async fn roll_back(f: &mut Fixture, chain: PolicyChain, limits: ImportLimits) {
    let (reply, answer) = oneshot::channel();
    let _ = f
        .session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: Some(Box::new(chain)),
            limits: Some(Box::new(limits)),
            install: ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    answer.await.unwrap().unwrap();
    f.finish().await;
}

/// No other limit costs a kept route either while it is tried.
#[tokio::test]
async fn a_rolled_back_limit_keeps_every_route() {
    let trials: [fn(&mut ImportLimits); 4] = [
        |limits| limits.max_prefixes_ipv4 = Some(1),
        |limits| limits.max_prefixes = Some(1),
        |limits| limits.max_prefix_action = MaxPrefixAction::Warning,
        |limits| {
            limits.max_prefix_action = MaxPrefixAction::Warning;
            limits.max_prefixes_received_ipv4 = Some(1);
        },
    ];
    for received_limit in [None, Some(10)] {
        for (index, trial) in trials.iter().enumerate() {
            for denied in [&[][..], &[v4(ONE), v4(THREE)]] {
                let context = format!("{received_limit:?}, trial {index}, denied {denied:?}");
                let mut f = limited(MaxPrefixAction::Block, 2, deny(&[])).await;
                f.session.config.peer.paths_limit_receive_max = 3;
                f.session.config.max_prefixes_received_ipv4 = received_limit;
                negotiate(&mut f.session, true, true);
                without_refresh_for_paths(&mut f.session);
                let paths = [ONE, TWO, THREE].map(|route| [1, 2, 3].map(|id| (route, id)));
                for (route, id) in paths.into_iter().flatten() {
                    f.announce_path((v4(route), id), id).await;
                }
                let prior = ImportLimits::from(&f.session.config);
                let mut limits = prior;
                trial(&mut limits);
                let mut chain = denied.to_vec();
                chain.push(Prefix::V4(v4_prefix(7)));
                f.install_with(deny(&chain), limits).await.unwrap();
                f.finish().await;
                roll_back(&mut f, deny(&[]), prior).await;
                for (route, id) in paths.into_iter().flatten() {
                    assert!(
                        f.retained_path(route, id).is_some(),
                        "{context}: {route:?} {id}"
                    );
                }
                assert_eq!(
                    coverage(&f.session, Afi::Ipv4),
                    Coverage::Complete,
                    "{context}"
                );
            }
        }
    }
}

/// No peer UPDATE between the paired install and its rollback. The second
/// route was already kept before the temporary received limit took effect.
#[tokio::test]
async fn a_rolled_back_received_limit_keeps_the_waiting_prefix() {
    for received in [None, Some(1)] {
        let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
        f.announce(ONE).await;
        f.announce(TWO).await;
        assert_eq!(f.rib_routes().0, vec![v4(ONE)]);
        assert_eq!(f.retained(TWO), Some(false));

        let prior = ImportLimits::from(&f.session.config);
        let mut trial = prior;
        trial.max_prefixes_received_ipv4 = received;
        f.install_with(deny(&[v4(THREE)]), trial).await.unwrap();
        f.finish().await;

        roll_back(&mut f, deny(&[]), prior).await;
        f.rib_routes();
        f.session
            .process_update(ipv4_withdraw(prefix(ONE), 0, false))
            .await;
        f.drain().await;
        assert_eq!(f.rib_routes().0, vec![v4(TWO)], "trial cap {received:?}");
    }
}

async fn receive_at_most(f: &mut Fixture, limit: Option<u32>) {
    set_limits(&mut f.session, |config| {
        config.max_prefixes_received_ipv4 = limit;
    })
    .await;
}

fn received(f: &Fixture) -> usize {
    f.session.received_unicast_v4()
}

/// A received-prefix limit comes without a policy, and the peer goes on sending
/// until it is taken back. Routes kept from before it count and stay, also if
/// the peer sends them again. Only a new prefix is withheld for good.
#[tokio::test]
async fn a_received_limit_counts_the_routes_kept_before_it() {
    const FOUR: [u8; 4] = [220, 9, 0, 0];
    for received_limit in [1, 3, 4] {
        let mut f = limited(MaxPrefixAction::Block, 1, deny(&[v4(THREE)])).await;
        for route in [ONE, TWO, THREE] {
            f.announce(route).await;
        }
        receive_at_most(&mut f, Some(received_limit)).await;
        assert_eq!(received(&f), 3, "limit {received_limit}");
        for route in [TWO, THREE] {
            f.session
                .process_update(announce_from(route, vec![65002, 65003]))
                .await;
        }
        f.announce(FOUR).await;
        f.drain().await;
        assert_eq!(received(&f), 3 + usize::from(received_limit == 4));
        receive_at_most(&mut f, None).await;
        f.drain().await;
        for route in [TWO, THREE] {
            assert_eq!(f.retained(route), Some(false), "limit {received_limit}");
        }
        let gap = f.retained(FOUR).is_none();
        assert_eq!(gap, received_limit != 4);
        assert_eq!(
            coverage(&f.session, Afi::Ipv4) == Coverage::Complete,
            !gap,
            "limit {received_limit}"
        );
        f.rib_routes();
        f.session
            .process_update(ipv4_withdraw(prefix(ONE), 0, false))
            .await;
        f.drain().await;
        assert_eq!(f.rib_routes().0, vec![v4(TWO)], "limit {received_limit}");
    }
}

/// A path over the path limit was kept before the received-prefix limit, under
/// which such a path is not. It stays, and has room once no accepted path is in
/// its way.
#[tokio::test]
async fn a_received_limit_leaves_the_paths_kept_before_it() {
    let deny_med = |med| {
        import_chain(vec![PolicyStatement {
            match_rpki_validation: None,
            match_med_ge: Some(med),
            match_med_le: Some(med),
            ..deny_invalid_statement(true)
        }])
    };
    for replay in [false, true] {
        let mut f = limited(MaxPrefixAction::Block, 10, deny_med(3)).await;
        f.session.config.peer.paths_limit_receive_max = 1;
        negotiate(&mut f.session, true, true);
        without_refresh_for_paths(&mut f.session);
        for (route, id, med) in [(ONE, 1, 1), (ONE, 2, 2), (TWO, 1, 3), (TWO, 2, 3)] {
            f.announce_path((v4(route), id), med).await;
        }
        f.drain().await;
        assert_eq!(f.delivered_paths(v4(ONE)), [1]);
        receive_at_most(&mut f, Some(1)).await;
        assert_eq!(received(&f), 2);
        assert_eq!(f.session.counted_paths(v4(TWO)), 2);
        if replay {
            f.install(deny(&[v4(TWO)])).await.unwrap();
            f.finish().await;
            // Refused, and over the path limit as well.
            let mut rows = f
                .session
                .validation_retention
                .as_ref()
                .unwrap()
                .rows(None, None);
            assert!(rows.all(|(key, route)| route.permitted() == (key.0 == v4(ONE))));
        }
        f.delivered_paths(v4(ONE));
        // The first path is refused now, which leaves room for the second.
        f.install(deny_med(1)).await.unwrap();
        f.finish().await;
        assert_eq!(f.retained_path(ONE, 1), Some(false));
        assert_eq!(f.retained_path(ONE, 2), Some(true), "replay {replay}");
        assert_eq!(f.delivered_paths(v4(ONE)), [2], "replay {replay}");
        for id in [1, 2] {
            assert!(f.retained_path(TWO, id).is_some(), "path {id}");
        }
        assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
    }
}

/// A prefix has more refused paths than the path limit from before a
/// received-prefix limit. Import policy now accepts all: one gets the room, and
/// the others wait for it to leave.
#[tokio::test]
async fn refused_paths_over_the_path_limit_take_turns_once_accepted() {
    let mut f = one_path(MaxPrefixAction::Block, deny(&[v4(ONE)])).await;
    without_refresh_for_paths(&mut f.session);
    for id in [1, 2, 3] {
        f.announce_path((v4(ONE), id), 1).await;
    }
    receive_at_most(&mut f, Some(1)).await;
    assert_eq!(f.session.counted_paths(v4(ONE)), 3);
    // Refused once more, they only count.
    f.install(deny(&[v4(ONE)])).await.unwrap();
    f.finish().await;
    let store = f.session.validation_retention.as_ref().unwrap();
    assert!(store.rows(None, None).all(|(_, route)| !route.permitted()));
    let attempts = add_path_receive_attempts(&f.session, "ipv4_unicast", "block");
    assert!(attempts.abs() < f64::EPSILON, "{attempts} attempts");

    f.install(deny(&[])).await.unwrap();
    f.finish().await;
    for (id, left) in [(1, 2), (2, 1), (3, 0)] {
        assert_eq!(f.delivered_paths(v4(ONE)), [id]);
        assert_eq!(received(&f), 1);
        f.session
            .process_update(ipv4_withdraw(prefix(ONE), id, true))
            .await;
        f.drain().await;
        assert_eq!(f.session.counted_paths(v4(ONE)), left);
    }
    assert_eq!(received(&f), 0);
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
}

/// A refused path that import policy now accepts keeps its own place: a new one
/// of the same UPDATE gets the room that is left.
#[tokio::test]
async fn a_refused_path_accepted_with_a_new_one_counts_once() {
    let chain = import_chain(vec![PolicyStatement {
        match_rpki_validation: None,
        match_med_ge: Some(3),
        ..deny_invalid_statement(true)
    }]);
    let mut f = one_path(MaxPrefixAction::Block, chain).await;
    f.session.config.peer.paths_limit_receive_max = 2;
    receive_at_most(&mut f, Some(1)).await;
    f.announce_path((v4(ONE), 1), 3).await;
    assert_eq!(f.session.counted_paths(v4(ONE)), 1);
    let paths = [1, 2].map(|path_id| Ipv4NlriEntry {
        path_id,
        prefix: prefix(ONE),
    });
    let attributes = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(sent_as_path(65010)),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::Med(1),
    ];
    f.session
        .process_update(UpdateMessage::build(
            &paths,
            &[],
            &attributes,
            true,
            true,
            Ipv4UnicastMode::Body,
        ))
        .await;
    f.drain().await;
    assert_eq!(f.delivered_paths(v4(ONE)), [1, 2]);
}

/// The routes kept from before a limit are more than it allows. A path that the
/// limits still admit does not cost the family those routes.
#[tokio::test]
async fn a_path_admitted_under_a_received_limit_drops_no_kept_route() {
    for (paths, limit, before, new) in [
        (1, 2, [(ONE, 1), (ONE, 2), (ONE, 3)], (TWO, 1)),
        (2, 1, [(ONE, 1), (TWO, 1), (THREE, 1)], (ONE, 2)),
    ] {
        let mut f = limited(MaxPrefixAction::Block, 10, deny(&[])).await;
        f.session.config.peer.paths_limit_receive_max = paths;
        negotiate(&mut f.session, true, true);
        without_refresh_for_paths(&mut f.session);
        for (route, id) in before {
            f.announce_path((v4(route), id), 1).await;
        }
        receive_at_most(&mut f, Some(limit)).await;
        f.announce_path((v4(new.0), new.1), 1).await;
        assert_eq!(f.retained_path(new.0, new.1), Some(true));
        assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
        for (route, id) in before {
            assert!(f.retained_path(route, id).is_some(), "{route:?} {id}");
        }
    }
}

/// `shutdown` counts the kept routes at the change, also the refused one.
#[tokio::test]
async fn a_received_limit_below_the_kept_routes_closes_the_session() {
    for (limit, state) in [(2, SessionState::Idle), (3, SessionState::Established)] {
        let mut f = limited(MaxPrefixAction::Shutdown, 10, deny(&[v4(THREE)])).await;
        for route in [ONE, TWO, THREE] {
            f.announce(route).await;
        }
        receive_at_most(&mut f, Some(limit)).await;
        assert_eq!(f.session.fsm.state(), state, "limit {limit}");
    }
}

/// The limit comes during a refresh. A kept route that the peer has yet to send
/// again counts only until the refresh ends without it.
#[tokio::test]
async fn a_received_limit_during_a_refresh_counts_a_route_until_its_end() {
    for sent_again in [false, true] {
        let mut f = limited(MaxPrefixAction::Block, 1, deny(&[v4(THREE)])).await;
        negotiate(&mut f.session, true, false);
        for route in [ONE, TWO, THREE] {
            f.announce(route).await;
        }
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.announce(ONE).await;
        receive_at_most(&mut f, Some(1)).await;
        assert_eq!(received(&f), 3);
        if sent_again {
            f.announce(TWO).await;
        }
        f.session.end_refresh_accounting(V4.0, V4.1);
        assert_eq!(received(&f), 1 + usize::from(sent_again));
        // What the refresh ended does not count again, though it is not
        // removed yet.
        receive_at_most(&mut f, None).await;
        receive_at_most(&mut f, Some(1)).await;
        assert_eq!(received(&f), 1 + usize::from(sent_again));
        f.finish_sweep().await;
        assert_eq!(f.retained(TWO), sent_again.then_some(false));
        assert_eq!(f.retained(THREE), None);
    }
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
    let delta = changed_vrps(covering(&[ONE]));
    f.session.revalidate_import(&delta);
    f.drain().await;
    f.survives(0, "the IPv4 route is Invalid now");
    assert_eq!(f.session.known_unicast_v6, 1);
}

/// The peer starts a refresh while the replay runs, and sends a new route
/// first. A route the new policy refuses leaves at once, and stays kept until
/// the refresh shows whether the peer still announces it. One that it accepts
/// counts until then, as in any refresh.
#[tokio::test]
async fn a_refresh_during_a_replay_keeps_what_the_policy_still_accepts() {
    for denied in [None, Some(ONE), Some(THREE)] {
        let mut f = limited(MaxPrefixAction::Shutdown, 1, deny(&[])).await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        if let Some(denied) = denied {
            f.install(deny(&[v4(denied)])).await.unwrap();
            f.replay(V4).await.unwrap();
            f.replay(V6).await.unwrap();
        }
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.announce(TWO).await;
        f.drain().await;
        if denied != Some(ONE) {
            assert_eq!(f.session.fsm.state(), SessionState::Idle, "{denied:?}");
            continue;
        }
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        assert_eq!(f.session.known_unicast_v4, 1);
        assert_eq!(f.retained(ONE), Some(false));
        let store = f.session.validation_retention.as_ref().unwrap();
        assert!(store.awaits_refresh(&(v4(ONE), 0)));
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.finish_sweep().await;
        f.drain().await;
        f.survives(1, "the peer no longer announces the first route");
        assert_eq!(f.retained(ONE), None);
    }
}

/// Asking for a refresh doesn't transfer the local replay to the peer.
#[tokio::test(start_paused = true)]
async fn an_operator_refresh_takes_over_policy_replay_only_when_it_begins() {
    for (enhanced, begin, timeout) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        let mut f = limited(MaxPrefixAction::Block, 2, deny(&[])).await;
        negotiate(&mut f.session, enhanced, false);
        f.announce(ONE).await;
        f.announce(TWO).await;
        f.rib_routes();
        f.install(deny(&[v4(ONE)])).await.unwrap();
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        f.session.answer_route_refresh(V4.0, V4.1, false).unwrap();
        assert_eq!(f.next_refresh_request().await, Some(V4.0));
        assert!(owed(&f.session));
        if begin {
            f.session.begin_refresh_accounting(V4.0, V4.1);
        }
        f.drain().await;
        assert_eq!(owed(&f.session), begin);
        let (up, down) = f.rib_routes();
        assert_eq!(down, [v4(ONE)]);
        assert_eq!(up.contains(&v4(TWO)), !begin);
        if begin {
            f.announce(TWO).await;
            if timeout {
                tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
                f.session.expire_refresh_accounting_windows().unwrap();
            } else {
                f.session.end_refresh_accounting(V4.0, V4.1);
            }
            f.finish_sweep().await;
            assert_eq!(f.retained(ONE), None);
        }
        assert!(!owed(&f.session));
        assert_eq!(f.retained(TWO), Some(true));
        assert_eq!(f.session.known_unicast_v4, 1);
    }
}

#[tokio::test]
async fn restoring_shutdown_during_replay_allows_a_policy_to_free_a_path() {
    for first in [1, 2] {
        let mut f = limited(MaxPrefixAction::Shutdown, 2, deny(&[])).await;
        f.session.config.peer.paths_limit_receive_max = 1;
        negotiate(&mut f.session, true, true);
        let p = v4(ONE);
        f.announce_path((p, first), 1).await;
        let old = ImportLimits::from(&f.session.config);
        set_limits(&mut f.session, |c| {
            c.max_prefix_action = MaxPrefixAction::Warning;
        })
        .await;
        f.announce_path((p, 3 - first), 2).await;
        f.drain().await;
        assert_eq!(f.session.counted_paths(p), 2);
        let policy = import_chain(vec![PolicyStatement {
            match_rpki_validation: None,
            match_med_ge: Some(2),
            ..deny_invalid_statement(true)
        }]);
        f.install(policy.clone()).await.unwrap();
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        roll_back(&mut f, policy, old).await;
        f.survives(1, "the new policy refuses the extra path");
        assert_eq!(f.session.counted_paths(p), 1);
        assert_eq!(f.retained_path(ONE, first), Some(true));
        assert_eq!(f.retained_path(ONE, 3 - first), Some(false));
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
        f.replay(V4).await.unwrap();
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

/// A change that is done, also one that touched no route, gives a later leak
/// no room: the first route over the limit closes the session.
#[tokio::test]
async fn a_finished_change_does_not_let_a_leak_in() {
    for retain in [false, true] {
        for change in ["none", "validation", "every validation", "policy"] {
            let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
                config.retain_pre_policy = retain;
                config.max_prefix_action = MaxPrefixAction::Shutdown;
                config.max_prefixes_ipv4 = Some(1);
            })
            .await;
            negotiate(&mut f.session, false, false);
            f.announce(ONE).await;
            let table = vrps(covering(&[THREE]));
            match change {
                "validation" => f.revalidate(table, changed_vrps(covering(&[THREE]))).await,
                "every validation" => f.revalidate(table, ValidationDelta::Rpki(None)).await,
                "policy" => {
                    f.install(invalid_or(THREE)).await.unwrap();
                    f.replay(V4).await.unwrap();
                }
                _ => {}
            }
            f.drain().await;
            f.rib_routes();
            f.announce(TWO).await;
            assert_eq!(f.rib_routes().0, [], "retain {retain}: {change}");
            assert_eq!(f.session.fsm.state(), SessionState::Idle);
        }
    }
}

/// The session is told of one table while the next is in use already. The
/// first change being done does not mean that the second one is.
#[tokio::test]
async fn a_change_that_is_done_does_not_stand_for_the_next_table() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(1);
    })
    .await;
    f.announce(ONE).await;
    let first = vrps(covering(&[THREE]));
    let delta = leading_to(&first, changed_vrps(covering(&[THREE])));
    f.validation.send_replace(vrps(covering(&[ONE])));
    f.session.revalidate_import(&delta);
    f.drain().await;
    f.announce(TWO).await;
    f.drain().await;
    f.survives(1, "the first route is Invalid under the table in use");
}

/// Refuses `route` besides Invalid ones.
fn invalid_or(route: [u8; 4]) -> PolicyChain {
    import_chain(vec![
        deny_invalid_statement(true),
        PolicyStatement {
            prefix: Some(v4(route)),
            match_rpki_validation: None,
            ..deny_invalid_statement(true)
        },
    ])
}

/// A peer that marks no end of its refresh answered a policy change long ago.
/// A validation change since is its own replay: it ends when all kept routes
/// are done, and the next one gets the allowance again.
#[tokio::test]
async fn an_answered_policy_change_does_not_keep_later_replays_from_ending() {
    // Another attribute set, so a replay evaluates it on its own.
    let other = || announce_from(TWO, vec![65002, 65003]);
    let mut f = fixture_with(vrps(covering(&[ONE])), deny_invalid(true), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(1);
    })
    .await;
    negotiate(&mut f.session, false, false);
    f.announce(ONE).await;
    f.session.process_update(other()).await;
    f.session.set_retain_pre_policy(true);
    tokio::time::pause();
    f.install(static_deny(&[v4(THREE)])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    f.announce(ONE).await;
    f.session.process_update(other()).await;
    f.drain().await;
    tokio::time::advance(Duration::from_secs(3600)).await;
    for round in 0..2 {
        for invalid in [TWO, ONE] {
            f.revalidate(vrps(covering(&[invalid])), ValidationDelta::Rpki(None))
                .await;
            f.drain().await;
            let state = f.session.fsm.state();
            assert_eq!(state, SessionState::Established, "round {round}: a swap");
            tokio::time::advance(Duration::from_secs(3600)).await;
            expire(&mut f.session).await;
        }
    }
    f.survives(1, "one route is not Invalid");
}

/// A validation change that finds the kept routes incomplete is answered by
/// the peer. After its refresh a route leak gets no allowance for that change,
/// also when the other family is the last to be complete.
#[tokio::test]
async fn a_validation_change_the_peer_answered_does_not_let_a_leak_in() {
    for ipv6_last in [false, true] {
        let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.max_prefixes_ipv4 = Some(1);
        })
        .await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        f.session.set_retain_pre_policy(true);
        f.session.begin_refresh_accounting(V4.0, V4.1);
        if ipv6_last {
            f.session.begin_refresh_accounting(V6.0, V6.1);
        }
        let entries = vec![vrp(THREE, HOLDER)];
        let table = vrps(entries.clone());
        let delta = leading_to(&table, changed_vrps(entries));
        f.validation.send_replace(table);
        let answer = f.session.revalidate_import(&delta);
        assert_eq!(answer, ImportRevalidation::Incomplete);
        f.replay(V4).await.unwrap();
        f.announce(ONE).await;
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.refresh_v4(&[ONE]).await;
        if ipv6_last {
            f.session.end_refresh_accounting(V6.0, V6.1);
        }
        f.drain().await;
        assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Complete);
        f.rib_routes();
        f.announce(TWO).await;
        assert_eq!(f.rib_routes().0, [], "ipv6_last {ipv6_last}: leaked");
        assert_eq!(f.session.fsm.state(), SessionState::Idle);
    }
}

/// A limit that goes up during a replay gives the new routes room besides the
/// ones the change will refuse.
#[tokio::test]
async fn a_limit_raised_during_a_replay_has_room_for_old_and_new_routes() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(1);
    })
    .await;
    f.announce(ONE).await;
    f.validation.send_replace(vrps(covering(&[ONE])));
    f.session.revalidate_import(&ValidationDelta::Rpki(None));
    set_limits(&mut f.session, |config| config.max_prefixes_ipv4 = Some(2)).await;
    f.announce(TWO).await;
    f.announce(THREE).await;
    f.drain().await;
    f.survives(2, "the first route is Invalid now");
}

/// One change lowers the IPv4 limit and evaluates IPv4 here, and the peer owes
/// IPv6. The result for IPv4 is final without it.
#[tokio::test]
async fn an_ipv6_refresh_does_not_extend_an_ipv4_allowance() {
    let mut f = limited(MaxPrefixAction::Shutdown, 2, deny(&[])).await;
    negotiate(&mut f.session, false, false);
    f.announce(ONE).await;
    f.announce(TWO).await;
    f.session.begin_refresh_accounting(V6.0, V6.1);
    f.install_limit(deny(&[v4(THREE)]), 1).await;
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    assert!(owed(&f.session));
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// The refresh that makes the family complete ends after the change and before
/// the peer is asked again. The first route is not yet known to be Invalid, nor
/// does a further change that the session can answer look at it.
#[tokio::test]
async fn a_change_the_session_cannot_answer_does_not_count_as_evaluated() {
    for further in [false, true] {
        let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.max_prefixes_ipv4 = Some(1);
        })
        .await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        f.session.set_retain_pre_policy(true);
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.announce(ONE).await;
        let table = vrps(covering(&[ONE]));
        let delta = leading_to(&table, changed_vrps(covering(&[ONE])));
        f.validation.send_replace(table);
        let answer = f.session.revalidate_import(&delta);
        assert_eq!(answer, ImportRevalidation::Incomplete);
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.session.begin_refresh_accounting(V6.0, V6.1);
        f.session.end_refresh_accounting(V6.0, V6.1);
        if further {
            let both = [covering(&[ONE]), covering(&[THREE])].concat();
            f.revalidate(vrps(both), changed_vrps(covering(&[THREE])))
                .await;
        }
        f.announce(TWO).await;
        f.replay(V4).await.unwrap();
        f.drain().await;
        f.survives(1, "only the second route is accepted");
        assert_eq!(f.retained(ONE), Some(false));
    }
}

/// The peer answers a change that also lowers the limit, and still announces
/// too many routes. The session has until the deadline.
#[tokio::test]
async fn a_lowered_limit_closes_at_the_deadline_after_the_refresh() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(2);
    })
    .await;
    negotiate(&mut f.session, true, false);
    f.announce(ONE).await;
    f.announce(TWO).await;
    tokio::time::pause();
    f.install_limit(invalid_or(THREE), 1).await;
    f.replay(V4).await.unwrap();
    f.refresh_v4(&[ONE, TWO]).await;
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    assert_eq!(f.session.known_unicast_v4, 2);
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    assert!(expire(&mut f.session).await);
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// A limit changes alone just before the deadline, and the routes are over the
/// new one too. That does not start another five minutes.
#[tokio::test]
async fn a_limit_edit_does_not_renew_the_time_over_it() {
    let mut f = fixture_with(vrps(covering(&[ONE])), deny_invalid(false), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(5);
    })
    .await;
    negotiate(&mut f.session, true, false);
    for route in [ONE, TWO, THREE] {
        f.session
            .process_update(announce_from(route, vec![65002, HOLDER]))
            .await;
    }
    tokio::time::pause();
    f.install_limit(deny_invalid(true), 1).await;
    f.replay(V4).await.unwrap();
    let ends = deadline(&f.session).unwrap();
    tokio::time::advance(Duration::from_secs(299)).await;
    set_limits(&mut f.session, |config| config.max_prefixes_ipv4 = Some(2)).await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    assert_eq!(deadline(&f.session), Some(ends));
    assert_eq!(f.session.known_unicast_v4, 3);
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// A validation change evaluates a route the peer has yet to send again, and
/// the new policy refuses it whatever its validation state. It no longer counts
/// once the refresh has ended without it.
#[tokio::test]
async fn a_route_refused_during_a_refresh_leaves_the_received_count() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_received_ipv4 = Some(1);
    })
    .await;
    negotiate(&mut f.session, true, false);
    f.announce(ONE).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.install(invalid_or(ONE)).await.unwrap();
    f.replay(V4).await.unwrap();
    f.revalidate(vrps(vec![]), ValidationDelta::Rpki(None))
        .await;
    assert_eq!(f.session.known_unicast_v4, 0);
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.announce(TWO).await;
    f.drain().await;
    f.survives(1, "the peer only announces the second route");
}

/// A validation change during a refresh refuses more routes than may be kept
/// for the next one.
#[tokio::test]
async fn routes_refused_during_a_refresh_count_toward_the_reject_limit() {
    for (limit, kept) in [(2, 2), (1, 0)] {
        let mut f = fixture(vrps(vec![]), deny_invalid(true)).await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        f.announce(TWO).await;
        let store = f.session.validation_retention.as_mut().unwrap();
        store.set_reject_limit(limit);
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.revalidate(
            vrps(covering(&[ONE, TWO])),
            changed_vrps(covering(&[ONE, TWO])),
        )
        .await;
        f.drain().await;
        let store = f.session.validation_retention.as_ref().unwrap();
        assert_eq!(store.len(), (kept, kept), "limit {limit}");
        assert_eq!(f.session.known_unicast_v4, 0);
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        let answer = f.session.revalidate_import(&ValidationDelta::Rpki(None));
        assert_eq!(answer == ImportRevalidation::Incomplete, kept == 0);
    }
}

/// A second path arrives over the path limit during a replay, and then a policy
/// that only the peer can answer refuses both.
#[tokio::test]
async fn a_path_an_older_policy_accepted_does_not_close_the_session() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.peer.paths_limit_receive_max = 1;
    })
    .await;
    negotiate(&mut f.session, true, true);
    f.announce_path((v4(ONE), 1), 1).await;
    f.announce_path((v4(TWO), 1), 1).await;
    // Only the other prefix waits to be evaluated again.
    let answer = f.session.revalidate_import(&changed_vrps(covering(&[TWO])));
    assert!(matches!(answer, ImportRevalidation::Local { .. }));
    f.announce_path((v4(ONE), 2), 1).await;
    f.install(invalid_or(ONE)).await.unwrap();
    f.replay(V4).await.unwrap();
    f.drain().await;
    f.survives(1, "the policy refuses both paths");
}

/// A new table is in use before the session is told of it. The refresh request
/// that follows a policy change does not stand for that table: the first path
/// is Invalid now, but has yet to be evaluated with it.
#[tokio::test]
async fn a_refresh_request_does_not_stand_for_a_table_the_session_has_yet_to_hear_of() {
    for table_comes in [
        "ahead of the policy",
        "ahead of the request",
        "after a replay",
        "as the first one",
        "for a policy that starts to read it",
    ] {
        let mut before = vrps(vec![]);
        if table_comes == "as the first one" {
            before.vrp_table = None;
        }
        let reads = table_comes != "for a policy that starts to read it";
        // The other one reads ASPA only, for which routes are kept too.
        let mut f = fixture_with(before, deny_invalid(reads), |config| {
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.peer.paths_limit_receive_max = 1;
        })
        .await;
        negotiate(&mut f.session, true, true);
        f.announce_path((v4(ONE), 1), 1).await;
        f.announce_path((v4(TWO), 1), 1).await;
        let table = vrps(covering(&[ONE]));
        let delta = leading_to(&table, changed_vrps(covering(&[ONE])));
        if table_comes == "ahead of the policy" {
            f.validation.send_replace(table.clone());
        }
        f.install(invalid_or(THREE)).await.unwrap();
        // Accepted with the new table too.
        let valid = Sent {
            med: 1,
            origin: HOLDER,
        };
        let second = sent_message((v4(ONE), 2), valid, true);
        if table_comes == "after a replay" {
            f.session.process_update(second.clone()).await;
            f.session.advance_retention(true).await;
        }
        f.validation.send_replace(table);
        f.replay(V4).await.unwrap();
        if table_comes != "after a replay" {
            f.session.process_update(second).await;
        }
        f.drain().await;
        assert_eq!(
            f.session.fsm.state(),
            SessionState::Established,
            "{table_comes}"
        );
        f.session.revalidate_import(&delta);
        f.drain().await;
        f.survives(2, table_comes);
        assert_eq!(f.retained_path(ONE, 2), Some(true), "{table_comes}");
    }
}

/// A policy that refuses the origins in a dataset.
pub(super) fn deny_origins_in(dataset: &Arc<DatasetHandle>) -> PolicyChain {
    reading(
        dataset,
        "dataset asn-set refused\n\
         policy ingress { \
           term listed { if route.origin-as in refused { reject } } \
           term invalid { if route.rpki == invalid { reject } } \
           term other { accept } \
         }",
    )
}

/// A policy that only accepts the origins in a dataset and what is Valid.
fn accept_origins_in(dataset: &Arc<DatasetHandle>) -> PolicyChain {
    reading(
        dataset,
        "dataset asn-set listed\n\
         policy ingress { \
           term listed { if route.origin-as in listed { accept } } \
           term valid { if route.rpki == valid { accept } } \
           term other { reject } \
         }",
    )
}

fn reading(dataset: &Arc<DatasetHandle>, source: &str) -> PolicyChain {
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(dataset));
    let compiled = RpolFile::parse(source)
        .unwrap()
        .compile_policy_bound("ingress", &[], &mut SetStore::new(), &bindings)
        .unwrap()
        .unwrap();
    PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "ingress".into(),
        Arc::new(compiled),
    )])
}

/// A dataset changes under the same policy, so the session only sees the
/// request. Once that is out, a leak gets no allowance.
#[tokio::test]
async fn a_dataset_change_the_peer_answers_does_not_let_a_leak_in() {
    let refused = |asn| parse_dataset_text(asn, DatasetKind::Asn).unwrap();
    let dataset = DatasetHandle::new("refused", DatasetKind::Asn, refused("65098\n"));
    let dataset = Arc::new(dataset);
    let mut f = fixture_with(vrps(vec![]), deny_origins_in(&dataset), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(1);
    })
    .await;
    negotiate(&mut f.session, true, false);
    f.announce(ONE).await;
    dataset.refresh(refused("65097\n")).unwrap();
    f.replay(V4).await.unwrap();
    f.rib_routes();
    f.announce(TWO).await;
    assert_eq!(f.rib_routes().0, []);
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// An ASPA change is no change for an iBGP peer, which is not told of it.
#[tokio::test]
async fn an_aspa_change_does_not_let_a_leak_in_from_an_ibgp_peer() {
    for (peer, state) in [
        (65001, SessionState::Idle),
        (65002, SessionState::Established),
    ] {
        let mut f = fixture_with(aspa(vec![]), deny_invalid(false), |config| {
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.max_prefixes_ipv4 = Some(1);
        })
        .await;
        install_test_negotiated_session(&mut f.session, negotiated_session(peer, false));
        f.announce(ONE).await;
        assert_eq!(f.session.known_unicast_v4, 1);
        f.validation.send_replace(aspa(vec![(HOLDER, 65002)]));
        f.announce(TWO).await;
        assert_eq!(f.session.fsm.state(), state, "peer AS {peer}");
    }
}

/// How a peer that was asked for its routes can leave a change unanswered.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unanswered {
    /// It has basic Route Refresh, which marks no end.
    Basic,
    /// It never starts to answer.
    NoBegin,
    /// It never says that it is done.
    NoEnd,
}

/// What a peer owes, in any family, keeps no later replay of routes kept here
/// from ending, nor from getting its own allowance.
#[tokio::test]
async fn what_a_peer_owes_does_not_hold_up_later_replays() {
    // Another attribute set, so a replay evaluates it on its own.
    let other = || announce_from(TWO, vec![65002, 65003]);
    for answer in [Unanswered::Basic, Unanswered::NoBegin, Unanswered::NoEnd] {
        for why in [
            "turned on",
            "graceful restart",
            "limit withheld",
            "open refresh",
        ] {
            let context = format!("{answer:?}, {why}");
            let mut f = fixture_with(vrps(covering(&[ONE])), deny_invalid(true), |config| {
                config.retain_pre_policy = why != "turned on";
                config.peer.graceful_restart = why == "graceful restart";
                config.max_prefix_action = MaxPrefixAction::Shutdown;
                config.max_prefixes_ipv4 = Some(1);
                if why == "limit withheld" {
                    config.max_prefix_action = MaxPrefixAction::Block;
                    config.max_prefixes_received_ipv6 = Some(1);
                }
            })
            .await;
            negotiate(&mut f.session, answer != Unanswered::Basic, false);
            if why == "graceful restart" {
                let mut negotiated = f.session.negotiated.as_deref().unwrap().clone();
                negotiated.peer_restart_state = true;
                negotiated.peer_gr_families = [V4, V6]
                    .map(|(afi, safi)| rustbgpd_wire::GracefulRestartFamily {
                        afi,
                        safi,
                        forwarding_preserved: true,
                    })
                    .to_vec();
                install_test_negotiated_session(&mut f.session, negotiated);
            }
            f.announce(ONE).await;
            f.session.process_update(other()).await;
            match why {
                "turned on" => f.session.set_retain_pre_policy(true),
                "limit withheld" => {
                    for index in 0..2 {
                        f.session
                            .process_update(ipv6_announce(v6_prefix(index), 0))
                            .await;
                    }
                    let gap = Coverage::Partial(PrePolicyGap::LimitWithheld);
                    assert_eq!(coverage(&f.session, V6.0), gap);
                }
                "open refresh" => f.session.begin_refresh_accounting(V6.0, V6.1),
                _ => {}
            }
            tokio::time::pause();
            let mut limits = ImportLimits::from(&f.session.config);
            limits.max_prefix_action = MaxPrefixAction::Shutdown;
            limits.max_prefixes_received_ipv6 = None;
            f.install_with(invalid_or(THREE), limits).await.unwrap();
            f.replay(V4).await.unwrap();
            f.replay(V6).await.unwrap();
            if why == "open refresh" {
                f.session.end_refresh_accounting(V6.0, V6.1);
            }
            if answer == Unanswered::NoEnd {
                f.session.begin_refresh_accounting(V6.0, V6.1);
            }
            f.drain().await;
            assert!(owed(&f.session), "{context}");
            f.session.received_eor_families.extend([V4, V6]);
            let store = f.session.validation_retention.as_ref().unwrap();
            if !store.covers_validation() {
                // Nothing can be replayed here before a whole refresh.
                assert_eq!(answer, Unanswered::NoEnd, "{context}");
                tokio::time::resume();
                continue;
            }
            for (round, invalid) in [TWO, ONE, TWO, ONE].into_iter().enumerate() {
                f.revalidate(vrps(covering(&[invalid])), ValidationDelta::Rpki(None))
                    .await;
                f.drain().await;
                f.survives(1, &format!("{context}, round {round}"));
                tokio::time::advance(Duration::from_secs(200)).await;
                f.session.expire_refresh_accounting_windows().unwrap();
                expire(&mut f.session).await;
            }
            tokio::time::resume();
        }
    }
}

/// Changes that keep coming raise what a replay may hold, never how long.
#[tokio::test]
async fn later_changes_do_not_extend_the_allowance() {
    // With the same limits, another family's, and a lower one.
    for (ipv4, ipv6) in [(1, None), (1, Some(10)), (0, None)] {
        let mut f = limited(MaxPrefixAction::Shutdown, 1, deny(&[])).await;
        f.announce(ONE).await;
        tokio::time::pause();
        f.install(deny(&[v4(THREE)])).await.unwrap();
        f.replay(V4).await.unwrap();
        let first = deadline(&f.session).unwrap();
        f.announce(TWO).await;
        for chain in [deny(&[]), deny(&[v4(THREE)]), deny(&[])] {
            tokio::time::advance(Duration::from_secs(90)).await;
            assert!(!expire(&mut f.session).await);
            let mut limits = ImportLimits::from(&f.session.config);
            limits.max_prefixes_ipv4 = Some(ipv4);
            limits.max_prefixes_ipv6 = ipv6;
            f.install_with(chain, limits).await.unwrap();
            assert_eq!(f.session.fsm.state(), SessionState::Established);
            assert_eq!(deadline(&f.session), Some(first), "{ipv4} {ipv6:?}");
        }
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(expire(&mut f.session).await);
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{ipv4} {ipv6:?}");
        tokio::time::resume();
    }
}

/// The run loop keeps the deadline while the RIB takes no input, but for the
/// few seconds a withdrawal may need to be read.
#[tokio::test]
async fn a_later_change_does_not_extend_the_deadline_of_a_parked_session() {
    let mut f = limited(MaxPrefixAction::Shutdown, 1, deny(&[])).await;
    f.announce(ONE).await;
    f.session.timers.stop_all();
    tokio::time::pause();
    f.install(deny(&[v4(THREE)])).await.unwrap();
    f.replay(V4).await.unwrap();
    f.announce(TWO).await;
    let first = deadline(&f.session).unwrap();
    tokio::time::advance(Duration::from_secs(240)).await;
    let mut limits = ImportLimits::from(&f.session.config);
    limits.max_prefixes_ipv6 = Some(10);
    f.install_with(deny(&[]), limits).await.unwrap();
    f.replay(V4).await.unwrap();
    f.replay(V6).await.unwrap();
    let rib = f.session.rib_tx.clone();
    while rib.try_send(placeholder_routes_received()).is_ok() {}
    f.session
        .send_to_rib(placeholder_routes_received())
        .unwrap();
    let (commands, rx) = mpsc::channel(4);
    f.session.commands = rx;
    let actor = tokio::spawn(async move { f.session.run().await });
    tokio::time::sleep_until(first + Duration::from_secs(7)).await;
    let state = crate::PeerHandle::query_state_with(commands, Duration::from_secs(1))
        .await
        .unwrap();
    actor.abort();
    assert_eq!(state.fsm_state, SessionState::Idle);
}

/// Turned off, the setting drops the rejects no validation change reverses.
/// Turned on again, a policy change needs them from the peer.
#[tokio::test]
async fn turning_the_setting_off_ends_the_claim_to_hold_all_but_withheld_routes() {
    let mut f = limited(MaxPrefixAction::Block, 5, static_deny(&[v4(ONE)])).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4];
    install_test_negotiated_session(&mut f.session, negotiated);
    f.session.local_revalidation = true;
    set_limits(&mut f.session, |config| {
        config.max_prefixes_received_ipv4 = Some(2);
    })
    .await;
    for route in [ONE, TWO, THREE] {
        f.announce(route).await;
    }
    assert!(f.session.import_replay_available());
    set_limits(&mut f.session, |config| config.retain_pre_policy = false).await;
    assert_eq!(f.retained(ONE), None);
    set_limits(&mut f.session, |config| config.retain_pre_policy = true).await;
    let answer = f.install(deny(&[])).await;
    assert!(matches!(
        answer,
        Err(PeerCommandError::RouteRefreshUnsupported)
    ));
}

/// The new policy accepts another path of the prefix, and its ID comes first.
#[tokio::test]
async fn a_swap_of_path_ids_at_the_path_limit_keeps_the_newly_accepted_one() {
    let by_med = |med| {
        import_chain(vec![PolicyStatement {
            match_rpki_validation: None,
            match_med_ge: Some(med),
            match_med_le: Some(med),
            ..deny_invalid_statement(true)
        }])
    };
    for action in [MaxPrefixAction::Shutdown, MaxPrefixAction::Block] {
        let mut f = limited(action, 10, by_med(1)).await;
        f.session.config.peer.paths_limit_receive_max = 1;
        negotiate(&mut f.session, true, true);
        for id in [1, 2] {
            let sent = Sent {
                med: id,
                origin: 65010,
            };
            f.session
                .process_update(sent_message((v4(ONE), id), sent, true))
                .await;
        }
        assert_eq!(f.rib_routes().0, vec![v4(ONE)]);
        f.install(by_med(2)).await.unwrap();
        f.finish().await;
        f.survives(1, "one path of the prefix is accepted");
        assert_eq!(f.retained_path(ONE, 1), Some(true), "{action:?}");
        assert_eq!(f.retained_path(ONE, 2), Some(false), "{action:?}");

        // Two are over the limit, however they are ordered.
        f.install(deny(&[])).await.unwrap();
        f.finish().await;
        // Each path was over the limit once, in a replay.
        let attempts = add_path_receive_attempts(&f.session, "ipv4_unicast", action.as_str());
        assert!(
            (attempts - 2.0).abs() < f64::EPSILON,
            "{action:?}: {attempts}"
        );
        if action == MaxPrefixAction::Shutdown {
            assert_eq!(f.session.fsm.state(), SessionState::Idle);
            continue;
        }
        assert_eq!(f.retained_path(ONE, 1), Some(true));
        assert_eq!(f.retained_path(ONE, 2), Some(false));
        f.session
            .process_update(model_withdraw((v4(ONE), 1), true))
            .await;
        f.drain().await;
        assert_eq!(f.retained_path(ONE, 2), Some(true), "its turn");
    }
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
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent settings of one random history"
)]
struct World {
    f: Fixture,
    rng: Rng,
    add_path: bool,
    /// The peer supports route refresh, and marks its begin and end.
    refresh: bool,
    enhanced: bool,
    /// It answers no request while the history runs.
    silent: bool,
    /// What the session asks of the peer.
    requests: mpsc::UnboundedReceiver<bytes::Bytes>,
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
    /// Since when its refresh is open.
    open: [Option<tokio::time::Instant>; 2],
    /// `retain_pre_policy`. Without it, `local_revalidation` keeps less.
    retain: bool,
    /// Accepted under an older policy until the peer sends them again, in an
    /// order it picks.
    left: BTreeSet<Key>,
    /// Accepted, and the peer will not send them again in the refresh that is
    /// open. They count until it ends.
    gone: BTreeSet<Key>,
    /// The session has yet to be told of a change in full.
    untold: bool,
    /// A policy started to read a table, which excuses one allowance.
    starts_reading: bool,
    /// The last tables it was told of.
    told: ValidationSnapshot,
    /// The setting goes off and on.
    switches: bool,
    /// The received-prefix limits, when they go off and on.
    toggles: Option<[Option<u32>; 2]>,
    /// Announced over a limit that also bounds the store.
    unkept: BTreeSet<Key>,
    /// Since when more is accepted than a shutdown limit allows, and how often
    /// the time for that ran out.
    over_since: Option<tokio::time::Instant>,
    expired: u32,
    /// It did before the replay was done, which gets no more time.
    strict: bool,
    /// IPv4 alone, or IPv6 too.
    families: u32,
    /// The peer came back by graceful restart, and may send its End-of-RIB.
    restarted: bool,
    /// `local_revalidation` is off: a table reaches it only by requests.
    asked_only: bool,
}

impl World {
    async fn new(seed: u64, retain: bool, configure: impl FnOnce(&mut TransportConfig)) -> Self {
        let mut rng = Rng(seed + 1);
        // The rest of the seed picks the limits.
        let add_path = seed % 2 == 1;
        let (refresh, enhanced) = (!(seed / 24).is_multiple_of(3), seed / 24 % 3 == 1);
        let families = 1 + u32::from((seed / 216).is_multiple_of(2));
        let rules = Rules::draw(&mut rng, 1);
        let table = random_vrps(&mut rng);
        let mut f = fixture_with(vrps(table.clone()), rules.chain(), |config| {
            config.retain_pre_policy = retain;
            config.peer.families = vec![V4, V6];
            config.peer.paths_limit_receive_max = 4;
            configure(config);
        })
        .await;
        negotiate(&mut f.session, true, add_path);
        let mut negotiated = f.session.negotiated.as_deref().unwrap().clone();
        negotiated.peer_route_refresh = refresh;
        negotiated.peer_enhanced_route_refresh = enhanced;
        negotiated.negotiated_families.truncate(families as usize);
        install_test_negotiated_session(&mut f.session, negotiated);
        let (writer, requests) = mpsc::unbounded_channel();
        f.session.writer_priority_tx = Some(writer);
        f.session.writer_refresh_pending = None;
        let silent = rng.below(4) == 0;
        let told = f.validation.borrow().clone();
        Self {
            f,
            rng,
            add_path,
            refresh,
            enhanced,
            silent,
            requests,
            rules,
            table,
            sent: BTreeMap::new(),
            rib: BTreeMap::new(),
            stale: [None, None],
            asked: [false; 2],
            sending: [None, None],
            open: [None; 2],
            retain,
            left: BTreeSet::new(),
            gone: BTreeSet::new(),
            untold: false,
            starts_reading: false,
            told,
            switches: false,
            toggles: None,
            unkept: BTreeSet::new(),
            over_since: None,
            expired: 0,
            strict: false,
            families,
            restarted: false,
            asked_only: false,
        }
    }

    /// It came back by graceful restart. The RIB may hold older routes of each
    /// family until End-of-RIB.
    fn restart(&mut self) {
        self.restarted = true;
        let session = &mut self.f.session;
        session.config.peer.graceful_restart = true;
        let negotiated = Arc::make_mut(session.negotiated.as_mut().unwrap());
        negotiated.peer_restart_state = true;
        negotiated.peer_gr_families = [V4, V6]
            .map(|(afi, safi)| rustbgpd_wire::GracefulRestartFamily {
                afi,
                safi,
                forwarding_preserved: true,
            })
            .to_vec();
    }

    async fn end_of_rib(&mut self) {
        let family = self.rng.below(self.families) as usize;
        let attrs = match family {
            0 => vec![],
            _ => vec![v6_unreach_all(vec![])],
        };
        let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
        self.f.session.process_update(update).await;
        assert!(!self.f.session.rib_may_retain([V4, V6][family]));
        self.drain_rib();
    }

    fn up(&self) -> bool {
        self.f.session.fsm.state() == SessionState::Established
    }

    /// Whether a new session accepts the route, and with what preference.
    fn verdict(&self, key: &Key) -> Option<(u32, u32)> {
        self.verdict_with(&self.f.validation.borrow(), key)
    }

    fn verdict_with(&self, tables: &ValidationSnapshot, key: &Key) -> Option<(u32, u32)> {
        let sent = self.sent.get(key)?;
        let family = family_of(key);
        let index = (0..PREFIXES)
            .find(|&index| model_prefix(family, index) == key.0)
            .unwrap();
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
        let received = || self.sent.keys().chain(&self.gone);
        let count = unique(received());
        let bounds = [
            config.max_prefixes_received_ipv4,
            config.max_prefixes_received_ipv6,
        ];
        let tracked = bounds[0].is_some();
        count
            .iter()
            .zip(bounds)
            .any(|(&count, bound)| bound.is_some_and(|b| count > b as usize))
            || tracked && most_paths(received()) > usize::from(config.peer.paths_limit_receive_max)
    }

    fn kept(&self) -> BTreeSet<Key> {
        let Some(store) = self.f.session.validation_retention.as_ref() else {
            return BTreeSet::new();
        };
        let kept = |key: &&Key| store.retained(key).is_some() && !store.is_dead(key);
        self.sent.keys().filter(kept).copied().collect()
    }

    /// With a received-prefix limit, every kept route counts, and no refused
    /// path that the peer has withdrawn, or left out of a refresh, does.
    fn check_received(&self, context: &str) {
        let session = &self.f.session;
        let plain = session.rejected_plain_prefixes.iter().map(|&p| (p, 0));
        for key in session.rejected_paths.iter().copied().chain(plain) {
            assert!(
                self.sent.contains_key(&key) || self.gone.contains(&key),
                "{context}: {key:?} is counted and not announced"
            );
        }
        for key in &self.kept() {
            let counted = if session.receives_add_path_for_prefix(key.0) {
                session.known_paths.contains(key) || session.rejected_paths.contains(key)
            } else {
                session.has_accepted_identity(key.0) || session.has_rejected_identity(key.0)
            };
            assert!(
                !session.tracks_received(key.0) || counted,
                "{context}: {key:?} is kept and not counted"
            );
        }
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
        while let Ok(frame) = self.requests.try_recv() {
            // The type, and the AFI of a ROUTE-REFRESH.
            if frame[18] == 5 {
                self.asked[usize::from(frame[20] == 2)] = true;
            }
        }
    }

    /// Whether the session may close: what a new session would accept is over
    /// a limit, also with what only the peer can put right. The daemon has no
    /// say in the order of what the peer sends.
    fn may_close(&self) -> bool {
        let mut accepted = self.accepted();
        let covered = self.covered();
        let left = |key: &&Key| !covered || self.left.contains(key) || self.gone.contains(key);
        accepted.extend(self.rib.keys().filter(left));
        self.over(&accepted) || self.received_over() || self.strict
    }

    /// Only the peer can bring the family's routes under a change. What only a
    /// table refuses that the session was not told of can run here.
    fn leave_to_peer(&mut self, family: usize) {
        let stays =
            |key: &&Key| family_of(key) == family && self.verdict_with(&self.told, key).is_none();
        let left: Vec<_> = self.rib.keys().filter(stays).copied().collect();
        self.left.extend(left);
    }

    /// Whether nothing explains more routes than the limits allow: each has
    /// its current result, and the session was told of every change.
    fn quiet(&self) -> bool {
        let session = &self.f.session;
        !self.untold
            && !self.starts_reading
            && session.import_allowance.is_none()
            && !session.revalidation_pending()
            && self.rib.keys().all(|key| self.verdict(key).is_some())
    }

    /// Without an open episode, no more is accepted than the limits allow.
    fn check_limits(&self, context: &str) {
        let accepted: BTreeSet<_> = self.rib.keys().copied().collect();
        assert!(
            !self.up() || self.f.session.import_allowance.is_some() || !self.over(&accepted),
            "{context}: over a limit without an episode"
        );
    }

    /// The session lasts unless it may close, or did so `before`: closing
    /// empties the store.
    fn check_up(&self, before: bool, context: &str) {
        assert!(
            self.up() || before || self.may_close(),
            "{context}: closed within its limits"
        );
    }

    /// Whether what is kept answers a validation change.
    fn covered(&self) -> bool {
        let store = self.f.session.validation_retention.as_ref();
        store.is_none_or(ValidationRetention::covers_validation)
    }

    fn negotiated(&self) -> Vec<(Afi, Safi)> {
        [V4, V6][..self.families as usize].to_vec()
    }

    /// Whether the store takes every route of the family.
    fn keeps_all(&self, family: usize) -> bool {
        self.f.session.keeps_withheld()
            && coverage(&self.f.session, [V4, V6][family].0) != Coverage::Missing
    }

    async fn announce(&mut self, key: Key, context: &str) {
        self.gone.remove(&key);
        let update = sent_message(key, self.sent[&key], self.add_path);
        let (may_close, quiet) = (self.may_close(), self.quiet());
        self.f.session.process_update(update).await;
        self.drain_rib();
        self.check_up(may_close, context);
        assert!(
            !quiet || !self.up() || self.f.session.import_allowance.is_none(),
            "{context}: a leak got an allowance"
        );
        self.check_limits(context);
        if self.up() && self.keeps_all(family_of(&key)) && !self.kept().contains(&key) {
            assert!(self.received_over(), "{context}: not kept");
            self.unkept.insert(key);
        } else {
            self.unkept.remove(&key);
        }
    }

    /// What the run loop does before it takes any input.
    async fn begin_turn(&mut self, context: &str) {
        if !self.up() {
            return;
        }
        let may_close = self.may_close();
        self.f.session.settle_import_replay().await;
        self.drain_rib();
        self.check_up(may_close, &format!("{context} settling"));
        let pending = self.f.session.revalidation_pending();
        self.strict &= pending;
        assert!(
            !self.up() || pending || !self.f.session.holds_import_limits(),
            "{context}: an episode is open with nothing to do"
        );
        self.check_limits(context);
    }

    /// One run-loop turn on the kept input. It never drops input, and ends the
    /// session only for a result that is over a limit.
    async fn turn(&mut self, context: &str) -> bool {
        self.begin_turn(context).await;
        let (replaying, sweeping) = self.f.session.begin_retention_turn();
        if !replaying && !sweeping {
            return false;
        }
        let (before, may_close) = (self.kept(), self.may_close());
        self.f.session.advance_retention(replaying).await;
        self.drain_rib();
        self.check_up(may_close, &format!("{context} replaying"));
        if self.up() && self.retain {
            assert_eq!(self.kept(), before, "{context}: a replay lost input");
        }
        true
    }

    /// The peer announces a route, mostly one that fits the limits, or few
    /// sessions would last.
    async fn announce_any(&mut self, med: u32, context: &str) {
        let family = self.rng.below(self.families) as usize;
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
        // Blocking keeps the session, so with limits that come and go all are.
        let fit = self.toggles.is_none() && !self.may_close();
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
            self.begin_turn(context).await;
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
    async fn replay_all(&mut self, data: bool, med: u32, context: &str) {
        for (family, name) in self.negotiated().into_iter().enumerate() {
            self.meanwhile(med, context).await;
            if !self.up() {
                return;
            }
            let session = &self.f.session;
            // New data runs over the kept routes of a restarted peer at once,
            // unless the peer still owes the family for a new policy.
            let covered = session.retained_input_covers(name)
                || data
                    && !session
                        .gr_retained_connection
                        .import_replay_owed(|owed| owed == name)
                    && (!self.refresh
                        || session
                            .validation_retention
                            .as_ref()
                            .is_some_and(|store| store.gap(name.0).is_none()));
            let work = self.f.session.revalidation_pending()
                || self.f.session.import_allowance.is_some()
                || (self.kept().iter().chain(&self.gone)).any(|key| family_of(key) == family);
            let answer = self.f.replay(name).await;
            assert!(
                work || self.f.session.import_allowance.is_none(),
                "{context}: an allowance for {name:?} without a route"
            );
            if covered {
                answer.unwrap();
            } else {
                assert!(self.refresh, "{context}: nobody can replay {name:?}");
                self.asked[family] = true;
                // What a new table refuses runs here once nothing is missing.
                if !data {
                    self.leave_to_peer(family);
                }
            }
        }
    }

    fn draw_limits(&mut self) -> ImportLimits {
        let config = &self.f.session.config;
        let mut limits = ImportLimits::from(config);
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
        if let Some(received) = self.toggles {
            let on = self.rng.below(2) == 0;
            let [ipv4, ipv6] = received.map(|limit| limit.filter(|_| on));
            limits.max_prefixes_received_ipv4 = ipv4;
            limits.max_prefixes_received_ipv6 = ipv6;
        }
        limits
    }

    /// Other limits under the same policy. The next UPDATE enforces them.
    async fn change_limits(&mut self, med: u32, context: &str) {
        let limits = self.draw_limits();
        set_limits(&mut self.f.session, |config| limits.apply(config)).await;
        self.drain_rib();
        self.end_time_over();
        assert!(
            self.up() || self.may_close(),
            "{context}: closed by a limit"
        );
        if self.up() {
            self.announce_any(med, context).await;
        }
    }

    /// A new policy, sometimes with other limits, and most often one whose
    /// result is within them.
    async fn change_policy(&mut self, step: u32, context: &str) {
        // Tables can come at any time, and the session is told of them later.
        let tables = self.rng.below(6);
        let mut deltas = Vec::new();
        if tables == 0 {
            deltas = self.use_new_tables();
        }
        let before = self.rules;
        let config = self.f.session.config.clone();
        let limits = if self.rng.below(2) == 0 {
            self.draw_limits()
        } else {
            ImportLimits::from(&config)
        };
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
            self.tell(deltas, step, context).await;
            return;
        }
        self.drain_rib();
        self.end_time_over();
        for (family, name) in self.negotiated().into_iter().enumerate() {
            if !self.f.session.retained_input_covers(name) {
                self.leave_to_peer(family);
            }
        }
        assert!(
            self.up() || self.may_close(),
            "{context}: closed by the change"
        );
        if self.up() && !self.refresh {
            let kept = self.kept();
            for key in self.sent.keys() {
                assert!(
                    kept.contains(key) || self.unkept.contains(key),
                    "{context}: nobody can replay {key:?}"
                );
            }
        }
        self.untold = true;
        let reads = |rules: Rules| [rules.rpki || rules.prefer_valid, rules.aspa];
        let (old, new) = (reads(before), reads(self.rules));
        self.starts_reading |= !old[0] && new[0] || !old[1] && new[1];
        if tables == 1 {
            deltas = self.use_new_tables();
        }
        self.replay_all(false, step, context).await;
        self.untold = false;
        self.tell(deltas, step, context).await;
    }

    fn accepted(&self) -> BTreeSet<Key> {
        let accepted = |key: &&Key| self.verdict(key).is_some();
        self.sent.keys().filter(accepted).copied().collect()
    }

    /// Put new tables in use, mostly some whose result is within the limits.
    /// Returns what the session has yet to be told.
    fn use_new_tables(&mut self) -> Vec<ValidationDelta> {
        let before = self.f.validation.borrow().clone();
        let mut deltas = Vec::new();
        let table = self.table.clone();
        for _ in 0..8 {
            deltas.clear();
            let mut snapshot = before.clone();
            self.table.clone_from(&table);
            if self.rng.below(3) != 0 {
                if self.rng.below(3) == 0 {
                    // One that covers no route.
                    let far = vrp([198, 18, 0, 0], 65010);
                    match self.table.iter().position(|entry| *entry == far) {
                        Some(index) => drop(self.table.remove(index)),
                        None => self.table.push(far),
                    }
                } else {
                    self.table = random_vrps(&mut self.rng);
                }
                let only = |a: &[VrpEntry], b: &[VrpEntry]| -> Vec<_> {
                    a.iter().filter(|e| !b.contains(e)).cloned().collect()
                };
                let mut changed = only(&table, &self.table);
                changed.extend(only(&self.table, &table));
                snapshot.vrp_table = vrps(self.table.clone()).vrp_table;
                deltas.push(if self.rng.below(3) != 0 {
                    leading_to(&snapshot, changed_vrps(changed))
                } else {
                    ValidationDelta::Rpki(None)
                });
            }
            if self.rng.below(3) != 0 {
                snapshot.aspa_table = Some(Arc::new(AspaTable::new(vec![AspaRecord {
                    customer_asn: 65010 + self.rng.below(2),
                    provider_asns: vec![65002 + self.rng.below(2)],
                }])));
                deltas.push(if self.rng.below(3) != 0 {
                    leading_to(&snapshot, changed_asns(&[65010, 65011]))
                } else {
                    ValidationDelta::Aspa(None)
                });
            }
            self.f.validation.send_replace(snapshot);
            if !self.over(&self.accepted()) {
                break;
            }
        }
        self.untold = true;
        deltas
    }

    fn switch_retain(&mut self, retain: bool) {
        self.retain = retain;
        self.f.session.set_retain_pre_policy(retain);
        if retain && self.refresh {
            self.asked = [true, self.families == 2];
        }
    }

    async fn change_validation(&mut self, med: u32, context: &str) {
        // The peer is mostly in a refresh when it is asked for a new table.
        if self.asked_only && self.refresh && !self.silent {
            for family in 0..self.families as usize {
                if self.sending[family].is_none() && self.rng.below(4) != 0 {
                    self.asked[family] = true;
                    self.step_refresh(family, false, context).await;
                }
            }
        }
        // Or the setting has just come on, and the refresh that makes the kept
        // input complete has sent all it has when the table changes.
        let refills = self.switches && self.enhanced && self.rng.below(3) == 0;
        if refills {
            self.switch_retain(false);
            self.switch_retain(true);
            for family in 0..self.families as usize {
                while self.up()
                    && self.sending[family]
                        .as_ref()
                        .is_none_or(|left| !left.is_empty())
                {
                    self.step_refresh(family, false, context).await;
                }
            }
        }
        let deltas = self.use_new_tables();
        self.tell(deltas, med, context).await;
        for family in 0..self.families as usize {
            while refills && self.up() && self.sending[family].is_some() {
                self.step_refresh(family, true, context).await;
            }
        }
        // Often the next thing is a route over the limit.
        if self.up() && (self.asked_only || refills || self.rng.below(3) == 0) {
            while self.turn(context).await {}
            for _ in 0..4 {
                if self.up() {
                    self.announce_any(med, context).await;
                }
            }
        }
    }

    async fn tell(&mut self, deltas: Vec<ValidationDelta>, med: u32, context: &str) {
        self.untold = true;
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
            // Without `local_revalidation` the peer manager asks for a replay.
            if self.restarted
                || self.asked_only
                || !matches!(
                    self.f.session.revalidate_import(&delta),
                    ImportRevalidation::Local { .. }
                )
            {
                assert!(
                    self.refresh || self.restarted || self.asked_only,
                    "{context}: nobody can re-evaluate {delta:?}"
                );
                self.told = self.f.validation.borrow().clone();
                self.replay_all(true, med, context).await;
            }
        }
        self.told = self.f.validation.borrow().clone();
        self.untold = false;
    }

    /// The peer works on its answer to a refresh request. It may leave out the
    /// end of one, but not of the `last`.
    async fn step_refresh(&mut self, family: usize, last: bool, context: &str) {
        let (afi, safi) = [V4, V6][family];
        let of_family = |key: &Key| family_of(key) == family;
        let Some(left) = self.sending[family].as_mut() else {
            if std::mem::take(&mut self.asked[family]) {
                // The begin of one before End-of-RIB is ignored.
                if self.enhanced && !self.f.session.rib_may_retain((afi, safi)) {
                    self.f.session.begin_refresh_accounting(afi, safi);
                    self.drain_rib();
                    self.stale[family] = Some(self.rib.keys().copied().filter(of_family).collect());
                    self.open[family] = Some(tokio::time::Instant::now());
                }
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
        if self.open[family].is_some() && (last || self.rng.below(4) != 0) {
            self.f.session.end_refresh_accounting(afi, safi);
            self.close_refresh(family);
        }
    }

    fn close_refresh(&mut self, family: usize) {
        self.open[family] = None;
        self.gone.retain(|key| family_of(key) != family);
        for key in self.stale[family].take().into_iter().flatten() {
            self.rib.remove(&key);
        }
        self.drain_rib();
    }

    async fn step(&mut self, step: u32, context: &str) {
        let family = self.rng.below(self.families) as usize;
        let multipath = self.add_path && family == 0;
        let path_id = if multipath { 1 + self.rng.below(3) } else { 0 };
        let key = (model_prefix(family, self.rng.below(PREFIXES)), path_id);
        let context = format!("{context} step {step} {key:?}");
        self.begin_turn(&context).await;
        if !self.up() {
            return;
        }
        let rib = &self.rib;
        self.left.retain(|key| rib.contains_key(key));
        match self.rng.below(100) {
            0..=34 => self.announce_any(step, &context).await,
            35..=42 => {
                self.sent.remove(&key);
                self.unkept.remove(&key);
                let store = self.f.session.validation_retention.as_ref();
                let unsent = self.stale[family]
                    .as_ref()
                    .is_some_and(|keys| keys.contains(&key))
                    || self.open[family].is_some()
                        && store.is_some_and(|store| {
                            !store.is_dead(&key) && store.awaits_refresh(&key)
                        });
                if unsent && self.rng.below(2) == 0 {
                    // The refresh ends without it.
                    self.gone.insert(key);
                    return;
                }
                self.f
                    .session
                    .process_update(model_withdraw(key, multipath))
                    .await;
                self.drain_rib();
            }
            43..=52 => self.change_policy(step, &context).await,
            53..=62 => self.change_validation(step, &context).await,
            63..=64 if self.refresh => self.asked[family] = true,
            65 => self.change_limits(step, &context).await,
            66..=78 if self.refresh && !self.silent => {
                self.step_refresh(family, false, &context).await;
            }
            79..=84 if self.switches => {
                self.switch_retain(!self.retain);
            }
            85..=90 => {
                tokio::time::advance(Duration::from_secs(100 + u64::from(self.rng.below(200))))
                    .await;
                self.pass_deadline().await;
            }
            _ => {
                self.turn(&context).await;
            }
        }
        self.check_time_over(&context);
    }

    async fn pass_deadline(&mut self) {
        self.f.session.expire_refresh_accounting_windows().unwrap();
        for family in 0..2 {
            let open = self.open[family];
            if open.is_some_and(|at| at.elapsed() >= rustbgpd_rib::ERR_REFRESH_TIMEOUT) {
                self.close_refresh(family);
            }
        }
        if expire(&mut self.f.session).await {
            self.expired += 1;
            self.strict = self.f.session.revalidation_pending();
        }
        self.drain_rib();
    }

    /// A limit that goes up can end the time over it before the step does.
    fn end_time_over(&mut self) {
        if !self.up() || !self.over(&self.rib.keys().copied().collect()) {
            self.over_since = None;
        }
    }

    /// No order of changes keeps a session over its limits for longer than one
    /// deadline.
    fn check_time_over(&mut self, context: &str) {
        let accepted: BTreeSet<_> = self.rib.keys().copied().collect();
        self.end_time_over();
        if !self.up() || !self.over(&accepted) {
            return;
        }
        assert!(!self.strict, "{context}: more time for one replay");
        let since = *self
            .over_since
            .get_or_insert_with(tokio::time::Instant::now);
        assert!(
            since.elapsed() < rustbgpd_rib::ERR_REFRESH_TIMEOUT,
            "{context}: over a limit for {:?}",
            since.elapsed()
        );
    }

    /// Let the peer and the run loop finish what is left. A refresh that only
    /// its timeout ends can make room, and then the peer is asked once more.
    async fn settle(&mut self, context: &str) {
        for _ in 0..2 {
            self.settle_requests(context).await;
            // Routes only the peer could send again may still be over a limit.
            tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
            self.pass_deadline().await;
        }
    }

    async fn settle_requests(&mut self, context: &str) {
        for round in 0.. {
            assert!(round < 1000, "{context}: never settles");
            let mut worked = self.turn(context).await;
            for family in 0..2 {
                if self.up() && (self.asked[family] || self.sending[family].is_some()) {
                    self.step_refresh(family, true, context).await;
                    worked = true;
                }
            }
            if !worked || !self.up() {
                break;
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
        assert!(
            !owed(session) || self.refresh && (!self.enhanced || self.restarted),
            "{context}: a replay is still owed"
        );
        let config = &session.config;
        // Only a limit that also bounds the store can leave it incomplete.
        let bounded = config.max_prefixes_received_ipv4.is_some() || self.toggles.is_some();
        let store = session.validation_retention.as_ref();
        assert!(
            !self.retain
                || self.switches
                || bounded
                || self.refresh
                || store.unwrap().is_complete(),
            "{context}: incomplete"
        );
        // A family that lacks a route says so, also after a replay.
        for (family, (afi, _)) in [V4, V6].into_iter().enumerate() {
            if self.retain && store.unwrap().gap(afi).is_none() {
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
            let paths = accepted.iter().filter(|other| other.0 == key.0).count();
            let full = bound.is_some_and(|b| count[family] == b as usize) && paths == 0;
            if kept.contains(key) {
                assert!(
                    full || paths >= usize::from(config.peer.paths_limit_receive_max),
                    "{context}: {key:?} is withheld with room left"
                );
                withheld[family] |= full;
            } else if self.refresh && !self.add_path && self.toggles.is_none() {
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
            if store.is_some_and(|store| store.holds_family([V4, V6][family].0)) {
                assert_eq!(
                    session.max_prefix_scope_blocking(scope),
                    withheld[family],
                    "{context}: the reported episode"
                );
            }
        }
    }
}

/// One random history, which ends as in a new session if it does not close.
async fn random_session(seed: u64, toggles: bool, restarted: bool, asked_only: bool) -> World {
    let block = seed % 4 < 2;
    let limit = seed / 4 % 6;
    // The setting is on, `local_revalidation` is alone, or it switches.
    let retention = seed / 72 % 3;
    let mut world = World::new(seed, retention != 1, |config| {
        config.local_revalidation &= !asked_only;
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
                if toggles {
                    config.peer.paths_limit_receive_max = 1;
                }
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
    world.switches = retention == 2;
    world.asked_only = asked_only;
    if restarted {
        world.restart();
    }
    if toggles {
        let limits = ImportLimits::from(&world.f.session.config);
        world.toggles = Some([
            limits.max_prefixes_received_ipv4,
            limits.max_prefixes_received_ipv6,
        ]);
    }
    let context = format!(
        "seed {seed} block {block} limit {limit} retention {retention} families {} add_path {} \
         refresh {} enhanced {} silent {}",
        world.families, world.add_path, world.refresh, world.enhanced, world.silent
    );
    tokio::time::pause();
    let steps = 20 + world.rng.below(120);
    for step in 2..steps {
        world.step(step, &context).await;
        if restarted && world.up() && world.rng.below(60) == 0 {
            world.end_of_rib().await;
        }
        if toggles && world.up() && world.rng.below(8) == 0 {
            world.asked[0] |= world.refresh;
            world.change_limits(step, &context).await;
        }
        world.check_received(&context);
        if !world.up() {
            break;
        }
    }
    if world.up() {
        world.settle(&context).await;
        world.check_received(&context);
    }
    tokio::time::resume();
    if world.up() {
        world.check(&context);
    } else {
        assert!(!block, "{context}: blocking never closes a session");
    }
    world
}

/// Random updates, withdrawals, policy and validation changes, refreshes,
/// run-loop turns and waits in every order, with and without each kind of
/// limit. The session ends as a new one would, and only a result that is over
/// a limit closes it or withholds a route.
#[tokio::test]
async fn a_replay_ends_as_a_new_session_whatever_its_order() {
    let (mut settled, mut closed, mut withheld, mut expired) = (0, 0, 0, 0);
    for seed in 0..864 {
        let world = random_session(seed, false, false, false).await;
        expired += world.expired;
        if world.up() {
            settled += 1;
            withheld += u32::from(world.rib.len() < world.accepted().len());
        } else {
            closed += 1;
        }
    }
    assert!(settled > 600, "only {settled} sessions lasted");
    assert!(closed > 100, "only {closed} sessions met a shutdown limit");
    assert!(
        withheld > 50,
        "only {withheld} sessions met a blocking limit"
    );
    assert!(expired > 20, "only {expired} deadlines passed");
}

/// The same while received-prefix limits go off and on. No route that is kept
/// leaves the received count.
#[tokio::test]
async fn kept_routes_count_whenever_a_received_limit_comes() {
    let blocks_received = |seed: &u64| seed % 4 < 2 && matches!(seed / 4 % 6, 3 | 5);
    let mut withheld = 0;
    for seed in (0..864).filter(blocks_received) {
        let world = random_session(seed, true, false, false).await;
        withheld += usize::from(world.rib.len() < world.accepted().len());
    }
    assert!(withheld > 30, "only {withheld} sessions met a limit");
}

/// The same after a graceful restart, whether or not End-of-RIB comes. New data
/// reaches every route, also of a peer that cannot send one again.
#[tokio::test]
async fn a_restarted_peers_routes_end_as_in_a_new_session() {
    let (mut settled, mut waiting) = (0, 0);
    for seed in (0..864).filter(|seed| seed / 72 % 3 == 0) {
        let world = random_session(seed, false, true, false).await;
        if world.up() {
            settled += 1;
            let mut families = world.negotiated().into_iter();
            waiting += u32::from(families.any(|family| world.f.session.rib_may_retain(family)));
        }
    }
    assert!(settled > 200, "only {settled} sessions lasted");
    assert!((50..settled).contains(&waiting), "{waiting} still wait");
}

/// The same without `local_revalidation`: only a request says that a table
/// changed, and the peer may announce other routes before it answers one.
#[tokio::test]
async fn a_peer_that_is_asked_for_each_table_ends_as_in_a_new_session() {
    let mut settled = 0;
    for seed in (0..864).filter(|seed| seed / 72 % 3 == 0) {
        for restarted in [false, true] {
            let world = random_session(seed, false, restarted, true).await;
            settled += u32::from(world.up());
        }
    }
    assert!(settled > 400, "only {settled} sessions lasted");
}

/// The peer owes the only family. The new policy refuses the accepted path,
/// which leaves room for the kept one, whichever is evaluated first.
#[tokio::test]
async fn a_kept_path_of_the_only_owed_family_waits_for_the_other() {
    for accepted in [1, 2] {
        let mut f = limited(MaxPrefixAction::Block, 10, deny(&[])).await;
        f.session.config.peer.paths_limit_receive_max = 1;
        f.session.config.peer.graceful_restart = true;
        let mut negotiated = negotiated_session(65002, false);
        negotiated.peer_route_refresh = true;
        negotiated.peer_enhanced_route_refresh = true;
        negotiated.peer_restart_state = true;
        negotiated.peer_gr_families = vec![rustbgpd_wire::GracefulRestartFamily {
            afi: V4.0,
            safi: V4.1,
            forwarding_preserved: true,
        }];
        negotiated
            .add_path_families
            .insert(V4, AddPathMode::Receive);
        install_test_negotiated_session(&mut f.session, negotiated);
        f.announce_path((v4(ONE), accepted), 2).await;
        f.announce_path((v4(ONE), 3 - accepted), 1).await;
        f.drain().await;
        assert!(!f.session.retained_input_covers(V4));
        assert_eq!(f.retained_path(ONE, accepted), Some(true));
        assert_eq!(f.retained_path(ONE, 3 - accepted), Some(false));
        f.rib_routes();
        let mut limits = ImportLimits::from(&f.session.config);
        limits.max_prefix_action = MaxPrefixAction::Shutdown;
        let policy = import_chain(vec![PolicyStatement {
            match_rpki_validation: None,
            match_med_ge: Some(2),
            ..deny_invalid_statement(true)
        }]);
        f.install_with(policy, limits).await.unwrap();
        f.replay(V4).await.unwrap();
        assert_eq!(f.next_refresh_request().await, Some(V4.0));
        f.drain().await;
        assert_eq!(
            f.session.fsm.state(),
            SessionState::Established,
            "accepted={accepted}"
        );
        assert_eq!(f.delivered_paths(v4(ONE)), [3 - accepted]);
    }
}

/// An open refresh leaves a path that `"block"` kept to the peer: the session
/// closes when the peer sends it again, not before, nor for one it has dropped.
#[tokio::test]
async fn a_kept_path_counts_in_a_refresh_once_the_peer_sends_it() {
    for repeated in [true, false] {
        let mut f = limited(MaxPrefixAction::Block, 10, deny(&[])).await;
        f.session.config.peer.paths_limit_receive_max = 1;
        negotiate(&mut f.session, true, true);
        for id in [1, 2] {
            f.announce_path((v4(ONE), id), id).await;
        }
        f.session.begin_refresh_accounting(V4.0, V4.1);
        stop_at_limits(&mut f.session).await;
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        f.announce_path((v4(ONE), 1), 1).await;
        if repeated {
            f.announce_path((v4(ONE), 2), 2).await;
            assert_eq!(f.session.fsm.state(), SessionState::Idle);
            continue;
        }
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.finish_sweep().await;
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        assert_eq!(f.retained_path(ONE, 2), None);
    }
}

/// A path over the path limit is kept and counts, and the peer opens a refresh,
/// in which it sends that path again or not.
async fn refreshed_capped_path(repeat: bool, toggle: bool) -> Fixture {
    let mut f = one_path(MaxPrefixAction::Block, deny(&[])).await;
    for id in [1, 2] {
        f.announce_path((v4(ONE), id), id).await;
    }
    assert_eq!(f.delivered_paths(v4(ONE)), [1]);
    receive_at_most(&mut f, Some(1)).await;
    assert_eq!(f.session.counted_paths(v4(ONE)), 2);
    f.session.begin_refresh_accounting(V4.0, V4.1);
    if toggle {
        receive_at_most(&mut f, None).await;
        receive_at_most(&mut f, Some(1)).await;
    }
    f.announce_path((v4(ONE), 1), 1).await;
    if repeat {
        f.announce_path((v4(ONE), 2), 4).await;
    }
    f.session.end_refresh_accounting(V4.0, V4.1);
    f.finish_sweep().await;
    f.drain().await;
    f.rib_routes();
    assert_eq!(f.retained_path(ONE, 1), Some(true));
    assert_eq!(f.retained_path(ONE, 2), repeat.then_some(false));
    f
}

#[tokio::test]
async fn a_capped_path_counts_after_a_refresh_that_repeats_it() {
    for (repeat, toggle) in [(false, false), (true, false), (true, true)] {
        let f = refreshed_capped_path(repeat, toggle).await;
        let counted = f.session.counted_paths(v4(ONE));
        assert_eq!(counted, 1 + usize::from(repeat), "{repeat} {toggle}");
        assert_eq!(received(&f), 1);
    }
}

/// The kept path takes the place of the accepted one, ahead of a new prefix.
#[tokio::test]
async fn a_repeated_capped_path_comes_before_a_new_prefix() {
    let mut f = refreshed_capped_path(true, false).await;
    let nlri = |addr| Ipv4NlriEntry {
        prefix: prefix(addr),
        path_id: 1,
    };
    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(sent_as_path(65010)),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    f.session
        .process_update(UpdateMessage::build(
            &[nlri(TWO)],
            &[nlri(ONE)],
            &attrs,
            true,
            true,
            Ipv4UnicastMode::Body,
        ))
        .await;
    f.drain().await;
    let (announced, _) = f.rib_routes();
    assert_eq!(
        (announced, f.retained_path(ONE, 2), f.retained_path(TWO, 1)),
        (vec![v4(ONE)], Some(true), None)
    );
}

/// How the peer takes back a path. All but the first announce it again, in an
/// UPDATE that is treated as a withdrawal.
#[derive(Clone, Copy, Debug)]
enum Removal {
    Withdrawal,
    AsLoop,
    WrongFirstAs,
    RouteLeak,
}

impl Removal {
    const ALL: [Self; 4] = [
        Self::Withdrawal,
        Self::AsLoop,
        Self::WrongFirstAs,
        Self::RouteLeak,
    ];

    fn of(self, route: [u8; 4], path_id: u32) -> UpdateMessage {
        let (as_path, leak) = match self {
            Self::Withdrawal => return ipv4_withdraw(prefix(route), path_id, true),
            Self::AsLoop => (vec![65002, 65001], None),
            Self::WrongFirstAs => (vec![65003], None),
            Self::RouteLeak => (vec![65002], Some(PathAttribute::OnlyToCustomer(65003))),
        };
        let mut attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(as_path)],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        attributes.extend(leak);
        let nlri = Ipv4NlriEntry {
            path_id,
            prefix: prefix(route),
        };
        UpdateMessage::build(&[nlri], &[], &attributes, true, true, Ipv4UnicastMode::Body)
    }
}

/// A path that waits over the path limit is accepted when the other one goes,
/// however that happens. The peer need not send it again.
#[tokio::test]
async fn a_kept_path_takes_the_room_of_one_treated_as_withdrawn() {
    for removal in Removal::ALL {
        let mut f = one_path(MaxPrefixAction::Block, deny(&[])).await;
        f.session.config.peer.local_role = Some(BgpRole::Provider);
        for id in [1, 2] {
            f.announce_path((v4(ONE), id), 1).await;
        }
        f.drain().await;
        assert_eq!(f.delivered_paths(v4(ONE)), [1]);
        assert_eq!(f.retained_path(ONE, 2), Some(false));
        f.session.process_update(removal.of(ONE, 1)).await;
        f.drain().await;
        assert_eq!(f.delivered_paths(v4(ONE)), [2], "{removal:?}");
        f.survives(1, "the kept path is accepted");
    }
}

/// The same under `"shutdown"`, where the path waits for a replay. Both settings
/// keep it.
#[tokio::test]
async fn a_path_that_waits_for_a_replay_takes_the_room_of_one_treated_as_withdrawn() {
    for retain in [false, true] {
        for removal in Removal::ALL {
            let mut f = shutdown_at_one_path(retain).await;
            f.session.config.peer.local_role = Some(BgpRole::Provider);
            f.announce_path((v4(ONE), 1), 1).await;
            f.announce_path((v4(THREE), 1), 1).await;
            // The replay is due for the other prefix alone.
            f.session
                .revalidate_import(&changed_vrps(vec![vrp(THREE, HOLDER)]));
            f.announce_path((v4(ONE), 2), 1).await;
            assert_eq!(f.retained_path(ONE, 2), Some(false));
            f.session.process_update(removal.of(ONE, 1)).await;
            f.drain().await;
            assert_eq!(
                f.delivered_paths(v4(ONE)),
                [1, 2],
                "{removal:?}, retain {retain}"
            );
            f.survives(2, "one path of each prefix is left");
        }
    }
}

/// A peer that stops at one path of a prefix, with either setting.
async fn shutdown_at_one_path(retain: bool) -> Fixture {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.local_revalidation = !retain;
        config.retain_pre_policy = retain;
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.peer.paths_limit_receive_max = 1;
    })
    .await;
    negotiate(&mut f.session, true, true);
    f
}

/// A path over the limit waits for a replay only while it is kept. Where its
/// family is not, it closes the session as it does without a replay.
#[tokio::test]
async fn a_path_over_the_limit_closes_the_session_whether_or_not_its_family_is_kept() {
    for state in [Coverage::Complete, Coverage::Missing, Coverage::Overflowed] {
        let mut f = retaining(|config| {
            config.retain_pre_policy = false;
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.peer.paths_limit_receive_max = 1;
        })
        .await;
        negotiate(&mut f.session, true, true);
        f.session.set_retain_pre_policy(true);
        f.session.begin_refresh_accounting(V6.0, V6.1);
        f.announce_path(nth(Afi::Ipv6, 0), 1).await;
        f.session.end_refresh_accounting(V6.0, V6.1);
        if state != Coverage::Missing {
            f.session.begin_refresh_accounting(V4.0, V4.1);
        }
        f.announce_path((v4(ONE), 1), 1).await;
        if state != Coverage::Missing {
            f.session.end_refresh_accounting(V4.0, V4.1);
        }
        f.drain().await;
        if state == Coverage::Overflowed {
            f.session.config.max_prefix_action = MaxPrefixAction::Warning;
            f.session.config.max_prefixes_received_ipv4 = Some(1);
            f.announce_path((v4(THREE), 1), 1).await;
            f.session.config.max_prefixes_received_ipv4 = None;
            f.session.config.max_prefix_action = MaxPrefixAction::Shutdown;
        }
        assert_eq!(coverage(&f.session, Afi::Ipv6), Coverage::Complete);
        assert_eq!(coverage(&f.session, Afi::Ipv4), state);

        f.install(deny(&[v4(THREE)])).await.unwrap();
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        assert!(deadline(&f.session).is_some());
        f.announce_path((v4(ONE), 2), 1).await;
        let waits = f.session.fsm.state() == SessionState::Established;
        assert_eq!(waits, state == Coverage::Complete, "{state:?}");
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{state:?}");
        let attempts = add_path_receive_attempts(&f.session, "ipv4_unicast", "shutdown");
        assert!(
            (attempts - 1.0).abs() < f64::EPSILON,
            "{state:?}: {attempts}"
        );
    }
}

/// The path itself takes what `local_revalidation` keeps over its bound.
#[tokio::test]
async fn a_path_over_the_limit_that_empties_the_store_closes_the_session() {
    let mut f = shutdown_at_one_path(false).await;
    let store = f.session.validation_retention.as_mut().unwrap();
    store.set_reject_limit(0);
    f.announce_path((v4(ONE), 1), 1).await;
    f.session.revalidate_import(&ValidationDelta::Rpki(None));
    assert!(deadline(&f.session).is_some());
    f.announce_path((v4(ONE), 2), 1).await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// A path that waits counts as an attempt once, when it arrives, and also if it
/// is accepted in the end.
#[tokio::test]
async fn a_path_that_waits_for_a_replay_counts_as_an_attempt() {
    let attempts = |f: &Fixture| add_path_receive_attempts(&f.session, "ipv4_unicast", "shutdown");
    let mut f = shutdown_at_one_path(true).await;
    f.announce_path((v4(ONE), 1), 1).await;
    let refuses_first = import_chain(vec![PolicyStatement {
        match_rpki_validation: None,
        match_med_le: Some(1),
        ..deny_invalid_statement(true)
    }]);
    f.install(refuses_first).await.unwrap();
    f.replay(V4).await.unwrap();
    f.announce_path((v4(ONE), 2), 2).await;
    assert!((attempts(&f) - 1.0).abs() < f64::EPSILON);
    f.drain().await;
    f.survives(1, "the new policy refuses the first");
    assert_eq!(f.retained_path(ONE, 2), Some(true));
    assert!((attempts(&f) - 1.0).abs() < f64::EPSILON);
}

/// The table changes while the first UPDATE of a family is evaluated, before the
/// session is told. Its route went through the older one, and the next route
/// must not close the session over what the newer one refuses.
#[tokio::test]
async fn the_first_route_counts_as_evaluated_with_the_table_it_saw() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(1);
    })
    .await;
    without_refresh(&mut f.session);
    let validation = f.validation.clone();
    f.session.after_validation_read = Some(Box::new(move || {
        validation.send_replace(vrps(covering(&[TWO])));
    }));
    f.announce(TWO).await;
    assert!(f.session.after_validation_read.is_none());
    assert_eq!(f.retained(TWO), Some(true), "accepted with the older table");
    f.announce(ONE).await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    f.drain().await;
    f.survives(1, "the newer table refuses the first");
    assert_eq!(f.retained(ONE), Some(true));
}

/// A path that waits over the path limit when the deadline passes is judged
/// when the evaluation is done, also if the replay comes past it before the
/// path that the new policy refuses. It counts as an attempt once.
#[tokio::test]
async fn a_waiting_path_is_judged_after_the_late_work_whatever_its_order() {
    let only_med = |med| {
        import_chain(vec![PolicyStatement {
            match_rpki_validation: None,
            match_med_ge: Some(med),
            match_med_le: Some(med),
            ..deny_invalid_statement(true)
        }])
    };
    let mut f = limited(MaxPrefixAction::Shutdown, 50_000, only_med(9)).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    for index in 0..2 * REPLAY_CHUNK {
        f.announce_path((nth(Afi::Ipv4, index).0, 1), 1).await;
        f.rib_routes();
    }
    let last = nth(Afi::Ipv4, 2 * REPLAY_CHUNK).0;
    f.announce_path((last, 2), 1).await;
    f.install(only_med(1)).await.unwrap();
    f.replay(V4).await.unwrap();
    f.announce_path((last, 1), 2).await;
    tokio::time::pause();
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    assert!(expire(&mut f.session).await);
    tokio::time::resume();
    f.drain().await;
    let attempts = add_path_receive_attempts(&f.session, "ipv4_unicast", "shutdown");
    assert!((attempts - 1.0).abs() < f64::EPSILON, "{attempts}");
    f.survives(1, "the new policy refuses the other path");
}

/// The accepted-prefix limit withheld both paths of a prefix. With `"shutdown"`
/// and room for the prefix they are evaluated without an allowance, at whose end
/// the second could be judged, so it closes the session at once.
#[tokio::test]
async fn a_withheld_path_over_the_path_limit_does_not_wait_without_an_allowance() {
    let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    for key in [(v4(ONE), 1), (v4(TWO), 1), (v4(TWO), 2)] {
        f.announce_path(key, 1).await;
    }
    f.drain().await;
    set_limits(&mut f.session, |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(2);
    })
    .await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    assert!(deadline(&f.session).is_none());
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// A table change is looked up while a walk of the family is queued: the chunk
/// holds the refused path twice.
#[tokio::test]
async fn a_path_newly_over_the_limit_counts_once_when_two_changes_queue_it() {
    for action in [MaxPrefixAction::Block, MaxPrefixAction::Shutdown] {
        let mut f = one_path(action, deny(&[v4(ONE)])).await;
        for id in [1, 2] {
            f.announce_path((v4(ONE), id), 1).await;
        }
        f.install(deny_invalid(true)).await.unwrap();
        f.replay(V4).await.unwrap();
        f.replay(V6).await.unwrap();
        let table = vrps(covering(&[THREE]));
        f.validation.send_replace(table.clone());
        let covers_one = changed_vrps(vec![vrp(ONE, HOLDER)]);
        f.session.revalidate_import(&leading_to(&table, covers_one));
        f.drain().await;
        let attempts = add_path_receive_attempts(&f.session, "ipv4_unicast", action.as_str());
        assert!(
            (attempts - 1.0).abs() < f64::EPSILON,
            "{action:?}: {attempts}"
        );
    }
}

/// The last page of the evaluation takes the rejects over their bound, and the
/// path that waits goes with the store. The new data refuses the other path, so
/// it must be accepted, or asked for again.
#[tokio::test]
async fn a_waiting_path_lost_on_the_last_page_is_asked_for_again() {
    let mut f = shutdown_at_one_path(false).await;
    let store = f.session.validation_retention.as_mut().unwrap();
    store.set_reject_limit(1);
    f.announce_path((v4(ONE), 1), 1).await;
    let table = vrps(covering(&[ONE]));
    f.validation.send_replace(table.clone());
    let delta = leading_to(&table, changed_vrps(covering(&[ONE])));
    f.session.revalidate_import(&delta);
    let sent = Sent {
        med: 1,
        origin: HOLDER,
    };
    f.session
        .process_update(sent_message((v4(ONE), 2), sent, true))
        .await;
    assert_eq!(f.retained_path(ONE, 2), Some(false), "it waits");
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    if f.session.known_unicast_v4 == 0 {
        assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    }
}

/// An earlier route of the page takes the rejects over their bound. Paths over
/// the path limit come next, and only then the ones the new table may refuse:
/// it is up to the peer to send the paths again, and only then do they count.
#[tokio::test]
async fn an_overflow_ahead_of_a_waiting_path_does_not_close_the_session() {
    let first = [1, 0, 0, 0];
    // Each with its own attributes, so in its own UPDATE when replayed.
    let valid = |route, id| {
        let sent = Sent {
            med: u32::from_be_bytes(route),
            origin: HOLDER,
        };
        sent_message((v4(route), id), sent, true)
    };
    // One path waits before the table comes. The other is one it accepts, so
    // nothing waits when the store goes.
    for waits in [true, false] {
        for (refused, refreshes) in [(true, true), (false, true), (true, false)] {
            let context = format!("waits {waits}, refused {refused}, refreshes {refreshes}");
            let mut f = shutdown_at_one_path(false).await;
            if !refreshes {
                without_refresh_for_paths(&mut f.session);
            }
            let holders = [vrp(ONE, HOLDER), vrp(TWO, HOLDER)];
            let store = f.session.validation_retention.as_mut().unwrap();
            store.set_reject_limit(if waits { 1 } else { 2 });
            f.announce_path((v4(first), 1), 7).await;
            f.announce_path((v4(ONE), 9), 1).await;
            f.announce_path((v4(TWO), 9), 2).await;
            let mut table = covering(&[first]);
            if refused {
                table.extend(holders);
            }
            if waits {
                f.validation.send_replace(vrps(table));
                f.session.revalidate_import(&ValidationDelta::Rpki(None));
                f.session.process_update(valid(ONE, 1)).await;
                assert_eq!(f.retained_path(ONE, 1), Some(false), "{context}: it waits");
            } else {
                // Refused by the table before, and not counted as a path then.
                let before = vrps(vec![vrp(ONE, 65010), vrp(TWO, 65010)]);
                f.validation.send_replace(before);
                f.session.process_update(valid(ONE, 1)).await;
                f.session.process_update(valid(TWO, 1)).await;
                assert_eq!(f.retained_path(ONE, 1), Some(false), "{context}: kept");
                f.validation.send_replace(vrps(table));
                f.session.revalidate_import(&ValidationDelta::Rpki(None));
            }
            let attempts = |f: &Fixture| {
                add_path_receive_attempts(&f.session, "ipv4_unicast", "shutdown").to_bits()
            };
            let before = attempts(&f);
            f.drain().await;
            assert_eq!(attempts(&f), before, "{context}: counted once it is sent");
            let left = if refused { 0 } else { 2 };
            f.survives(left, &context);
            if refreshes {
                assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4), "{context}");
            }
            // The same page can lose more of them after the request went out.
            let mut lost = vec![crate::session::ExceededPath {
                family: V4,
                key: crate::session::PathCapKey::Prefix(v4(TWO)),
                path_id: 1,
                count: 2,
                action: MaxPrefixAction::Shutdown,
            }];
            f.session.ask_for_lost_paths(&mut lost);
            assert!(
                lost.is_empty(),
                "{context}: none of them closes the session"
            );
            let more = Duration::from_millis(100);
            let more = tokio::time::timeout(more, read_single_bgp_message(&mut f.server)).await;
            assert!(more.is_err(), "{context}: asked once");
            f.session.process_update(valid(ONE, 1)).await;
            if refused {
                f.survives(1, &context);
            } else {
                assert_eq!(f.session.fsm.state(), SessionState::Idle, "{context}");
            }
        }
    }
}

/// Without `local_revalidation` the session hears of a new table only by the
/// request for its routes. The peer answers that while a refresh is open, or
/// after a graceful restart. Then a route over the limit gets no allowance.
#[tokio::test]
async fn a_table_the_peer_was_only_asked_about_does_not_let_a_leak_in() {
    let mut leaked = Vec::new();
    for (local_revalidation, restarted) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let mut f = at_one_prefix(local_revalidation, restarted).await;
        let table = vrps(covering(&[THREE]));
        let delta = leading_to(&table, changed_vrps(covering(&[THREE])));
        f.validation.send_replace(table);
        if local_revalidation {
            f.session.revalidate_import(&delta);
        }
        f.replay(V4).await.unwrap();
        f.announce(ONE).await;
        if !restarted {
            f.session.end_refresh_accounting(V4.0, V4.1);
            f.refresh_v4(&[ONE]).await;
        }
        f.drain().await;
        f.survives(1, "within the limit");
        f.rib_routes();
        f.announce(TWO).await;
        if !f.rib_routes().0.is_empty() {
            leaked.push((local_revalidation, restarted));
        }
    }
    assert_eq!(leaked, [], "(local_revalidation, restarted)");
}

/// One route is accepted, and no other fits. The peer is asked for a change of
/// data: a refresh is open, or it came back by graceful restart and owes the
/// routes for a new policy.
async fn at_one_prefix(local_revalidation: bool, restarted: bool) -> Fixture {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.local_revalidation = local_revalidation;
        config.retain_pre_policy = true;
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(1);
        config.peer.graceful_restart = restarted;
    })
    .await;
    negotiate(&mut f.session, true, false);
    if !restarted {
        f.announce(ONE).await;
        f.session.begin_refresh_accounting(V4.0, V4.1);
        return f;
    }
    let negotiated = Arc::make_mut(f.session.negotiated.as_mut().unwrap());
    negotiated.peer_restart_state = true;
    negotiated.peer_gr_families = [V4, V6]
        .map(|(afi, safi)| rustbgpd_wire::GracefulRestartFamily {
            afi,
            safi,
            forwarding_preserved: true,
        })
        .to_vec();
    assert!(f.session.rib_may_retain(V4));
    f.announce(ONE).await;
    f.install(invalid_or([223, 9, 9, 0])).await.unwrap();
    f.replay(V4).await.unwrap();
    f
}

/// The kept routes went through the newest table when a limit was crossed. Then
/// the request for the one before comes: the next route over the limit is over
/// it, and gets no allowance again.
#[tokio::test]
async fn a_late_request_does_not_undo_a_finished_evaluation() {
    for local_revalidation in [false, true] {
        let mut f = at_one_prefix(local_revalidation, false).await;
        let older = vrps(covering(&[THREE]));
        let delta = leading_to(&older, changed_vrps(covering(&[THREE])));
        f.validation.send_replace(vrps(covering(&[ONE, THREE])));
        f.announce(TWO).await;
        f.drain().await;
        f.survives(1, "the newest table refuses the first route");
        if local_revalidation {
            f.session.revalidate_import(&delta);
        } else {
            f.replay(V4).await.unwrap();
        }
        f.drain().await;
        f.survives(1, "nothing changed");
        f.rib_routes();
        let more = [198, 18, 7, 0];
        f.announce(more).await;
        assert_eq!(f.rib_routes().0, [], "local {local_revalidation}: a leak");
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Idle);
    }
}

/// The peer was asked for a table that refuses the first route, and announces
/// another route before it answers. The session is within its limit.
#[tokio::test]
async fn a_route_ahead_of_the_answer_for_a_table_does_not_close_the_session() {
    for restarted in [false, true] {
        for policy in [false, true] {
            let mut f = at_one_prefix(false, restarted).await;
            let refused = if policy { THREE } else { ONE };
            let table = vrps(covering(&[refused]));
            if policy {
                // Its own request is yet to come.
                f.install(invalid_or(ONE)).await.unwrap();
            }
            f.validation.send_replace(table);
            f.replay(V4).await.unwrap();
            f.announce(TWO).await;
            f.drain().await;
            f.survives(1, &format!("restarted {restarted}, policy {policy}"));
            assert_eq!(f.retained(TWO), Some(true));
        }
    }
}

/// The request for a new table never came, and a plain one comes later.
#[tokio::test]
async fn a_later_plain_refresh_evaluates_a_table_the_session_was_not_asked_for() {
    for restarted in [false, true] {
        let mut f = at_one_prefix(false, restarted).await;
        f.validation.send_replace(vrps(covering(&[ONE])));
        f.session.answer_route_refresh(V4.0, V4.1, false).unwrap();
        assert!(f.session.revalidation_pending(), "restarted {restarted}");
        f.announce(TWO).await;
        f.drain().await;
        f.survives(1, "the new table refuses the first route");
        assert_eq!(f.retained(TWO), Some(true), "restarted {restarted}");
    }
}

/// The session cannot answer a change, and the refresh that makes the family
/// complete ends after the request. The first route came before the change and
/// is Invalid now, whether or not the change says which table it leads to.
#[tokio::test]
async fn a_change_the_session_cannot_answer_stands_for_no_table() {
    for named in [false, true] {
        let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.max_prefixes_ipv4 = Some(1);
        })
        .await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        f.session.set_retain_pre_policy(true);
        f.session.begin_refresh_accounting(V4.0, V4.1);
        f.announce(ONE).await;
        let table = vrps(covering(&[ONE]));
        let delta = if named {
            leading_to(&table, changed_vrps(covering(&[ONE])))
        } else {
            ValidationDelta::Rpki(None)
        };
        f.validation.send_replace(table);
        let answer = f.session.revalidate_import(&delta);
        assert_eq!(answer, ImportRevalidation::Incomplete);
        f.replay(V4).await.unwrap();
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.finish_sweep().await;
        f.announce(TWO).await;
        f.drain().await;
        f.survives(1, &format!("named {named}: only the second is accepted"));
        assert_eq!(f.retained(TWO), Some(true), "named {named}");
    }
}

/// One UPDATE of a replay takes the rejects over their bound and accepts a path
/// that is over the path limit. The path counts when the peer sends it again.
#[tokio::test]
async fn a_path_that_overflows_with_its_own_update_counts_once_it_is_sent() {
    let refused = [1, 0, 0, 0];
    let of = |key, origin| sent_message(key, Sent { med: 1, origin }, true);
    let mut f = shutdown_at_one_path(false).await;
    let store = f.session.validation_retention.as_mut().unwrap();
    store.set_reject_limit(1);
    f.validation.send_replace(vrps(vec![vrp(ONE, HOLDER)]));
    f.session.process_update(of((v4(ONE), 9), HOLDER)).await;
    for route in [refused, ONE] {
        f.session.process_update(of((v4(route), 1), 65010)).await;
    }
    assert_eq!(f.retained_path(ONE, 1), Some(false), "Invalid");
    let mut table = covering(&[refused, ONE]);
    table.push(vrp(ONE, 65010));
    f.validation.send_replace(vrps(table));
    f.session.revalidate_import(&ValidationDelta::Rpki(None));
    let attempts = |f: &Fixture| add_path_receive_attempts(&f.session, "ipv4_unicast", "shutdown");
    assert!(attempts(&f) < 0.5);
    f.drain().await;
    f.survives(1, "the peer is asked for the path");
    assert_eq!(coverage(&f.session, Afi::Ipv4), Coverage::Overflowed);
    assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
    let before = attempts(&f);
    f.session.process_update(of((v4(ONE), 1), 65010)).await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle, "over the limit");
    assert_eq!((before, attempts(&f)), (0.0, 1.0));
}

/// The families share a limit, and IPv6 has no route left. There is nothing to
/// evaluate for a new table in it, and the next IPv4 route is over the limit.
#[tokio::test]
async fn a_family_without_routes_opens_no_allowance() {
    let gone = (model_prefix(1, 0), 0);
    let mut leaked = Vec::new();
    for how in [
        "withdrawn",
        "not sent again",
        "not sent again, not asked",
        "withdrawn, asked for a policy",
    ] {
        let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
            config.local_revalidation = false;
            config.retain_pre_policy = true;
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.max_prefixes = Some(2);
        })
        .await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        let sent = Sent {
            med: 1,
            origin: 65010,
        };
        f.session
            .process_update(sent_message(gone, sent, false))
            .await;
        if how.starts_with("not sent again") {
            f.session.begin_refresh_accounting(V6.0, V6.1);
            f.session.end_refresh_accounting(V6.0, V6.1);
        } else {
            f.session.process_update(model_withdraw(gone, false)).await;
            if how == "withdrawn" {
                f.session.begin_refresh_accounting(V6.0, V6.1);
            }
        }
        f.announce(THREE).await;
        f.validation
            .send_replace(vrps(covering(&[[198, 18, 9, 0]])));
        f.replay(V4).await.unwrap();
        while f.session.known_prefix_count() == 2 && f.session.revalidation_pending() {
            f.session.advance_revalidation().await;
            f.session.settle_import_replay().await;
        }
        assert!(!f.session.holds_import_limits(), "{how}: IPv4 is done");
        if !how.ends_with("not asked") {
            f.replay(V6).await.unwrap();
        }
        f.rib_routes();
        f.announce(TWO).await;
        if !f.rib_routes().0.is_empty() {
            leaked.push(how);
        }
    }
    assert_eq!(leaked, [""; 0]);
}

/// Every IPv4 route has gone when a table changes. The next one is the first
/// kept route again and was evaluated with the new table, so nothing waits and
/// the third is over the limit. It does not matter whether the ended routes
/// were removed already, nor whether the change came while the kept input was
/// incomplete and the end of a refresh completes it.
#[tokio::test]
async fn the_first_route_after_a_whole_table_was_evaluated_with_the_tables_in_use() {
    let mut leaked = Vec::new();
    for how in [
        "ended by a refresh",
        "ended and removed",
        "withdrawn in its own update",
        "turned on live",
    ] {
        let live = how == "turned on live";
        let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
            config.local_revalidation = false;
            config.retain_pre_policy = !live;
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.max_prefixes = Some(2);
        })
        .await;
        negotiate(&mut f.session, true, false);
        let table = vrps(covering(&[[198, 18, 9, 0]]));
        if how == "withdrawn in its own update" {
            let gone = [198, 18, 8, 0];
            f.announce(gone).await;
            f.validation.send_replace(table);
            let mut update = announce_from(ONE, vec![65002]);
            let Prefix::V4(prefix) = v4(gone) else {
                unreachable!()
            };
            let withdrawal = ipv4_withdraw(prefix, 0, false);
            update.withdrawn_routes = withdrawal.withdrawn_routes;
            f.session.process_update(update).await;
        } else {
            if live {
                f.session.set_retain_pre_policy(true);
                f.session.begin_refresh_accounting(V4.0, V4.1);
                f.announce(THREE).await;
            }
            fill(&mut f.session, V4.0, 0..2 * REPLAY_CHUNK);
            f.announce(THREE).await;
            if live {
                f.session.end_refresh_accounting(V4.0, V4.1);
            }
            f.session.begin_refresh_accounting(V4.0, V4.1);
            f.session.end_refresh_accounting(V4.0, V4.1);
            if how == "ended and removed" {
                f.finish_sweep().await;
            }
            f.validation.send_replace(table);
            f.announce(ONE).await;
        }
        assert_eq!(
            f.session.validation_retention.as_ref().unwrap().held(V4.0),
            1,
            "{how}"
        );
        if live {
            assert!(!f.session.holds_import_limits());
            f.session.begin_refresh_accounting(V6.0, V6.1);
            f.session.end_refresh_accounting(V6.0, V6.1);
        }
        if f.session.holds_import_limits() {
            leaked.push(how);
            continue;
        }
        f.announce(TWO).await;
        assert_eq!(f.session.known_prefix_count(), 2, "{how}");
        f.rib_routes();
        f.announce(THREE).await;
        if !f.rib_routes().0.is_empty() {
            leaked.push(how);
        }
    }
    assert_eq!(leaked, [""; 0]);
}

/// An RPKI change covers only routes that a refresh ended. There is nothing to
/// evaluate, and with one IPv6 route the second IPv4 route is over the limit.
#[tokio::test]
async fn a_change_for_ended_routes_opens_no_allowance() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.local_revalidation = false;
        config.retain_pre_policy = true;
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes = Some(2);
    })
    .await;
    negotiate(&mut f.session, true, false);
    let sent = Sent {
        med: 1,
        origin: 65010,
    };
    let kept = sent_message((model_prefix(1, 0), 0), sent, false);
    f.session.process_update(kept).await;
    fill(&mut f.session, V4.0, 0..2 * REPLAY_CHUNK);
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session.end_refresh_accounting(V4.0, V4.1);
    let ended = vec![vrp([16, 0, 0, 0], HOLDER)];
    let table = vrps(ended.clone());
    let delta = leading_to(&table, changed_vrps(ended));
    f.validation.send_replace(table);
    f.session.revalidate_import(&delta);
    f.announce(ONE).await;
    assert_eq!(f.session.known_prefix_count(), 2);
    f.rib_routes();
    f.announce(TWO).await;
    assert_eq!(f.rib_routes().0, []);
}

/// A second table comes while the kept routes are evaluated with the first, and
/// refuses some that went through already. The session may not hear of it. Each
/// turn takes one page.
#[tokio::test]
async fn a_table_that_changes_during_the_evaluation_has_it_run_again() {
    let routes = 2 * REPLAY_CHUNK;
    let evaluated = |f: &Fixture| {
        let counters = &f.session.config.neighbor_counters;
        counters.import_policy_routes_permitted() + counters.import_policy_routes_denied()
    };
    for asked in [false, true] {
        for after in [false, true] {
            let context = format!("asked {asked}, a route after it {after}");
            let mut f = at_one_prefix(false, false).await;
            set_limits(&mut f.session, |config| {
                config.max_prefixes_ipv4 = Some(u32::try_from(routes).unwrap());
            })
            .await;
            for index in 1..routes {
                let sent = Sent {
                    med: 1,
                    origin: 65010,
                };
                let message = sent_message(nth(Afi::Ipv4, index), sent, false);
                f.session.process_update(message).await;
                f.rib_routes();
            }
            f.survives(routes, &context);
            f.validation.send_replace(vrps(covering(&[THREE])));
            f.replay(V4).await.unwrap();
            f.session.advance_retention(true).await;
            assert!(f.session.revalidation_pending(), "{context}");
            // A /24 over the first of them: 255 are kept.
            f.validation
                .send_replace(vrps(covering(&[[16, 0, 0, 0], THREE])));
            if asked {
                f.replay(V4).await.unwrap();
            }
            if after {
                f.drain().await;
            }
            f.announce(TWO).await;
            while f.session.begin_retention_turn().0 {
                let before = evaluated(&f);
                f.session.advance_retention(true).await;
                let page = evaluated(&f) - before;
                assert!(page <= REPLAY_CHUNK as u64, "{context}: {page} in a turn");
                f.session.settle_import_replay().await;
            }
            f.survives(routes - 255 + 1, &context);
            assert_eq!(f.retained(TWO), Some(true), "{context}");
        }
    }
}

/// Only a session that a limit can close evaluates what it asks the peer for.
#[tokio::test]
async fn a_request_for_a_table_costs_nothing_without_a_limit_that_can_close() {
    type Change = fn(&mut TransportConfig);
    let cases: [(&str, bool, Change); 7] = [
        ("IPv4 limit", true, |_| {}),
        ("no limit", false, |config| config.max_prefixes_ipv4 = None),
        ("block", false, |config| {
            config.max_prefix_action = MaxPrefixAction::Block;
        }),
        ("warning", false, |config| {
            config.max_prefix_action = MaxPrefixAction::Warning;
        }),
        ("IPv6 limit", false, |config| {
            config.max_prefixes_ipv4 = None;
            config.max_prefixes_ipv6 = Some(1);
        }),
        ("aggregate limit", true, |config| {
            config.max_prefixes_ipv4 = None;
            config.max_prefixes = Some(1);
        }),
        ("path limit without Add-Path", false, |config| {
            config.max_prefixes_ipv4 = None;
            config.peer.paths_limit_receive_max = 1;
        }),
    ];
    for (name, evaluates, change) in cases {
        let mut f = at_one_prefix(false, false).await;
        change(&mut f.session.config);
        f.validation.send_replace(vrps(covering(&[THREE])));
        f.replay(V4).await.unwrap();
        assert_eq!(f.session.revalidation_pending(), evaluates, "{name}");
        assert_eq!(f.session.holds_import_limits(), evaluates, "{name}");
    }

    let mut f = limited(MaxPrefixAction::Shutdown, 1, deny_invalid(true)).await;
    f.session.config.max_prefixes_ipv4 = None;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    f.announce_path((v4(ONE), 1), 1).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.validation.send_replace(vrps(covering(&[ONE])));
    f.replay(V4).await.unwrap();
    assert!(f.session.revalidation_pending(), "path limit");
}

/// VRPs that make `route` Invalid.
fn refusing(route: Prefix) -> ValidationSnapshot {
    vrps(vec![roa(route, HOLDER)])
}

fn roa(route: Prefix, origin_asn: u32) -> VrpEntry {
    let (prefix, prefix_len) = match route {
        Prefix::V4(p) => (IpAddr::V4(p.addr), p.len),
        Prefix::V6(p) => (IpAddr::V6(p.addr), p.len),
    };
    VrpEntry {
        prefix,
        prefix_len,
        max_len: prefix_len,
        origin_asn,
    }
}

fn plain(route: Prefix) -> UpdateMessage {
    model_announce((route, 0), Announcement::default(), false)
}

#[derive(Clone, Copy, Debug)]
enum Limit {
    Family,
    Aggregate,
    /// Of the family, with one on received prefixes.
    Received,
}

/// A limit of one, and a new table that swaps which of two routes is Invalid.
/// The one that is Valid now comes while the other waits for its evaluation,
/// so both are accepted.
async fn swapping(routes: [Prefix; 2], limit: Limit, retain: bool, enhanced: bool) -> Fixture {
    let mut f = fixture_with(refusing(routes[0]), deny_invalid(true), |config| {
        config.retain_pre_policy = retain;
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        if matches!(limit, Limit::Aggregate) {
            config.max_prefixes = Some(1);
        } else {
            config.max_prefixes_ipv4 = Some(1);
            config.max_prefixes_ipv6 = Some(1);
        }
        if matches!(limit, Limit::Received) {
            config.max_prefixes_received_ipv4 = Some(2);
            config.max_prefixes_received_ipv6 = Some(2);
        }
    })
    .await;
    negotiate(&mut f.session, enhanced, false);
    for route in routes {
        f.session.process_update(plain(route)).await;
    }
    assert_eq!(f.session.known_prefix_count(), 1);
    let table = refusing(routes[1]);
    let delta = leading_to(&table, ValidationDelta::Rpki(None));
    f.validation.send_replace(table);
    f.session.revalidate_import(&delta);
    f.session.process_update(plain(routes[0])).await;
    assert_eq!(f.session.known_prefix_count(), 2);
    f
}

/// Then a policy comes that reads no table, so what is kept for one goes. It
/// may be taken back. One route fits the limit in the end, and until the peer
/// has sent its routes again both may stay.
#[tokio::test]
async fn a_policy_that_reads_no_table_during_a_replay_keeps_the_session() {
    let cases = [Limit::Family, Limit::Aggregate, Limit::Received]
        .map(|limit| [0, 1].map(|family| (0..32).map(move |bits: u32| (limit, family, bits))));
    for (limit, family, bits) in cases.into_iter().flatten().flatten() {
        let [retain, enhanced, undone, with_limits, turn] =
            [0, 1, 2, 3, 4].map(|b| bits >> b & 1 == 1);
        let case = format!(
            "{limit:?}, family {family}, retain {retain}, enhanced {enhanced}, undone {undone}, \
             with limits {with_limits}, turn {turn}"
        );
        let routes = [0, 1].map(|index| model_prefix(family, index));
        let mut f = swapping(routes, limit, retain, enhanced).await;
        let mut installs = vec![(deny(&[routes[1]]), ImportPolicyInstall::Change)];
        if undone {
            installs.push((deny_invalid(true), ImportPolicyInstall::Restore));
        }
        for (chain, install) in installs {
            let limits = with_limits.then(|| Box::new(ImportLimits::from(&f.session.config)));
            let (reply, answer) = oneshot::channel();
            let _ = f
                .session
                .handle_command(PeerCommand::UpdateImportPolicy {
                    policy: Some(Box::new(chain)),
                    limits,
                    install,
                    ticket: crate::CommandTicket::default(),
                    reply,
                })
                .await;
            answer.await.unwrap().unwrap();
            if turn {
                // Before the peer is asked.
                f.session.settle_import_replay().await;
            }
        }
        assert_eq!(f.session.fsm.state(), SessionState::Established, "{case}");
        f.finish().await;
        let (afi, safi) = [V4, V6][family];
        f.session.begin_refresh_accounting(afi, safi);
        for route in routes {
            f.session.process_update(plain(route)).await;
        }
        f.session.end_refresh_accounting(afi, safi);
        f.finish_sweep().await;
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Established, "{case}");
        assert_eq!(f.session.known_prefix_count(), 1, "{case}");
        assert!(deadline(&f.session).is_none(), "{case}");
        let leak = plain(model_prefix(family, 2));
        f.session.process_update(leak).await;
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{case}: a leak");
    }
}

/// Such a session still closes over a third route, or if the peer has not
/// answered at the deadline of the replay.
#[tokio::test]
async fn a_policy_that_reads_no_table_does_not_hide_a_leak_or_move_the_deadline() {
    for leak in [false, true] {
        let mut f = swapping([v4(ONE), v4(TWO)], Limit::Family, false, true).await;
        let end = deadline(&f.session).unwrap();
        f.install(deny(&[v4(TWO)])).await.unwrap();
        f.finish().await;
        assert_eq!(deadline(&f.session), Some(end), "leak {leak}");
        if leak {
            f.announce(THREE).await;
        } else {
            f.session.expire_import_allowance().await;
        }
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "leak {leak}");
    }
}

/// `"block"` becomes `"warning"` and `"block"` again before the withheld route
/// has its turn, with or without a policy. The episode is reported while the
/// route is withheld, also if a received-prefix limit left another one out.
#[tokio::test]
async fn a_return_to_block_reports_the_route_it_still_withholds() {
    for bits in 0..8 {
        let [with_policy, refresh, received] = [0, 1, 2].map(|bit| bits >> bit & 1 == 1);
        let case = format!("policy {with_policy}, refresh {refresh}, received {received}");
        let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
        if refresh {
            negotiate(&mut f.session, true, false);
        }
        if received {
            set_limits(&mut f.session, |c| c.max_prefixes_received_ipv4 = Some(2)).await;
        }
        for route in [ONE, TWO, THREE] {
            f.announce(route).await;
        }
        let blocks = |f: &Fixture| f.session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4);
        for action in [MaxPrefixAction::Warning, MaxPrefixAction::Block] {
            assert_ne!(blocks(&f), action == MaxPrefixAction::Block, "{case}");
            if with_policy {
                let mut limits = ImportLimits::from(&f.session.config);
                limits.max_prefix_action = action;
                let chain = deny(&[v4([10, 9, 9, 0])]);
                f.install_with(chain, limits).await.unwrap();
            } else {
                set_limits(&mut f.session, |c| c.max_prefix_action = action).await;
            }
        }
        assert!(blocks(&f), "{case}: at once");
        f.drain().await;
        assert_eq!(f.session.known_unicast_v4, 1, "{case}");
        assert!(blocks(&f), "{case}: once all is evaluated");
        for route in [ONE, TWO, THREE] {
            f.session
                .process_update(model_withdraw((v4(route), 0), false))
                .await;
            f.drain().await;
        }
        assert!(!blocks(&f), "{case}: nothing is left");
    }
}

/// The limit goes while more routes are withheld than one turn evaluates. That
/// ends the episode: none starts again until the last one is evaluated, and a
/// peer that has to send others again is asked once.
#[tokio::test]
async fn removing_a_blocking_limit_ends_its_episode_once() {
    for received in [Some(9_000), None] {
        let mut f = limited(MaxPrefixAction::Block, 1, deny(&[])).await;
        negotiate(&mut f.session, false, false);
        if received.is_some() {
            set_limits(&mut f.session, |c| c.max_prefixes_received_ipv4 = received).await;
            assert_eq!(f.next_refresh_request().await, Some(Afi::Ipv4));
        }
        for index in 0..9_001_u16 {
            let [high, low] = index.to_be_bytes();
            f.announce([10, high, low, 0]).await;
        }
        let blocked = |f: &Fixture| {
            let families = f.session.metrics.registry().gather();
            let of_v4 = families
                .iter()
                .filter(|family| family.name() == "bgp_max_prefix_blocked_total")
                .flat_map(prometheus::proto::MetricFamily::get_metric)
                .filter(|metric| {
                    let labels = metric.get_label();
                    labels.iter().any(|label| label.value() == "ipv4_unicast")
                        && labels.iter().any(|label| label.value() == "accepted")
                });
            of_v4
                .map(|metric| metric.get_counter().get_value())
                .sum::<f64>()
        };
        assert!((blocked(&f) - 1.0).abs() < 0.1, "received {received:?}");
        set_limits(&mut f.session, |c| c.max_prefixes_ipv4 = None).await;
        let mut requests = 0;
        loop {
            f.session.settle_import_replay().await;
            let more = f.session.begin_retention_turn().0;
            f.session.advance_retention(true).await;
            let read = read_single_bgp_message(&mut f.server);
            if let Ok(message) = tokio::time::timeout(Duration::from_millis(100), read).await {
                assert!(matches!(message, Message::RouteRefresh(_)));
                requests += 1;
            }
            if !more {
                break;
            }
        }
        assert_eq!(
            requests,
            i32::from(received.is_some()),
            "received {received:?}"
        );
        assert!(
            (blocked(&f) - 1.0).abs() < 0.1,
            "received {received:?}: started again"
        );
    }
}

/// Two routes fit the limit of two in the end: the new policy refuses the third.
/// Before the peer has sent its routes again that must not close the session,
/// also if the policy still reads the table, or if `retain_pre_policy` was just
/// turned off.
#[tokio::test]
async fn a_policy_during_a_replay_waits_for_the_peer() {
    let mut closed = Vec::new();
    for off in [false, true] {
        for reads in [false, true] {
            for retain in [false, true] {
                let [one, two, three] = [v4(ONE), v4(TWO), v4(THREE)];
                let mut f = fixture_with(refusing(one), deny_invalid(true), |config| {
                    config.retain_pre_policy = retain;
                    config.max_prefix_action = MaxPrefixAction::Shutdown;
                    config.max_prefixes_ipv4 = Some(2);
                })
                .await;
                negotiate(&mut f.session, true, false);
                for route in [one, two, three] {
                    f.session.process_update(plain(route)).await;
                }
                let entry = |route: Prefix| {
                    let Prefix::V4(p) = route else { unreachable!() };
                    VrpEntry {
                        prefix: IpAddr::V4(p.addr),
                        prefix_len: p.len,
                        max_len: p.len,
                        origin_asn: HOLDER,
                    }
                };
                let table = refusing(two);
                let delta = leading_to(&table, changed_vrps(vec![entry(one), entry(two)]));
                f.validation.send_replace(table);
                f.session.revalidate_import(&delta);
                f.session.process_update(plain(one)).await;
                assert_eq!(f.session.known_unicast_v4, 3);
                if off {
                    f.session.set_retain_pre_policy(false);
                }
                let mut entries = vec![PolicyStatement {
                    prefix: Some(three),
                    match_rpki_validation: None,
                    ..deny_invalid_statement(true)
                }];
                if reads {
                    entries.push(PolicyStatement {
                        prefix: Some(v4([10, 77, 0, 0])),
                        ..deny_invalid_statement(true)
                    });
                }
                f.install(import_chain(entries)).await.unwrap();
                f.session.settle_import_replay().await;
                f.replay(V4).await.unwrap();
                f.drain().await;
                let case = format!("off {off} reads {reads} retain {retain}");
                if f.session.fsm.state() != SessionState::Established {
                    closed.push(case);
                    continue;
                }
                f.session.begin_refresh_accounting(V4.0, V4.1);
                for route in [one, two, three] {
                    f.session.process_update(plain(route)).await;
                }
                f.session.end_refresh_accounting(V4.0, V4.1);
                f.finish_sweep().await;
                f.drain().await;
                f.survives(2, &case);
            }
        }
    }
    assert!(closed.is_empty(), "closed: {closed:#?}");
}

/// Two routes stay over a limit of one under the new policy. The session closes
/// when it has evaluated them itself. If the peer is to send them again it has
/// until the deadline, also if it is done before.
#[tokio::test]
async fn a_policy_during_a_replay_that_keeps_too_many_closes_the_session() {
    let limits = [Limit::Family, Limit::Aggregate, Limit::Received];
    for (limit, bits) in limits
        .map(|l| (0..8).map(move |bits| (l, bits)))
        .into_iter()
        .flatten()
    {
        let [family, reads, retain] = [0, 1, 2].map(|bit| bits >> bit & 1);
        let case = format!("{limit:?}, family {family}, reads {reads}, retain {retain}");
        let routes = [0, 1].map(|index| model_prefix(family, index));
        let mut f = swapping(routes, limit, retain == 1, true).await;
        let end = deadline(&f.session);
        let elsewhere = PolicyStatement {
            prefix: Some(v4([10, 77, 0, 0])),
            ..deny_invalid_statement(true)
        };
        let chain = if reads == 1 {
            import_chain(vec![elsewhere])
        } else {
            deny(&[])
        };
        f.install(chain).await.unwrap();
        // Before the daemon asks for the routes.
        f.session.settle_import_replay().await;
        assert_eq!(f.session.fsm.state(), SessionState::Established, "{case}");
        f.finish().await;
        if retain == 0 {
            let (afi, safi) = [V4, V6][family];
            f.session.begin_refresh_accounting(afi, safi);
            for route in routes {
                f.session.process_update(plain(route)).await;
            }
            f.session.end_refresh_accounting(afi, safi);
            f.finish_sweep().await;
            f.drain().await;
            assert_eq!(f.session.fsm.state(), SessionState::Established, "{case}");
            assert_eq!(f.session.known_prefix_count(), 2, "{case}");
            assert_eq!(deadline(&f.session), end, "{case}");
            f.session.expire_import_allowance().await;
        }
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{case}");
    }
}

/// An aggregate limit lowered alone below the count acts at the next UPDATE. A
/// policy that comes in between gives no more time: nothing was being evaluated.
#[tokio::test]
async fn a_policy_without_a_replay_allows_nothing_over_a_limit() {
    for retain in [false, true] {
        let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
            config.retain_pre_policy = retain;
            config.max_prefix_action = MaxPrefixAction::Shutdown;
            config.max_prefixes = Some(2);
        })
        .await;
        negotiate(&mut f.session, true, false);
        f.announce(ONE).await;
        f.announce(TWO).await;
        set_limits(&mut f.session, |config| config.max_prefixes = Some(1)).await;
        assert_eq!(f.session.fsm.state(), SessionState::Established);
        f.install(deny(&[])).await.unwrap();
        assert!(f.session.import_allowance.is_none(), "retain {retain}");
        f.announce(ONE).await;
        // What the session keeps is evaluated with the new policy first.
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "retain {retain}");
    }
}

/// The kept routes of both families are evaluated here, and the empty one is
/// asked for once the other is done. The new policy leaves the count over the
/// aggregate limit: that closes the session then, not at the deadline.
#[tokio::test]
async fn an_empty_family_last_does_not_leave_the_aggregate_open() {
    for refresh in [false, true] {
        let routes = [v4(ONE), v4(TWO)];
        let mut f = swapping(routes, Limit::Aggregate, true, true).await;
        if !refresh {
            let mut negotiated = f.session.negotiated.as_deref().unwrap().clone();
            negotiated.peer_route_refresh = false;
            negotiated.peer_enhanced_route_refresh = false;
            install_test_negotiated_session(&mut f.session, negotiated);
        }
        f.install(deny(&[])).await.unwrap();
        f.replay(V4).await.unwrap();
        f.drain().await;
        // Refused if the session closed already.
        let _ = f.replay(V6).await;
        f.drain().await;
        assert!(
            !f.session
                .gr_retained_connection
                .import_replay_owed(|_| true)
        );
        assert_eq!(
            f.session.fsm.state(),
            SessionState::Idle,
            "refresh {refresh}"
        );
    }
}

fn asns(list: &str) -> rustbgpd_policy::datasets::DatasetData {
    parse_dataset_text(list, DatasetKind::Asn).unwrap()
}

fn from_origin(route: Prefix, origin: u32) -> UpdateMessage {
    sent_message((route, 0), Sent { med: 1, origin }, false)
}

/// Three routes, from origins 65011 to 65013, and a limit of two for each
/// family or for both. The first one is accepted because its origin is in the
/// dataset, the second because it is Valid. Then a new table makes the third
/// Valid in its place, and that one comes before the second has its turn.
async fn swapping_beside_a_dataset(
    routes: [Prefix; 3],
    aggregate: bool,
) -> (Fixture, Arc<DatasetHandle>) {
    let dataset = DatasetHandle::new("listed", DatasetKind::Asn, asns("65011\n"));
    let dataset = Arc::new(dataset);
    let [second, third] = [roa(routes[1], 65012), roa(routes[2], 65013)];
    let table = vrps(vec![second.clone()]);
    let mut f = fixture_with(table, accept_origins_in(&dataset), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        if aggregate {
            config.max_prefixes = Some(2);
        } else {
            config.max_prefixes_ipv4 = Some(2);
            config.max_prefixes_ipv6 = Some(2);
        }
    })
    .await;
    negotiate(&mut f.session, true, false);
    for (route, origin) in routes.into_iter().zip(65011..) {
        f.session.process_update(from_origin(route, origin)).await;
    }
    assert_eq!(f.session.known_prefix_count(), 2);
    let table = vrps(vec![third.clone()]);
    let delta = leading_to(&table, changed_vrps(vec![second, third]));
    f.validation.send_replace(table);
    f.session.revalidate_import(&delta);
    let sent = from_origin(routes[2], 65013);
    f.session.process_update(sent).await;
    assert_eq!(f.session.known_prefix_count(), 3);
    (f, dataset)
}

/// Meanwhile the dataset changes, and the peer is asked for its routes. The
/// session closes only over the result: when it has evaluated what it keeps, and
/// not before the peer has answered over routes that the dataset refuses now.
#[tokio::test]
async fn a_dataset_change_during_a_replay_closes_only_over_the_result() {
    let families = [[0, 0, 0], [1, 1, 1], [0, 1, 0], [1, 0, 1]];
    for (families, bits) in families
        .into_iter()
        .flat_map(|families| (0..8).map(move |bits| (families, bits)))
    {
        let [fits, before, between] = [0, 1, 2].map(|bit| bits >> bit & 1 == 1);
        let case = format!(
            "{families:?}, fits {fits}, evaluated before the requests {before}, \
             between them {between}"
        );
        let mut index = 0;
        let routes = families.map(|family| {
            index += 1;
            model_prefix(family, index)
        });
        let aggregate = families[0] != families[1];
        let (mut f, dataset) = swapping_beside_a_dataset(routes, aggregate).await;
        let list = if fits { "65012\n" } else { "65011\n65012\n" };
        dataset.refresh(asns(list)).unwrap();
        if before {
            f.drain().await;
        } else {
            f.replay(V4).await.unwrap();
            if between {
                f.drain().await;
            }
            if fits || !between {
                f.replay(V6).await.unwrap();
                assert_eq!(f.session.fsm.state(), SessionState::Established, "{case}");
            }
        }
        f.drain().await;
        if !fits {
            assert_eq!(f.session.fsm.state(), SessionState::Idle, "{case}");
            continue;
        }
        assert_eq!(f.session.fsm.state(), SessionState::Established, "{case}");
        assert_eq!(f.session.known_prefix_count(), 2, "{case}");
        assert!(deadline(&f.session).is_none(), "{case}");
        let leak = from_origin(model_prefix(families[0], 4), 65012);
        f.session.process_update(leak).await;
        f.drain().await;
        assert_eq!(f.session.fsm.state(), SessionState::Idle, "{case}: a leak");
    }
}

/// An operator asks for the routes again and again while kept ones wait. That
/// changes nothing here: no route is evaluated once more and no limit rises, so
/// a leak closes the session at the same route.
#[tokio::test]
async fn repeated_soft_resets_during_a_replay_allow_no_more() {
    for (resets, leaks) in [(0, false), (3, false), (0, true), (3, true)] {
        let case = format!("{resets} resets, leaks {leaks}");
        let routes = [ONE, TWO, THREE].map(v4);
        let (mut f, _dataset) = swapping_beside_a_dataset(routes, false).await;
        let end = deadline(&f.session);
        let before = evaluations(&f);
        let mut leaked = 0;
        while f.session.fsm.state() == SessionState::Established {
            for _ in 0..resets {
                f.ask_the_peer().await;
            }
            assert_eq!(deadline(&f.session), end, "{case}");
            if !leaks {
                break;
            }
            leaked += 1;
            let leak = from_origin(model_prefix(0, leaked), 65011);
            f.session.process_update(leak).await;
            f.rib_routes();
        }
        if leaks {
            // Two over the limit, for two that were accepted when the work began.
            assert_eq!(leaked, 2, "{case}");
        } else {
            f.drain().await;
            f.survives(2, &case);
            assert_eq!(
                evaluations(&f) - before,
                2,
                "{case}: the two that the table names"
            );
        }
    }
}

/// A dataset that keeps changing has the kept routes evaluated again each time,
/// but only until the deadline of the first change.
#[tokio::test]
async fn repeated_dataset_changes_do_not_move_the_deadline() {
    tokio::time::pause();
    let routes = [ONE, TWO, THREE].map(v4);
    let (mut f, dataset) = swapping_beside_a_dataset(routes, false).await;
    let end = deadline(&f.session).unwrap();
    for change in 0..4 {
        tokio::time::advance(Duration::from_mins(1)).await;
        let list = ["65011\n65012\n", "65011\n"][change % 2];
        dataset.refresh(asns(list)).unwrap();
        f.replay(V4).await.unwrap();
        assert!(!expire(&mut f.session).await, "change {change}");
        assert!(f.session.revalidation_pending(), "change {change}");
        assert_eq!(deadline(&f.session), Some(end), "change {change}");
    }
    tokio::time::advance(Duration::from_mins(1)).await;
    assert!(expire(&mut f.session).await);
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
}

/// Every new table for four routes, of which two are accepted and two fill the
/// bound on rejects. The replay may overflow, but then no more are accepted
/// than before: each further reject was accepted until then.
#[tokio::test]
async fn an_overflow_in_a_replay_of_one_family_is_within_the_limit() {
    let routes = [0, 1, 2, 3].map(|index| model_prefix(0, index));
    let table = |refused: u32| {
        let refused = (0..4).filter(|bit| refused >> bit & 1 == 1);
        vrps(refused.map(|bit| roa(routes[bit], HOLDER)).collect())
    };
    let mut overflows = 0;
    for old in (0..16_u32).filter(|old| old.count_ones() == 2) {
        for new in 0..16_u32 {
            let case = format!("refused {old:04b}, then {new:04b}");
            let mut f = fixture_with(table(old), deny_invalid(true), |config| {
                config.max_prefix_action = MaxPrefixAction::Shutdown;
                config.max_prefixes_ipv4 = Some(2);
            })
            .await;
            negotiate(&mut f.session, true, false);
            let store = f.session.validation_retention.as_mut().unwrap();
            store.set_reject_limit(2);
            // A message each, so that they are evaluated one by one.
            for (med, route) in (0..).zip(routes) {
                let sent = Sent { med, origin: 65010 };
                let message = sent_message((route, 0), sent, false);
                f.session.process_update(message).await;
            }
            assert_eq!(f.session.known_unicast_v4, 2, "{case}");
            f.revalidate(table(new), ValidationDelta::Rpki(None)).await;
            f.drain().await;
            let up = f.session.fsm.state() == SessionState::Established;
            if new.count_ones() < 2 {
                assert!(!up, "{case}: too many routes");
                continue;
            }
            assert!(up, "{case}");
            assert!(f.session.known_unicast_v4 <= 2, "{case}");
            if coverage(&f.session, Afi::Ipv4) == Coverage::Overflowed {
                overflows += 1;
            }
        }
    }
    assert!(overflows > 0);
}

/// What import policy was asked for since the session began.
fn evaluations(f: &Fixture) -> u64 {
    let counters = &f.session.config.neighbor_counters;
    counters.import_policy_routes_permitted() + counters.import_policy_routes_denied()
}

/// Four routes, from origins 65011 to 65014. The first is accepted for its
/// origin, the second because it is Valid.
async fn two_accepted_of_four(
    change: impl FnOnce(&mut TransportConfig),
) -> (Fixture, Arc<DatasetHandle>) {
    let dataset = DatasetHandle::new("listed", DatasetKind::Asn, asns("65011\n"));
    let dataset = Arc::new(dataset);
    let table = vrps(vec![roa(model_prefix(0, 1), 65012)]);
    let mut f = fixture_with(table, accept_origins_in(&dataset), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv4 = Some(2);
        change(config);
    })
    .await;
    negotiate(&mut f.session, true, false);
    f.send_four().await;
    assert_eq!(f.session.known_unicast_v4, 2);
    (f, dataset)
}

impl Fixture {
    /// Ask the peer for its IPv4 routes, whatever is kept.
    async fn ask_the_peer(&mut self) {
        let (reply, answer) = oneshot::channel();
        let command = PeerCommand::SendRouteRefresh {
            afi: V4.0,
            safi: V4.1,
            replay_retained: false,
            only_if_owed: false,
            ticket: crate::CommandTicket::default(),
            reply,
        };
        let _ = self.session.handle_command(command).await;
        answer.await.unwrap().unwrap();
    }

    async fn send_four(&mut self) {
        for (index, origin) in (0..4).zip(65011..) {
            let sent = from_origin(model_prefix(0, index), origin);
            self.session.process_update(sent).await;
        }
    }

    /// What can happen between a request to the peer and its answer. It ends as
    /// it began, with a limit of two that closes the session.
    async fn pass_time(&mut self, between: &str, dataset: &DatasetHandle) {
        match between {
            "no first limit" => {
                set_limits(&mut self.session, |config| {
                    config.max_prefixes_ipv4 = Some(2);
                })
                .await;
            }
            "a soft reset" => self.replay(V4).await.unwrap(),
            "the same dataset for the second time" => {
                dataset.refresh(asns("64998\n")).unwrap();
                self.replay(V4).await.unwrap();
            }
            "a table that changes nothing" => self.tell_valid(&[1]),
            "a limit that another table change did not find" => {
                set_limits(&mut self.session, |config| config.max_prefixes_ipv4 = None).await;
                self.tell_valid(&[1]);
                self.drain().await;
                set_limits(&mut self.session, |config| {
                    config.max_prefixes_ipv4 = Some(2);
                })
                .await;
            }
            "another action that another table change did not find" => {
                let action =
                    |action| move |config: &mut TransportConfig| config.max_prefix_action = action;
                set_limits(&mut self.session, action(MaxPrefixAction::Warning)).await;
                self.tell_valid(&[1]);
                self.drain().await;
                set_limits(&mut self.session, action(MaxPrefixAction::Shutdown)).await;
            }
            "the answer of the peer" => {
                self.session.begin_refresh_accounting(V4.0, V4.1);
                self.send_four().await;
                self.session.end_refresh_accounting(V4.0, V4.1);
                self.finish_sweep().await;
            }
            "a full table" => {
                assert!(matches!(
                    self.session.revalidate_import(&ValidationDelta::Rpki(None)),
                    ImportRevalidation::Local { .. }
                ));
            }
            "a new start of the family" => {
                for index in 0..4 {
                    let gone = model_withdraw((model_prefix(0, index), 0), false);
                    self.session.process_update(gone).await;
                }
                self.send_four().await;
            }
            _ => {}
        }
    }

    /// A partial change to a table in which these of the four are Valid. It
    /// names the last three.
    fn tell_valid(&mut self, valid: &[u32]) {
        let entry = |&index: &u32| roa(model_prefix(0, index), 65011 + index);
        let table = vrps(valid.iter().map(entry).collect());
        let changed = [1, 2, 3].iter().map(entry).collect();
        let delta = leading_to(&table, changed_vrps(changed));
        self.validation.send_replace(table);
        self.session.revalidate_import(&delta);
    }
}

/// A dataset or the policy changes while nothing is evaluated here, so that is
/// left to the peer. Then a table changes, and in the end two routes fit the
/// limit of two. The first of the four, which only the earlier change refuses,
/// closes nothing, whatever happens in between. Without a full evaluation in
/// between, all four are evaluated once more, and only for the first table.
#[tokio::test]
async fn a_table_change_before_the_peer_answers_closes_nothing() {
    for (between, again) in [
        ("nothing", 4),
        ("no first limit", 4),
        ("a new policy", 4),
        ("a soft reset", 4),
        ("the same dataset for the second time", 4),
        ("a table that changes nothing", 0),
        ("a limit that another table change did not find", 4),
        ("another action that another table change did not find", 4),
        // Nothing records that the peer is done.
        ("the answer of the peer", 4),
        ("a full table", 0),
        ("a new start of the family", 0),
    ] {
        let unlisted = DatasetHandle::new("listed", DatasetKind::Asn, asns("64999\n"));
        let unlisted = Arc::new(unlisted);
        let (mut f, dataset) = two_accepted_of_four(|config| {
            if between == "no first limit" {
                config.max_prefixes_ipv4 = None;
            }
        })
        .await;
        if between == "a new policy" {
            let valid_first = reading(
                &unlisted,
                "dataset asn-set listed\n\
                 policy ingress { \
                   term valid { if route.rpki == valid { accept } } \
                   term listed { if route.origin-as in listed { accept } } \
                   term other { reject } \
                 }",
            );
            f.install(valid_first).await.unwrap();
        } else {
            dataset.refresh(asns("64999\n")).unwrap();
        }
        f.replay(V4).await.unwrap();
        f.drain().await;
        f.pass_time(between, &dataset).await;
        f.drain().await;
        assert_eq!(
            f.session.fsm.state(),
            SessionState::Established,
            "{between}"
        );
        for (valid, again) in [([2, 3], again), ([1, 2], 0)] {
            let before = evaluations(&f);
            f.tell_valid(&valid);
            f.drain().await;
            f.survives(2, between);
            assert_eq!(evaluations(&f) - before, 3 + again, "{between}: {valid:?}");
        }
        // What the peer still owes lets no leak in.
        for dataset in [&dataset, &unlisted] {
            dataset.refresh(asns("64997\n")).unwrap();
        }
        f.replay(V4).await.unwrap();
        f.session
            .process_update(from_origin(model_prefix(0, 9), 64997))
            .await;
        assert_eq!(
            f.session.fsm.state(),
            SessionState::Idle,
            "{between}: a leak"
        );
        let store = f.session.validation_retention.as_ref().unwrap();
        assert!(store.judged.iter().all(Option::is_none), "{between}");
    }
}

/// The table changes while the peer answers. The routes that it has yet to send
/// again and that were refused wait for that. The accepted ones do not.
#[tokio::test]
async fn a_table_change_while_the_peer_answers_closes_nothing() {
    for sent in 0..=4 {
        let (mut f, dataset) = two_accepted_of_four(|_| {}).await;
        dataset.refresh(asns("64999\n")).unwrap();
        f.replay(V4).await.unwrap();
        f.drain().await;
        f.session.begin_refresh_accounting(V4.0, V4.1);
        for (step, index) in [3, 2, 1, 0].into_iter().enumerate() {
            if step == sent {
                f.tell_valid(&[2, 3]);
                f.drain().await;
            }
            let route = from_origin(model_prefix(0, index), 65011 + index);
            f.session.process_update(route).await;
        }
        if sent == 4 {
            f.tell_valid(&[2, 3]);
        }
        f.session.end_refresh_accounting(V4.0, V4.1);
        f.drain().await;
        f.survives(2, &format!("{sent} sent before the table change"));
    }
}

/// Only a limit that can close the session has the kept routes evaluated for a
/// change that the peer answers, whether a table changed before it or after.
#[tokio::test]
async fn a_dataset_change_costs_nothing_without_a_limit_that_can_close() {
    type Change = fn(&mut TransportConfig);
    let cases: [(&str, u64, Change); 5] = [
        ("IPv4 limit", 4, |_| {}),
        ("no limit", 0, |config| config.max_prefixes_ipv4 = None),
        ("block", 0, |config| {
            config.max_prefix_action = MaxPrefixAction::Block;
        }),
        ("warning", 0, |config| {
            config.max_prefix_action = MaxPrefixAction::Warning;
        }),
        ("IPv6 limit", 0, |config| {
            config.max_prefixes_ipv4 = None;
            config.max_prefixes_ipv6 = Some(1);
        }),
    ];
    for (name, all, change) in cases {
        for table_first in [false, true] {
            let case = format!("{name}, table first {table_first}");
            let (mut f, dataset) = two_accepted_of_four(change).await;
            let before = evaluations(&f);
            if table_first {
                f.tell_valid(&[1]);
            }
            dataset.refresh(asns("64999\n")).unwrap();
            f.replay(V4).await.unwrap();
            if !table_first {
                assert!(!f.session.revalidation_pending(), "{case}");
                f.tell_valid(&[1]);
            }
            f.drain().await;
            // A family that is queued as a whole takes in what was queued of it.
            let named = if table_first && all > 0 { 0 } else { 3 };
            assert_eq!(evaluations(&f) - before, named + all, "{case}");
        }
    }
}

/// A path over the path limit is kept, and the peer is asked for a dataset. Only
/// `shutdown` could close the session over it.
#[tokio::test]
async fn a_path_that_waits_under_block_costs_nothing_for_a_dataset() {
    let refused = |asn| parse_dataset_text(asn, DatasetKind::Asn).unwrap();
    let dataset = DatasetHandle::new("refused", DatasetKind::Asn, refused("65098\n"));
    let dataset = Arc::new(dataset);
    let mut f = limited(MaxPrefixAction::Block, 10, deny_origins_in(&dataset)).await;
    f.session.config.peer.paths_limit_receive_max = 1;
    negotiate(&mut f.session, true, true);
    for path_id in [1, 2] {
        f.announce_path((v4(ONE), path_id), 1).await;
    }
    f.drain().await;
    assert_eq!(f.retained_path(ONE, 2), Some(false), "it waits");
    dataset.refresh(refused("65097\n")).unwrap();
    f.ask_the_peer().await;
    assert!(!f.session.revalidation_pending());
}

/// The same for the other family: what waits for the peer is evaluated for each
/// family that a limit can close.
#[tokio::test]
async fn a_table_change_before_the_peer_answers_for_ipv6_closes_nothing() {
    let dataset = DatasetHandle::new("listed", DatasetKind::Asn, asns("65011\n"));
    let dataset = Arc::new(dataset);
    let route = |index| model_prefix(1, index);
    let table = vrps(vec![roa(route(1), 65012)]);
    let mut f = fixture_with(table, accept_origins_in(&dataset), |config| {
        config.max_prefix_action = MaxPrefixAction::Shutdown;
        config.max_prefixes_ipv6 = Some(2);
    })
    .await;
    negotiate(&mut f.session, true, false);
    for (index, origin) in (0..3).zip(65011..) {
        let sent = from_origin(route(index), origin);
        f.session.process_update(sent).await;
    }
    assert_eq!(f.session.known_unicast_v6, 2);
    dataset.refresh(asns("64999\n")).unwrap();
    f.replay(V6).await.unwrap();
    let table = vrps(vec![roa(route(1), 65012), roa(route(2), 65013)]);
    let delta = leading_to(&table, changed_vrps(vec![roa(route(2), 65013)]));
    f.revalidate(table, delta).await;
    f.drain().await;
    assert_eq!(f.session.fsm.state(), SessionState::Established);
    assert_eq!(f.session.known_unicast_v6, 2);
}
