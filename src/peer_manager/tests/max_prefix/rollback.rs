//! Incident ownership at the end of a clean rollback. The real TCP cases
//! in `gr_static_reload` cover the forward and reverse config operations.
use super::*;
use rustbgpd_transport::SessionRole;

const ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 7));

// This test session, like transport, keeps taking commands after Stop.
fn session(mgr: &PeerManager, id: u64, counters: Arc<FakePeerCounters>) -> PeerHandle {
    max_prefix_on_command_peer_handle(
        ADDR,
        id,
        SessionRole::Primary,
        MaxPrefixTrigger::Shutdown,
        mgr.session_notify_tx.clone(),
        counters,
    )
}

fn capture(mgr: &mut PeerManager) {
    let mut next = make_config(ADDR, 65002);
    next.max_prefixes_ipv4 = Some(1);
    mgr.capture_limit_rollback(&next);
}

fn watched_peer() -> (PeerManager, Arc<FakePeerCounters>) {
    let mut mgr = test_peer_manager();
    let counters = Arc::new(FakePeerCounters::default());
    let handle = session(&mgr, 1, counters.clone());
    insert_test_managed_peer(&mut mgr, ADDR, handle, false);
    capture(&mut mgr);
    (mgr, counters)
}

fn breach(id: u64, path_limit: bool) -> SessionNotification {
    SessionNotification::MaxPrefixExceeded {
        session_id: id,
        role: SessionRole::Primary,
        peer_addr: ADDR,
        count: 2,
        bound: 1,
        family: Some((Afi::Ipv4, Safi::Unicast)),
        received: false,
        path_limit,
    }
}

async fn settle(mgr: &mut PeerManager) -> String {
    let mut message = String::from("prior settings restored");
    Box::pin(mgr.finish_limit_rollback(vec![key(ADDR)], Some(&mut message))).await;
    message
}

#[tokio::test]
async fn a_transaction_releases_only_its_first_matching_incident() {
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    for case in ["fits", "above", "path", "second", "failed start"] {
        let mut mgr = test_peer_manager();
        let receipt = mgr
            .configured_owner_publication(Publication::Begin)
            .await
            .unwrap();
        mgr.begin_limit_trial();
        let counters = Arc::new(FakePeerCounters::default());
        let handle = session(&mgr, 1, counters.clone());
        insert_test_managed_peer(&mut mgr, ADDR, handle, false);
        let peer = key(ADDR);
        mgr.peers
            .get_mut(&peer)
            .unwrap()
            .transport_config
            .max_prefixes_ipv4 = Some(1);
        let mut notice = breach(1, case == "path");
        if case == "above"
            && let SessionNotification::MaxPrefixExceeded { count, .. } = &mut notice
        {
            *count = 3;
        }
        mgr.handle_session_notification(notice).await;
        if case == "second" {
            mgr.remove_max_prefix_latch(&peer);
            mgr.peers.get_mut(&peer).unwrap().enabled = true;
            mgr.handle_session_notification(breach(1, false)).await;
        }
        mgr.peers
            .get_mut(&peer)
            .unwrap()
            .transport_config
            .max_prefixes_ipv4 = Some(2);
        if case == "failed start" {
            let (commands, receiver) = mpsc::channel(1);
            drop(receiver);
            let closed = PeerHandle::from_parts(commands, tokio::spawn(async { Ok(()) }));
            let _old = mgr.peers.replace_handle(&peer, closed, 2).unwrap();
        }
        mgr.configured_owner_publication(Publication::Discard(receipt))
            .await
            .unwrap();
        let message = Box::pin(mgr.finish_limit_trial(receipt, true)).await;
        if case == "failed start" {
            assert!(
                message.contains("restart failed") && !message.contains("restart requested"),
                "{message}"
            );
        } else {
            mgr.peers[&peer].handle().query_state().await.unwrap();
            assert_eq!(
                counters.start.load(Ordering::SeqCst),
                u32::from(case == "fits"),
                "{case}: {message}"
            );
        }
        assert_eq!(
            mgr.peers[&peer].enabled,
            case == "fits",
            "{case}: {message}"
        );
        assert_eq!(
            mgr.max_prefix_latches.contains_key(&peer),
            case != "fits",
            "{case}: {message}"
        );
    }
}

#[tokio::test]
async fn rollback_services_the_whole_round_and_waits_for_dynamic_reconnect() {
    let mut mgr = dynamic_test_manager();
    let handle = session(&mgr, 1, Arc::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        ADDR,
        1,
        handle,
        true,
        Ipv4Addr::new(127, 0, 0, 0).into(),
        8,
        "ix-members",
    );
    capture(&mut mgr);
    mgr.session_notify_tx
        .send(SessionNotification::MaxPrefixWarning {
            session_id: 1,
            role: SessionRole::Primary,
            peer_addr: ADDR,
            family: "ipv4_unicast",
            stage: "accepted",
            usage: 1,
            bound: 1,
            percent: 80,
            crossings: 1,
        })
        .unwrap();
    mgr.session_notify_tx.send(breach(1, false)).unwrap();
    mgr.session_notify_tx
        .send(SessionNotification::BackToIdle {
            session_id: 1,
            role: SessionRole::Primary,
            peer_addr: ADDR,
        })
        .unwrap();
    let message = settle(&mut mgr).await;
    mgr.drain_ready_session_notifications(None).await;
    assert!(mgr.peers[&key(ADDR)].enabled, "{message}");
    assert!(!mgr.max_prefix_latches.contains_key(&key(ADDR)));
    assert!(
        message.contains(
            "127.0.0.7 stopped by rolled-back limit, re-enabled, waiting for it to reconnect"
        ),
        "{message}"
    );
}

#[derive(Debug, Clone, Copy)]
enum Hold {
    AddPath,
    Duplicate,
    Candidate,
    Replaced,
    Crash,
    Dampening,
}

#[tokio::test]
async fn rollback_cannot_lift_another_incident_or_restart_a_replacement() {
    for hold in [
        Hold::AddPath,
        Hold::Duplicate,
        Hold::Candidate,
        Hold::Replaced,
        Hold::Crash,
        Hold::Dampening,
    ] {
        let (mut mgr, counters) = watched_peer();
        let peer = key(ADDR);
        let notice = match hold {
            Hold::Candidate => {
                let handle =
                    fake_peer_handle(ADDR, SessionState::OpenConfirm, None, Arc::default());
                mgr.peers.get_mut(&peer).unwrap().pending_inbound = Some(PendingInbound {
                    handle,
                    session_id: 2,
                    recovery_reset: None,
                    restart_reconnect: false,
                });
                mgr.register_session(2, &peer);
                breach(2, false)
            }
            _ => breach(1, matches!(hold, Hold::AddPath)),
        };
        mgr.handle_session_notification(notice).await;
        match hold {
            Hold::Duplicate => mgr.handle_session_notification(breach(1, false)).await,
            Hold::Replaced => {
                let handle = session(&mgr, 2, counters.clone());
                let _old = mgr.peers.replace_handle(&peer, handle, 2).unwrap();
                mgr.unregister_session(1);
                mgr.register_session(2, &peer);
            }
            Hold::Crash => {
                mgr.test_record_session_crashes(&peer, session_crash::SESSION_CRASH_LATCH);
            }
            Hold::Dampening => {
                let blocked = Box::pin(dampening_control::capacity_blocked_admission()).await;
                mgr.peers
                    .get_mut(&peer)
                    .unwrap()
                    .transport_config
                    .dampening_admission = Some(blocked);
            }
            Hold::AddPath | Hold::Candidate => {}
        }
        let message = settle(&mut mgr).await;
        let managed = &mgr.peers[&peer];
        managed.handle().query_state().await.unwrap();
        assert_eq!(
            counters.start.load(Ordering::SeqCst),
            0,
            "{hold:?}: {message}"
        );
        assert!(
            !managed.enabled && mgr.max_prefix_latches.contains_key(&peer),
            "{hold:?}: {message}"
        );
        assert!(
            message.contains("127.0.0.7 stopped by its prefix limit during this change")
                && message.contains("remains disabled")
                && message.contains("rbgp neighbor 127.0.0.7 enable"),
            "{hold:?}: {message}"
        );
    }
}

#[tokio::test]
async fn rollback_reports_only_new_shutdowns_and_bounds_the_list() {
    let mut mgr = test_peer_manager();
    for n in 1..=33 {
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
        let handle = fake_peer_handle(addr, SessionState::Established, None, Arc::default());
        insert_test_managed_peer(&mut mgr, addr, handle, false);
    }
    mgr.peers
        .get_mut(&key("192.0.2.1".parse().unwrap()))
        .unwrap()
        .enabled = false;
    let enabled = mgr.enabled_before_change();
    for n in 1..=33 {
        let mut notice = breach(u64::from(n), false);
        if let SessionNotification::MaxPrefixExceeded { peer_addr, .. } = &mut notice {
            *peer_addr = Ipv4Addr::new(192, 0, 2, n).into();
        }
        mgr.session_notify_tx.send(notice).unwrap();
    }
    let mut message = String::from("refused");
    Box::pin(mgr.finish_limit_rollback(enabled, Some(&mut message))).await;
    assert_eq!(mgr.max_prefix_latches.len(), 33);
    assert!(!message.contains("192.0.2.1 stopped"), "{message}");
    assert!(
        message.contains("rbgp neighbor 192.0.2.2 enable"),
        "{message}"
    );
    let (entries, suffix) = message.split_once("; and ").unwrap();
    let shown = entries.matches(" stopped by its prefix limit").count();
    assert!(
        shown > 0 && entries.len() <= "refused".len() + 2048,
        "{message}"
    );
    assert_eq!(shown, entries.matches(" enable' to retry").count());
    assert_eq!(suffix, format!("{} more", 32 - shown));
}

#[tokio::test]
async fn a_nonstrict_failure_holds_the_rollback_start_until_bfd_recovers() {
    for in_walk in [false, true] {
        Box::pin(check_bfd_failure(in_walk)).await;
    }
}

async fn check_bfd_failure(in_walk: bool) {
    let (mgr, counters) = watched_peer();
    let (desired, changes) =
        tokio::sync::watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_tx, states) = crate::bfd_runtime::state_change_channel();
    let mut mgr = mgr.with_bfd_coupling(
        desired,
        states,
        HashMap::from([(ADDR, bfd::bfd_params(ADDR, false))]),
    );
    let peer = key(ADDR);
    mgr.session_notify_tx.send(breach(1, false)).unwrap();
    mgr.handle_bfd_state_change(down(ADDR)).await;
    assert!(mgr.bfd_withholding(&ADDR));
    if in_walk {
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling.prior_held.clone_from(&coupling.held_down);
        coupling.pending = Some(coupling.configured.clone());
        coupling.reloading = true;
        mgr.drain_ready_session_notifications(None).await;
        assert!(!mgr.peers[&peer].enabled);
        mgr.abort_bfd_reload();
        assert!(!changes.borrow().sessions[0].enabled);
    }
    let message = settle(&mut mgr).await;
    mgr.peers[&peer].handle().query_state().await.unwrap();
    assert_eq!(counters.start.load(Ordering::SeqCst), 0, "{message}");
    assert!(mgr.peers[&peer].enabled && mgr.bfd_withholding(&ADDR));
    assert!(message.contains("re-enabled pending BFD"), "{message}");
    let revision = changes.borrow().sessions[0].revision;
    // An Up from the drained revision cannot release the new session.
    mgr.handle_bfd_state_change(up(ADDR)).await;
    assert!(mgr.bfd_withholding(&ADDR));
    // A failure, unlike an initial admission hold, survives replacement.
    mgr.keep_bfd_hold_across_replacement(ADDR);
    assert!(mgr.bfd_withholding(&ADDR));
    mgr.handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
        revision,
        ..up(ADDR)
    })
    .await;
    mgr.peers[&peer].handle().query_state().await.unwrap();
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    assert!(!mgr.bfd_withholding(&ADDR));
}

#[tokio::test]
async fn dynamic_rollback_retires_the_failed_bfd_session_before_reconnect() {
    let mut lab = dynamic_bfd::lab(dynamic_bfd::range_bfd_config());
    lab.accept(ADDR).await;
    let peer = key(ADDR);
    let id = lab.mgr.peers[&peer].session_id();
    let revision = lab.member(ADDR).unwrap().revision;
    let mut next = PeerManager::removed_peer_config(&peer, &lab.mgr.peers[&peer]);
    next.max_prefixes_ipv4 = Some(1);
    lab.mgr.capture_limit_rollback(&next);
    lab.mgr
        .handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
            revision,
            ..down(ADDR)
        })
        .await;
    assert!(lab.mgr.bfd_withholding(&ADDR));
    lab.mgr.handle_session_notification(breach(id, false)).await;

    // QueryState follows Stop in the session mailbox. Consume its Idle
    // notice while the latch still owns the disabled member.
    let state = lab.mgr.peers[&peer].handle().query_state().await.unwrap();
    assert_eq!(state.fsm_state, SessionState::Idle);
    lab.mgr.drain_ready_session_notifications(None).await;
    assert!(!lab.mgr.peers[&peer].enabled && lab.mgr.max_prefix_latches.contains_key(&peer));

    let message = settle(&mut lab.mgr).await;
    assert!(!lab.mgr.bfd_withholding(&ADDR), "{message}");
    let idle = tokio::time::timeout(Duration::from_secs(5), lab.mgr.session_notify_rx.recv())
        .await
        .expect("passive Start returns to Idle")
        .unwrap();
    assert!(matches!(idle, SessionNotification::BackToIdle { session_id, .. } if session_id == id));
    lab.mgr.handle_session_notification(idle).await;
    assert!(!lab.mgr.peers.contains_key(&peer));
    assert!(lab.member(ADDR).is_none());
    lab.accept(ADDR).await;
    assert_ne!(lab.mgr.peers[&peer].session_id(), id);
    assert!(lab.member(ADDR).unwrap().revision > revision);
}

#[tokio::test]
async fn tightening_accepted_ipv4_cannot_lift_an_unchanged_scope_with_the_same_bound() {
    for (afi, received) in [(Afi::Ipv6, false), (Afi::Ipv4, true)] {
        let mut mgr = test_peer_manager();
        let counters = Arc::new(FakePeerCounters::default());
        let handle = session(&mgr, 1, counters.clone());
        insert_test_managed_peer(&mut mgr, ADDR, handle, false);
        let peer = key(ADDR);
        let managed = mgr.peers.get_mut(&peer).unwrap();
        if received {
            managed.transport_config.max_prefixes_received_ipv4 = Some(1);
        } else {
            managed.transport_config.max_prefixes_ipv6 = Some(1);
        }
        let mut next = PeerManager::removed_peer_config(&peer, managed);
        next.max_prefixes_ipv4 = Some(1);
        mgr.capture_limit_rollback(&next);
        mgr.handle_session_notification(SessionNotification::MaxPrefixExceeded {
            session_id: 1,
            role: SessionRole::Primary,
            peer_addr: ADDR,
            count: 2,
            bound: 1,
            family: Some((afi, Safi::Unicast)),
            received,
            path_limit: false,
        })
        .await;
        let message = settle(&mut mgr).await;
        mgr.peers[&peer].handle().query_state().await.unwrap();
        assert_eq!(counters.start.load(Ordering::SeqCst), 0, "{message}");
        assert!(
            !mgr.peers[&peer].enabled && mgr.max_prefix_latches.contains_key(&peer),
            "{message}"
        );
    }
}

fn trial_breach(id: u64, addr: IpAddr) -> SessionNotification {
    let mut notice = breach(id, false);
    if let SessionNotification::MaxPrefixExceeded { peer_addr, .. } = &mut notice {
        *peer_addr = addr;
    }
    notice
}

/// 32 trial peers, `127.0.1.1` to `127.0.1.32`, each limited to 1.
async fn many_trial_peers(
    counters: &Arc<FakePeerCounters>,
) -> (
    PeerManager,
    rustbgpd_api::peer_types::ConfiguredOwnerPublicationReceipt,
    Vec<IpAddr>,
) {
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    let mut mgr = test_peer_manager();
    let receipt = mgr
        .configured_owner_publication(Publication::Begin)
        .await
        .unwrap();
    mgr.begin_limit_trial();
    let addrs: Vec<_> = (1..=32)
        .map(|n| IpAddr::V4(Ipv4Addr::new(127, 0, 1, n)))
        .collect();
    for (id, addr) in (1..).zip(&addrs) {
        let handle = max_prefix_on_command_peer_handle(
            *addr,
            id,
            SessionRole::Primary,
            MaxPrefixTrigger::Shutdown,
            mgr.session_notify_tx.clone(),
            counters.clone(),
        );
        insert_test_managed_peer(&mut mgr, *addr, handle, false);
        let managed = mgr.peers.get_mut(&key(*addr)).unwrap();
        managed.transport_config.max_prefixes_ipv4 = Some(1);
    }
    mgr.configured_owner_publication(Publication::Discard(receipt))
        .await
        .unwrap();
    (mgr, receipt, addrs)
}

/// All 32 restart once the limits are restored. With one session that takes no
/// command, the others still get their Start and the settle ends in time.
#[tokio::test(start_paused = true)]
async fn a_transaction_restarts_all_32_stopped_neighbors() {
    for wedged in [false, true] {
        let counters = Arc::new(FakePeerCounters::default());
        let (mut mgr, receipt, addrs) = many_trial_peers(&counters).await;
        for (id, addr) in (1..).zip(&addrs) {
            mgr.session_notify_tx.send(trial_breach(id, *addr)).unwrap();
        }
        let first = mgr.session_notify_rx.try_recv().unwrap();
        mgr.handle_session_notification(first).await;
        for addr in &addrs {
            let managed = mgr.peers.get_mut(&key(*addr)).unwrap();
            managed.transport_config.max_prefixes_ipv4 = Some(2);
        }
        let (commands, _unread) = mpsc::channel(1);
        if wedged {
            commands
                .try_send(rustbgpd_transport::PeerCommand::Start)
                .unwrap();
            let stuck = PeerHandle::from_parts(commands, tokio::spawn(std::future::pending()));
            let _old = mgr.peers.replace_handle(&key(addrs[0]), stuck, 99).unwrap();
        }
        let started = tokio::time::Instant::now();
        let message = Box::pin(mgr.finish_limit_trial(receipt, true)).await;
        let waited = started.elapsed();
        let enabled = addrs
            .iter()
            .filter(|a| mgr.peers[&key(**a)].enabled)
            .count();
        assert_eq!(enabled, if wedged { 31 } else { 32 }, "{message}");
        assert!(waited <= Duration::from_secs(5), "{waited:?}");
    }
}

/// The restored settings have a timer the trial did not. It is armed, but not
/// for a neighbor whose restored settings disable it.
#[tokio::test]
async fn a_transaction_arms_no_timer_for_a_neighbor_restored_to_disabled() {
    let (mut mgr, receipt, addrs) = many_trial_peers(&Arc::default()).await;
    for (id, addr) in (1..).zip(&addrs[..2]) {
        mgr.handle_session_notification(trial_breach(id, *addr))
            .await;
    }
    let [down, up] = [key(addrs[0]), key(addrs[1])];
    for peer in [&down, &up] {
        assert_eq!(mgr.max_prefix_latches[peer].deadline, None);
        mgr.peers.get_mut(peer).unwrap().max_prefix_restart_seconds = Some(60);
    }
    mgr.peers.get_mut(&down).unwrap().admin_down = Some(String::new());
    let message = Box::pin(mgr.finish_limit_trial(receipt, true)).await;
    assert_eq!(mgr.max_prefix_latches[&down].deadline, None, "{message}");
    let armed = mgr.max_prefix_latches[&up].deadline;
    assert!(armed.is_some(), "{message}");
    assert_eq!(mgr.max_prefix_restart_wake(), armed);
}

/// A timed restart that failed during the trial was the only one. Restoring
/// the same limit and timer must not schedule another, and neither does it for
/// a neighbor whose session crashes canceled the timer. A restored higher
/// limit still requests its own restart.
#[tokio::test(start_paused = true)]
async fn a_transaction_does_not_repeat_a_used_timed_restart() {
    for (crashes, restored_limit) in [(false, 1), (false, 2), (true, 1)] {
        let (mut mgr, receipt, addrs) = many_trial_peers(&Arc::default()).await;
        let peer = key(addrs[0]);
        if crashes {
            mgr.test_record_session_crashes(&peer, session_crash::SESSION_CRASH_LATCH - 1);
        }
        mgr.peers.get_mut(&peer).unwrap().max_prefix_restart_seconds = Some(60);
        mgr.handle_session_notification(trial_breach(1, addrs[0]))
            .await;
        assert!(mgr.max_prefix_latches[&peer].deadline.is_some());
        if crashes {
            let trigger = session_crash::install_crashing_primary(&mut mgr, &peer);
            session_crash::crash_primary(&mut mgr, trigger).await;
        } else {
            let (commands, closed) = mpsc::channel(1);
            drop(closed);
            let ended = PeerHandle::from_parts(commands, tokio::spawn(async { Ok(()) }));
            let _old = mgr.peers.replace_handle(&peer, ended, 99).unwrap();
            tokio::time::advance(Duration::from_secs(61)).await;
            mgr.handle_due_max_prefix_restarts().await;
            assert!(
                mgr.max_prefix_latches[&peer]
                    .error
                    .contains("restart failed")
            );
        }
        assert_eq!(mgr.max_prefix_latches[&peer].deadline, None);
        mgr.peers
            .get_mut(&peer)
            .unwrap()
            .transport_config
            .max_prefixes_ipv4 = Some(restored_limit);
        let message = Box::pin(mgr.finish_limit_trial(receipt, true)).await;
        assert!(!mgr.peers[&peer].enabled);
        assert_eq!(mgr.max_prefix_latches[&peer].deadline, None, "{message}");
        assert!(
            !message.contains("timed restart still scheduled"),
            "{message}"
        );
        assert_eq!(
            message.contains("remains disabled: restart failed"),
            restored_limit == 2,
            "{message}"
        );
    }
}

/// An operator disable holds, whether the stop came before it or its notice
/// arrives after it. That holds for a session that is already being retired.
#[tokio::test]
async fn a_transaction_arms_no_timer_for_an_operator_disable() {
    for (breach_first, retired) in [(true, false), (false, false), (false, true)] {
        let (mut mgr, receipt, addrs) = many_trial_peers(&Arc::default()).await;
        let peer = key(addrs[0]);
        if breach_first {
            mgr.handle_session_notification(trial_breach(1, addrs[0]))
                .await;
        }
        let (reply, _done) = oneshot::channel();
        let command = PeerManagerCommand::DisablePeer {
            peer: peer.clone(),
            reason: None,
            reply,
        };
        let _ = Box::pin(mgr.dispatch_command(command)).await;
        if !breach_first {
            let detached = retired.then(|| {
                mgr.retiring_sessions.insert(1, peer.clone());
                mgr.peers.remove(&peer).unwrap()
            });
            mgr.handle_session_notification(trial_breach(1, addrs[0]))
                .await;
            if let Some(managed) = detached {
                mgr.peers.insert(peer.clone(), managed);
            }
        }
        mgr.peers.get_mut(&peer).unwrap().max_prefix_restart_seconds = Some(60);
        assert_eq!(mgr.max_prefix_latches[&peer].deadline, None);
        let message = Box::pin(mgr.finish_limit_trial(receipt, true)).await;
        assert_eq!(
            mgr.max_prefix_latches[&peer].deadline, None,
            "breach first {breach_first}, retired {retired}: {message}"
        );
    }
}

/// A crash latch, then a breach notice. No timed restart can lift the crash
/// latch, so the rollback must not announce one.
#[tokio::test(start_paused = true)]
async fn a_transaction_announces_no_timer_under_a_crash_latch() {
    let (mut mgr, receipt, addrs) = many_trial_peers(&Arc::default()).await;
    let peer = key(addrs[0]);
    mgr.test_record_session_crashes(&peer, session_crash::SESSION_CRASH_LATCH - 1);
    mgr.peers.get_mut(&peer).unwrap().max_prefix_restart_seconds = Some(60);
    let trigger = session_crash::install_crashing_primary(&mut mgr, &peer);
    session_crash::crash_primary(&mut mgr, trigger).await;
    assert!(mgr.session_crash_latched(&peer));
    let id = mgr.peers[&peer].session_id();
    mgr.handle_session_notification(trial_breach(id, addrs[0]))
        .await;
    let message = Box::pin(mgr.finish_limit_trial(receipt, true)).await;
    assert!(
        !message.contains("timed restart still scheduled"),
        "{message}"
    );
}
