//! A session that holds an earlier connection's retained routes ends, and the
//! peer manager sends it a command before it handles the end. The command
//! tells the session to end those routes. The next session inherits the
//! routes, so it has to end them too.
//!
//! Each test names the orders after which the RIB still holds the route.
//! [`When::AfterReplacement`] is the control: the next session takes the
//! command itself.

use super::restart_reconnect::accept_reconnect;
use super::*;
use crate::peer_manager::tests::bfd::bfd_params;
use crate::peer_manager::tests::link_failover::loopback_links;
use crate::peer_manager::tests::session_crash::{
    SESSION_CRASH_LATCH, crash_behind_deferred_cleanup,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum When {
    /// The session is ending: its queue takes the command, and nothing runs it.
    Queued,
    /// The session has ended, and its queue refuses the command.
    Refused,
    /// The manager has handled the end.
    AfterReplacement,
}

#[derive(Clone, Copy)]
enum Command {
    BfdDown { strict: bool },
    LinkDown,
    Disable,
}

/// Whether the RIB still holds the retained route once `command`, sent at
/// `when`, and everything the manager owes the next session have run.
async fn keeps_the_route(command: Command, when: When) -> bool {
    let (links_tx, links_rx) = tokio::sync::watch::channel(Arc::new(loopback_links(true, true)));
    let (mgr, rib_tx, rib_task) = manager_with_rib();
    let (fixture, source) = Box::pin(established_source_on(
        mgr.with_link_failover(links_rx),
        rib_tx,
        rib_task,
        make_config(SOURCE, SOURCE_ASN),
        graceful_open(SOURCE_ASN),
    ))
    .await;
    let mut fixture = Box::pin(retained_after_established(fixture, source)).await;
    if let Command::BfdDown { strict } = command {
        fixture.mgr = fixture.mgr.with_bfd_coupling(
            watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default()).0,
            crate::bfd_runtime::state_change_channel().1,
            HashMap::from([(SOURCE, bfd_params(SOURCE, strict))]),
        );
    }
    // Only its own record of the retained routes lets the next session end them.
    fixture
        .mgr
        .peers
        .get_mut(&key(SOURCE))
        .unwrap()
        .transport_config
        .remote_addr = SocketAddr::new(SOURCE, 9);
    let _second = accept_reconnect(&mut fixture.mgr).await;
    let handle = fixture.mgr.peers[&key(SOURCE)].handle();
    // The session takes its start first, so the command is alone in its queue.
    handle.query_state().await.unwrap();
    let commands = handle.commands_sender();

    if when == When::AfterReplacement {
        crash_behind_deferred_cleanup(&mut fixture.mgr, SOURCE).await;
        assert_retention_and_advertisement_unchanged(&mut fixture).await;
    } else {
        handle.abort_for_transport_safety();
    }
    if when == When::Refused {
        commands.closed().await;
    }
    let room = commands.capacity();
    let mgr = &mut fixture.mgr;
    match command {
        Command::BfdDown { .. } => {
            mgr.handle_bfd_state_change(down(SOURCE)).await;
            assert!(mgr.bfd_withholding(&SOURCE));
        }
        Command::LinkDown => {
            links_tx.send_replace(Arc::new(loopback_links(false, true)));
            mgr.handle_links_changed();
        }
        Command::Disable => {
            let disabled = mgr.disable_peer(key(SOURCE), None).await;
            assert_eq!(disabled.is_err(), when == When::Refused, "{disabled:?}");
            assert!(!mgr.peers[&key(SOURCE)].enabled);
        }
    }
    if when == When::Queued {
        assert_eq!(commands.capacity(), room - 1, "the queue took the command");
        commands.closed().await;
    }
    if when != When::AfterReplacement {
        crash_behind_deferred_cleanup(mgr, SOURCE).await;
    }
    // The run loop's turn for link checks that are still owed.
    mgr.retry_link_checks();
    // The session's reply follows everything sent to it before.
    mgr.peers[&key(SOURCE)]
        .handle()
        .query_state()
        .await
        .unwrap();
    let stale = peer_retention(&fixture.rib_tx, fixture.source_peer)
        .await
        .stale_routes;
    fixture.rib_task.abort();
    stale != 0
}

async fn orders_that_keep_the_route(command: Command, orders: &[When]) -> Vec<When> {
    let mut kept = Vec::new();
    for &when in orders {
        if Box::pin(keeps_the_route(command, when)).await {
            kept.push(when);
        }
    }
    kept
}

/// The crash that latches a peer disabled stops it as a disable does.
#[tokio::test]
async fn the_crash_that_latches_the_peer_ends_the_stale_route() {
    let mut fixture = retained_source().await;
    fixture
        .mgr
        .peers
        .get_mut(&key(SOURCE))
        .unwrap()
        .transport_config
        .remote_addr = SocketAddr::new(SOURCE, 9);
    let _second = accept_reconnect(&mut fixture.mgr).await;
    for _ in 1..SESSION_CRASH_LATCH {
        crash_behind_deferred_cleanup(&mut fixture.mgr, SOURCE).await;
        assert!(fixture.mgr.peers[&key(SOURCE)].enabled);
        assert_retention_and_advertisement_unchanged(&mut fixture).await;
    }
    crash_behind_deferred_cleanup(&mut fixture.mgr, SOURCE).await;
    let latched = &fixture.mgr.peers[&key(SOURCE)];
    assert!(!latched.enabled);
    latched.handle().query_state().await.unwrap();
    let stale = peer_retention(&fixture.rib_tx, fixture.source_peer)
        .await
        .stale_routes;
    fixture.rib_task.abort();
    assert_eq!(stale, 0, "a latched peer keeps no stale route");
}

const ALL: [When; 3] = [When::Queued, When::Refused, When::AfterReplacement];

#[tokio::test]
async fn a_bfd_down_before_the_crash_is_handled_ends_the_stale_route() {
    let kept = orders_that_keep_the_route(Command::BfdDown { strict: false }, &ALL).await;
    assert_eq!(kept, []);
}

/// The next session of a strict peer waits for BFD, so a BFD Down that comes
/// before BFD permits it finds no session to stop. The route still goes.
#[tokio::test]
async fn a_strict_bfd_down_around_the_crash_ends_the_stale_route() {
    let kept = orders_that_keep_the_route(Command::BfdDown { strict: true }, &ALL).await;
    assert_eq!(kept, []);
}

#[tokio::test]
async fn a_link_down_before_the_crash_is_handled_ends_the_stale_route() {
    let kept = orders_that_keep_the_route(Command::LinkDown, &ALL).await;
    assert_eq!(kept, []);
}

#[tokio::test]
async fn a_disable_before_the_crash_is_handled_ends_the_stale_route() {
    let kept = orders_that_keep_the_route(Command::Disable, &ALL).await;
    assert_eq!(kept, []);
}

/// How BFD's Down reaches the peer manager after a rebuild.
#[derive(Clone, Copy, Debug)]
enum DownAfterRebuild {
    /// As a state change, without or with strict mode.
    Reported { strict: bool },
    /// In BFD's reply to the reload that rebuilt the session and made it strict.
    InReloadReply,
}

/// A change that rebuilds an Established session keeps the routes its stop
/// retained. BFD fails before it has permitted the replacement to start.
async fn a_bfd_down_after_a_rebuild_keeps_the_route(
    case: DownAfterRebuild,
    change: crate::bfd_runtime::BfdStateChange,
) -> bool {
    let (mut fixture, _source) = Box::pin(established_source(
        make_config(SOURCE, SOURCE_ASN),
        graceful_open(SOURCE_ASN),
    ))
    .await;
    let strict = matches!(case, DownAfterRebuild::Reported { strict: true });
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    fixture.mgr = fixture
        .mgr
        .with_bfd_coupling(
            watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default()).0,
            crate::bfd_runtime::state_change_channel().1,
            HashMap::from([(SOURCE, bfd_params(SOURCE, strict))]),
        )
        .with_bfd_reload(reload_tx);
    let in_reply = matches!(case, DownAfterRebuild::InReloadReply);
    if in_reply {
        let coupling = fixture.mgr.bfd_coupling.as_mut().unwrap();
        coupling.pending = Some(HashMap::from([(SOURCE, bfd_params(SOURCE, true))]));
        coupling.reloading = true;
    }
    let outcome = fixture
        .mgr
        .reconcile_peers(
            Vec::new(),
            Vec::new(),
            vec![make_config(SOURCE, SOURCE_ASN + 1)],
        )
        .await;
    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    assert_eq!(fixture.mgr.bfd_withholding(&SOURCE), strict || in_reply);

    if in_reply {
        let reply = change.clone();
        let actor = tokio::spawn(async move {
            let command = reload_rx.recv().await.unwrap();
            command.reply.send(vec![reply]).unwrap();
        });
        fixture.mgr.commit_bfd_reload(None).await.unwrap();
        actor.await.unwrap();
    }
    // The reply does not take the change from the queue.
    let expect_hold = strict || in_reply || change.is_genuine_down(false);
    fixture.mgr.handle_bfd_state_change(change).await;
    assert_eq!(fixture.mgr.bfd_withholding(&SOURCE), expect_hold);
    // The session's reply follows everything sent to it before.
    fixture.mgr.peers[&key(SOURCE)]
        .handle()
        .query_state()
        .await
        .unwrap();
    let stale = peer_retention(&fixture.rib_tx, fixture.source_peer)
        .await
        .stale_routes;
    fixture.rib_task.abort();
    stale != 0
}

#[tokio::test]
async fn a_bfd_down_after_a_rebuild_ends_the_stale_route() {
    let mut kept = Vec::new();
    for case in [
        DownAfterRebuild::Reported { strict: false },
        DownAfterRebuild::Reported { strict: true },
        DownAfterRebuild::InReloadReply,
    ] {
        if Box::pin(a_bfd_down_after_a_rebuild_keeps_the_route(
            case,
            down(SOURCE),
        ))
        .await
        {
            kept.push(case);
        }
    }
    assert!(kept.is_empty(), "{kept:?}");
}

#[tokio::test]
async fn bfd_restart_retention_distinguishes_a_level_from_an_init_timeout() {
    use crate::bfd_runtime::BfdStateChange;
    use crate::peer_manager::tests::bfd::down_ack;
    use DownAfterRebuild::{InReloadReply, Reported};

    let strict = Reported { strict: true };
    let relaxed = Reported { strict: false };
    let timeout = BfdStateChange {
        previous: Some(rustbgpd_bfd::SessionState::Init),
        ..down(SOURCE)
    };
    let other_revision = BfdStateChange {
        revision: 1,
        ..down(SOURCE)
    };
    for (case, change, kept) in [
        (strict, other_revision, true),
        (strict, down_ack(SOURCE), true),
        (InReloadReply, down_ack(SOURCE), true),
        (relaxed, remote_admin_down(SOURCE), true),
        (relaxed, timeout.clone(), true),
        (strict, timeout.clone(), false),
        (InReloadReply, timeout, false),
    ] {
        assert_eq!(
            Box::pin(a_bfd_down_after_a_rebuild_keeps_the_route(case, change)).await,
            kept,
            "{case:?}",
        );
    }
}
