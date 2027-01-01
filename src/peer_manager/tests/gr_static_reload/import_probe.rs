//! A live import owner can acknowledge its install, then miss the next state
//! query. Observe the command result, request on TCP and selected rows separately.

use super::*;
use rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome;
use tokio::runtime::{Builder, Runtime};

const A: [u8; 4] = [198, 51, 100, 0];
const B: [u8; 4] = [203, 0, 113, 0];

fn network(addr: [u8; 4]) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(addr.into(), 24))
}

fn deny(addr: [u8; 4]) -> PolicyChain {
    let mut chain = super::super::collision::deny_one_prefix_chain();
    chain.policies[0].policy.entries[0].prefix = Some(network(addr));
    chain
}

fn target(addr: [u8; 4]) -> ResolvedPeerPolicy {
    ResolvedPeerPolicy {
        address: SOURCE,
        interface: None,
        vrf: None,
        import_policy: Some(deny(addr)),
        export_policy: None,
    }
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Hot,
    Impact,
    Restore,
    Clean,
}

async fn change(mgr: &mut PeerManager, path: Change) {
    match path {
        Change::Hot => {
            let mut config = make_config(SOURCE, SOURCE_ASN);
            config.import_policy = Some(deny(A));
            let (reply, result) = oneshot::channel();
            let _ = mgr
                .dispatch_command(PeerManagerCommand::HotUpdatePeer { config, reply })
                .await;
            let outcome = result.await.unwrap();
            assert!(
                matches!(outcome, OwnedHotUpdatePeerOutcome::Success { .. }),
                "{outcome:?}"
            );
        }
        Change::Impact => {
            let (reply, result) = oneshot::channel();
            let _ = mgr
                .dispatch_command(PeerManagerCommand::ApplyPolicyImpactSnapshot {
                    static_targets: vec![target(A)],
                    dynamic_ranges: vec![],
                    reply,
                })
                .await;
            result.await.unwrap().unwrap();
        }
        Change::Restore => {
            let (reply, result) = oneshot::channel();
            let _ = mgr
                .dispatch_command(PeerManagerCommand::RestoreResolvedPolicySnapshot {
                    priors: vec![target(B)],
                    dynamic_ranges: vec![],
                    reply,
                })
                .await;
            result.await.unwrap().unwrap();
        }
        Change::Clean => {
            // SIGHUP's strict policy step retries the query before it may send.
            mgr.apply_resolved_policy_snapshot_classified(vec![target(A)], true)
                .await
                .unwrap();
        }
    }
}

fn miss_one_probe(rt: &Runtime, mgr: &mut PeerManager, path: Change) {
    let handle = mgr.peers[&key(SOURCE)].handle();
    let mut publication = handle.import_policy_counters();
    publication.borrow_and_update();
    let commands = handle.commands_sender();
    let mut command = Box::pin(change(mgr, path));
    // The session publishes the new counters and acknowledges installation
    // in one poll. Stop polling its worker precisely there, not at preflight.
    rt.block_on(async {
        tokio::select! { biased;
            installed = publication.changed() => installed.unwrap(),
            () = &mut command => panic!("completed before install"),
        }
    });
    let clock = Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    clock.block_on(async {
        tokio::time::timeout(PEER_QUERY_TIMEOUT + Duration::from_millis(1), &mut command)
            .await
            .expect_err("an unanswered probe cannot finish the edit");
    });
    assert_eq!(
        commands.max_capacity() - commands.capacity(),
        2,
        "one missed query followed by a refresh or the strict query retry"
    );
    rt.block_on(command);
}

async fn fixture() -> (Retained, TcpStream) {
    let mut open = graceful_open(SOURCE_ASN);
    open.hold_time = 0;
    open.capabilities.push(Capability::RouteRefresh);
    let mut config = make_config(SOURCE, SOURCE_ASN);
    config.import_policy = Some(deny(B));
    let (f, mut stream) = established_source(config, open).await;
    send_bgp_message(&mut stream, &peer_update(B, None)).await;
    (f, stream)
}

// A marker permitted by both chains goes through the same session and RIB
// after all preceding announcements. Absence of a denied row is then meaningful.
async fn selected(f: &mut Retained, stream: &mut TcpStream, id: u8) -> [bool; 2] {
    let mark = [192, 0, id, 0];
    send_bgp_message(stream, &peer_update(mark, None)).await;
    f.observer.await_advertised(network(mark)).await;
    [A, B].map(|addr| f.observer.routes.contains(&network(addr)))
}

async fn answer(stream: &mut TcpStream) {
    let mut buf = BytesMut::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(
            read_bgp_message(stream, &mut buf).await,
            Message::RouteRefresh(_)
        ) {}
    })
    .await
    .expect("refresh reached the remote peer");
    for addr in [A, B] {
        send_bgp_message(stream, &peer_update(addr, None)).await;
    }
}

fn check_replay(path: Change, miss: bool) {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let (mut f, mut stream) = rt.block_on(fixture());
    let old = [true, false];
    let new = [false, true];
    assert_eq!(rt.block_on(selected(&mut f, &mut stream, 1)), old);
    let (before, after) = if matches!(path, Change::Restore) {
        rt.block_on(Box::pin(change(&mut f.mgr, Change::Impact)));
        rt.block_on(answer(&mut stream));
        assert_eq!(rt.block_on(selected(&mut f, &mut stream, 2)), new);
        (new, old)
    } else {
        (old, new)
    };
    if miss {
        miss_one_probe(&rt, &mut f.mgr, path);
    } else {
        rt.block_on(Box::pin(change(&mut f.mgr, path)));
    }
    assert!(!f.mgr.peers[&key(SOURCE)].pending_refresh);
    assert_eq!(
        rt.block_on(selected(&mut f, &mut stream, 3)),
        before,
        "admission is not replay"
    );
    rt.block_on(answer(&mut stream));
    assert_eq!(rt.block_on(selected(&mut f, &mut stream, 4)), after);
    rt.block_on(async {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(600)).await;
        tokio::time::resume();
    });
    assert_eq!(rt.block_on(selected(&mut f, &mut stream, 5)), after);
    f.rib_task.abort();
}

#[test]
fn hot_update_refreshes_after_a_missed_probe() {
    check_replay(Change::Hot, true);
}
#[test]
fn impact_refreshes_after_a_missed_probe() {
    check_replay(Change::Impact, true);
}
#[test]
fn restore_refreshes_after_a_missed_probe() {
    check_replay(Change::Restore, true);
}
#[test]
fn clean_reload_retries_the_missed_probe_before_refresh() {
    check_replay(Change::Clean, true);
}
#[test]
fn answered_probes_refresh_in_both_directions() {
    for path in [Change::Hot, Change::Impact, Change::Restore] {
        check_replay(path, false);
    }
}
