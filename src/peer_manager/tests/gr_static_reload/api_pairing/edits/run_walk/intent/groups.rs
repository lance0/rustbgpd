//! Group membership and inherited settings change, but the operator still
//! addresses the same neighbor.
use super::*;

async fn group(walk: &Intent, name: &str, hold: u16) {
    let peers = walk
        .ask(|reply| PeerManagerCommand::ListPeers { reply })
        .await;
    let member = peers.iter().find(|p| p.address == router().ip()).unwrap();
    assert_eq!(member.peer_group.as_deref(), Some(name));
    assert_eq!(member.hold_time, Some(hold));
}

#[test]
fn operator_requests_follow_the_member_not_its_group() {
    let fixed = Shape {
        fixed: Some(UP),
        wide: false,
        narrow: false,
    };
    for shape in [fixed, START] {
        for event in [Event::Disable, Event::Exceed] {
            on_paused_clock(SETTLE, async |progress, stuck| {
                let mut initial = config(shape, false);
                if shape.fixed.is_some() {
                    initial.neighbors[0].hold_time = None;
                    let restart = initial.peer_groups["edge"].max_prefix_restart_seconds;
                    let core = initial.peer_groups.get_mut("core").unwrap();
                    core.max_prefix_restart_seconds = restart;
                    core.hold_time = Some(40_000);
                }
                let mut desired = initial.clone();
                let mut walk =
                    Box::pin(Intent::with_config(initial, shape, 0, progress, SETTLE)).await;
                let history = async {
                    if event == Event::Disable {
                        walk.event(Event::Connect).await.unwrap();
                    }
                    walk.event(event).await.unwrap();
                    walk.event(Event::Drain(true)).await.unwrap();
                    let name = if shape.fixed.is_some() {
                        desired.neighbors[0].peer_group = Some("core".into());
                        "core"
                    } else {
                        desired.peer_groups.get_mut("edge").unwrap().hold_time = Some(40_000);
                        "edge"
                    };
                    let daemon = &mut walk.daemon;
                    let applied = daemon
                        .apply(&desired, "group", async { true })
                        .await
                        .unwrap();
                    assert_eq!(
                        applied.status,
                        proto::ConfigTransactionPlanStatus::Committable as i32,
                        "{applied:?}"
                    );
                    let before = walk.worlds.clone();
                    if shape.fixed.is_some() {
                        walk.worlds.iter_mut().for_each(World::replace_session);
                        group(&walk, name, 40_000).await;
                    }
                    walk.settle().await.unwrap();
                    walk.daemon.abort("group").await.unwrap();
                    // No clock advance: the restored interval starts at zero.
                    walk.worlds = before;
                    walk.settle().await.unwrap();
                    group(&walk, "edge", 30_000).await;
                    walk.event(Event::Enable).await.unwrap();
                    walk.event(Event::Connect).await.unwrap();
                    let daemon = &walk.daemon;
                    assert!(
                        Box::pin(reload(
                            &daemon.peers,
                            &daemon.internal,
                            &daemon.rib_tx,
                            desired
                        ))
                        .await
                        .unwrap()
                    );
                    if shape.fixed.is_some() {
                        walk.worlds.iter_mut().for_each(World::replace_session);
                    }
                    walk.settle().await.unwrap();
                    // Dynamic sessions take the new hold time at reconnect.
                    walk.event(Event::Reset).await.unwrap();
                    walk.event(Event::Connect).await.unwrap();
                    group(&walk, name, 40_000).await;
                };
                tokio::select! {
                    () = history => {}
                    () = stuck.notified() => panic!("group change stuck: {shape:?}, {event:?}"),
                }
                walk.daemon.rib_task.abort();
            });
        }
    }
}
