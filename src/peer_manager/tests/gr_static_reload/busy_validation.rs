//! A validation change that finds a real session in the middle of a turn. The
//! session gets no command in that time, and applies the change once the turn
//! ends.

mod histories;

use super::*;
use rustbgpd_rpki::{ValidationSnapshot, VrpEntry, VrpTable};

const CHANGED: [u8; 4] = [198, 51, 100, 0];
/// Arrives while the table changes.
const DURING: [u8; 4] = [198, 51, 101, 0];

fn config(local: bool) -> Config {
    load_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[rpki]
local_revalidation = {local}
[policy.definitions.pass]
default_action = "permit"
[policy.definitions.valid]
default_action = "permit"
[[policy.definitions.valid.statements]]
action = "deny"
match_rpki_validation = "invalid"
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
families = ["ipv4_unicast", "ipv6_unicast"]
import_policy_chain = ["valid"]
export_policy_chain = ["pass"]
"#
    ))
}

/// Wait for the session's next Route Refresh.
async fn next_refresh(source: &mut TcpStream, buf: &mut BytesMut) -> (u16, u8) {
    loop {
        if let Message::RouteRefresh(refresh) = read_bgp_message(source, buf).await {
            return (refresh.afi_raw, refresh.safi_raw);
        }
    }
}

async fn best_prefixes(rib: &mpsc::Sender<RibUpdate>) -> Vec<Prefix> {
    let (reply, routes) = oneshot::channel();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    rib.send(RibUpdate::QueryBestRoutes { deadline, reply })
        .await
        .unwrap();
    let routes = routes.await.unwrap();
    routes.iter().map(|route| route.prefix).collect()
}

/// The new table is published under the lock that the session takes to judge
/// a route, so the session's turn lasts until the test ends the publication.
async fn change_during_a_turn(local: bool, full_queue: bool) {
    let case = format!("local={local} full_queue={full_queue}");
    let config = config(local);
    let (mut mgr, rib, rib_task) = manager_with_rib_for(config.clone());
    let (tables, validation_rx) = tokio::sync::watch::channel(ValidationSnapshot::default());
    mgr.validation_rx = Some(validation_rx);
    for resolved in config.resolved_neighbors().unwrap() {
        let neighbor = PeerManager::peer_manager_config_from_resolved(resolved, false);
        mgr.add_peer(neighbor, false).await.unwrap();
    }
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.extend([
        Capability::RouteRefresh,
        Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        },
    ]);
    let (mut source, _) = establish_source_with(&mut mgr, open).await;
    send_bgp_message(&mut source, &peer_update(CHANGED, None)).await;
    await_loc_rib_count(&rib, 1).await;

    // The session holds its worker thread for the whole turn, and that thread
    // may be the one that drives the timers. A runnable task keeps another
    // thread awake to take over.
    let awake = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let (held_tx, held) = oneshot::channel();
    let (end_turn, turn_ends) = std::sync::mpsc::channel::<()>();
    let publication = std::thread::spawn(move || {
        tables.send_modify(|tables| {
            tables.vrp_table = Some(Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: IpAddr::V4(Ipv4Addr::from(CHANGED)),
                prefix_len: 24,
                max_len: 24,
                origin_asn: 65099,
            }])));
            held_tx.send(()).unwrap();
            let _ = turn_ends.recv();
        });
        tables
    });
    held.await.unwrap();
    send_bgp_message(&mut source, &peer_update(DURING, None)).await;
    let commands = mgr.peers[&key(SOURCE)].handle().commands_sender();
    while PeerHandle::query_state_with(commands.clone(), Duration::from_millis(20))
        .await
        .is_some()
    {}
    while full_queue && commands.try_send(PeerCommand::CheckLinks).is_ok() {}

    for _ in 0..2 {
        let result = if local {
            mgr.revalidate_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(
                None,
            ))
            .await
        } else {
            mgr.soft_reset_import_validation_dependents(ImportValidationDependency::Rpki)
                .await
        };
        assert!(result.unwrap_err().contains("timed out"), "{case}");
    }
    drop(end_turn);
    let _tables = publication.join().unwrap();
    awake.abort();

    let mut buf = BytesMut::new();
    let within = Duration::from_secs(5);
    if !local {
        let mut asked = BTreeSet::new();
        for _ in 0..2 {
            let refresh = tokio::time::timeout(within, next_refresh(&mut source, &mut buf))
                .await
                .unwrap_or_else(|_| panic!("{case}: no Route Refresh"));
            asked.insert(refresh);
        }
        assert_eq!(asked, BTreeSet::from([(1, 1), (2, 1)]), "{case}");
        send_bgp_message(&mut source, &peer_update(CHANGED, None)).await;
    }
    // Only the route that the change made invalid goes.
    let left = vec![Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(DURING), 24))];
    tokio::time::timeout(within, async {
        while best_prefixes(&rib).await != left {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{case}: the change was not applied"));
    let more = tokio::time::timeout(
        Duration::from_millis(200),
        next_refresh(&mut source, &mut buf),
    )
    .await;
    assert!(more.is_err(), "{case}: one refresh is enough: {more:?}");
    rib_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_in_the_middle_of_a_turn_applies_the_change_after_it() {
    for local in [false, true] {
        for full_queue in [false, true] {
            change_during_a_turn(local, full_queue).await;
        }
    }
}
