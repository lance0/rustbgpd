//! Watch filters and the handoff from bounded history to the live stream.
use rustbgpd_api::proto::{self, BgpEventType, EventCategory, bgp_event::Payload};
use std::sync::atomic::Ordering;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

async fn watch(server: &test_support::MockServerHandle, filters: &str) -> std::process::Output {
    server
        .state
        .watch_events_clean_end
        .store(true, Ordering::SeqCst);
    tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", &server.addr, "--json", "events", "watch"])
        .args(filters.split_whitespace())
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .await
        .unwrap()
}

fn added(id: u64) -> proto::RouteEvent {
    proto::RouteEvent {
        event_id: id,
        event_type: proto::RouteEventType::Added as i32,
        prefix: format!("192.0.2.{id}"),
        prefix_length: 32,
        afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
        ..Default::default()
    }
}

#[tokio::test]
async fn backfill_skips_only_printed_ids_in_the_live_tail() {
    // 41 and 42 arrive after subscription but before ListRouteEvents.
    // The server limits unfiltered history; the CLI trims typed history.
    for filters in ["--category route --backfill 1", "--type added --backfill 1"] {
        let server = test_support::spawn_mock_server(None).await;
        *server.state.route_events_after_watch.lock().await = vec![added(41), added(42)];
        *server.state.watch_events_response.lock().await = (41..=43)
            .map(|id| proto::BgpEvent {
                category: EventCategory::Route as i32,
                event_type: BgpEventType::RouteAdded as i32,
                payload: Some(Payload::Route(added(id))),
                ..Default::default()
            })
            .collect();
        let out = watch(&server, filters).await;
        assert!(out.status.success(), "{out:?}");
        let ids: Vec<_> = serde_json::Deserializer::from_slice(&out.stdout)
            .into_iter::<serde_json::Value>()
            .map(|row| row.unwrap()["event_id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [42, 41, 43], "{filters}");
    }
}

#[tokio::test]
async fn policy_filtered_accepts_prefix_and_family_for_the_denied_peer() {
    let server = test_support::spawn_mock_server(None).await;
    for selector in ["--prefix 203.0.113.0/24", "--family ipv4_unicast"] {
        let route = proto::RouteEvent {
            event_type: proto::RouteEventType::PolicyFiltered as i32,
            peer_address: "10.0.0.1".into(),
            target_peer_address: "10.0.0.2".into(),
            prefix: "203.0.113.0".into(),
            prefix_length: 24,
            reason: "policy_denied".into(),
            ..added(42)
        };
        *server.state.watch_events_response.lock().await = vec![proto::BgpEvent {
            category: EventCategory::Route as i32,
            event_type: BgpEventType::RoutePolicyFiltered as i32,
            peer_address: route.peer_address.clone(),
            target_peer_address: route.target_peer_address.clone(),
            prefix: route.prefix.clone(),
            prefix_length: route.prefix_length,
            afi_safi: route.afi_safi,
            payload: Some(Payload::Route(route)),
            ..Default::default()
        }];
        let filters = format!("--neighbor 10.0.0.2 --type policy_filtered {selector}");
        let out = watch(&server, &filters).await;
        assert!(out.status.success(), "{out:?}");
        let row: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(row["event_type"], "route_policy_filtered");
        assert_eq!(row["target_peer_address"], "10.0.0.2");
        let req = server.state.last_watch_events.lock().await.take().unwrap();
        assert_eq!(req.neighbor_address, "10.0.0.2");
        assert_eq!(req.event_types, [BgpEventType::RoutePolicyFiltered as i32]);
        if selector.starts_with("--prefix") {
            assert_eq!(
                (req.prefix.as_str(), req.prefix_length),
                ("203.0.113.0", 24)
            );
        } else {
            assert_eq!(req.afi_safi, proto::AddressFamily::Ipv4Unicast as i32);
        }
    }
}

#[tokio::test]
async fn policy_filtered_summary_scopes_the_target_in_history_and_live_output() {
    let server = test_support::spawn_mock_server(None).await;
    let filtered = |id| proto::RouteEvent {
        event_type: proto::RouteEventType::PolicyFiltered as i32,
        peer_address: "fe80::1".into(),
        peer_interface: "eth0".into(),
        target_peer_address: "fe80::1".into(),
        target_peer_interface: "eth1".into(),
        reason: "policy_denied".into(),
        ..added(id)
    };
    *server.state.route_events_after_watch.lock().await = vec![filtered(41)];
    let live = proto::BgpEvent {
        category: EventCategory::Route as i32,
        event_type: BgpEventType::RoutePolicyFiltered as i32,
        peer_address: "fe80::1".into(),
        target_peer_address: "fe80::1".into(),
        summary: "route policy filtered 192.0.2.42/32 target=fe80::1 reason=policy_denied".into(),
        payload: Some(Payload::Route(filtered(42))),
        ..Default::default()
    };
    *server.state.watch_events_response.lock().await = vec![live.clone()];
    let out = watch(&server, "--type policy_filtered --backfill 1").await;
    assert!(out.status.success(), "{out:?}");
    let rows: Vec<_> = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter::<serde_json::Value>()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 2);
    for (row, id) in rows.iter().zip([41, 42]) {
        assert_eq!(row["peer_address"], "fe80::1%eth0");
        assert_eq!(row["target_peer_address"], "fe80::1%eth1");
        assert_eq!(
            row["summary"],
            format!(
                "route policy filtered 192.0.2.{id}/32 target=fe80::1%eth1 reason=policy_denied"
            )
        );
    }
    *server.state.watch_events_response.lock().await = vec![live];
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", &server.addr, "events", "watch"])
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .await
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("peer=fe80::1%eth0"), "{text}");
    assert!(
        text.contains("target=fe80::1%eth1 reason=policy_denied"),
        "{text}"
    );
}

#[tokio::test]
async fn bfd_watch_accepts_a_neighbor_with_or_without_a_type() {
    let server = test_support::spawn_mock_server(None).await;
    for kind in ["", "--type bfd_down"] {
        *server.state.watch_events_response.lock().await = vec![proto::BgpEvent {
            category: EventCategory::Bfd as i32,
            event_type: BgpEventType::BfdSessionDown as i32,
            peer_address: "192.0.2.1".into(),
            payload: Some(Payload::Bfd(proto::BfdSessionEvent {
                peer_address: "192.0.2.1".into(),
                ..Default::default()
            })),
            ..Default::default()
        }];
        let filters = format!("--category bfd --neighbor 192.0.2.1 {kind}");
        let out = watch(&server, &filters).await;
        assert!(out.status.success(), "{out:?}");
        let row: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(row["event_type"], "bfd_session_down");
        assert_eq!(row["peer_address"], "192.0.2.1");
        let req = server.state.last_watch_events.lock().await.take().unwrap();
        assert_eq!(req.categories, [EventCategory::Bfd as i32]);
        assert_eq!(req.neighbor_address, "192.0.2.1");
        if kind.is_empty() {
            assert!(req.event_types.is_empty());
        } else {
            assert_eq!(req.event_types, [BgpEventType::BfdSessionDown as i32]);
        }
    }
}

#[tokio::test]
async fn other_peer_scoped_categories_keep_the_neighbor_selector() {
    let server = test_support::spawn_mock_server(None).await;
    for category in ["session,dataplane", "evpn", "dataplane", "policy"] {
        let filters = format!("--category {category} --neighbor 192.0.2.1");
        let out = watch(&server, &filters).await;
        assert!(out.status.success(), "{out:?}");
        let req = server.state.last_watch_events.lock().await.take().unwrap();
        assert_eq!(req.neighbor_address, "192.0.2.1");
    }
}

#[tokio::test]
async fn non_route_prefix_filters_still_fail_before_subscription() {
    let server = test_support::spawn_mock_server(None).await;
    for filters in ["--category bfd", "--type policy_changed"] {
        let out = watch(&server, &format!("{filters} --prefix 203.0.113.0/24")).await;
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--prefix"));
        assert!(out.stdout.is_empty());
    }
    assert_eq!(server.state.watch_events_calls.load(Ordering::SeqCst), 0);
}

/// `jq` and line readers see no event, not an empty array among objects.
#[tokio::test]
async fn an_empty_history_prints_no_json_line() {
    let server = test_support::spawn_mock_server(None).await;
    for command in ["events", "events sessions", "events policy", "events evpn"] {
        let run = |json: bool| {
            tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
                .args(["--addr", &server.addr])
                .args(json.then_some("--json"))
                .args(command.split_whitespace())
                .env_remove("RUSTBGPD_TOKEN_FILE")
                .output()
        };
        let (json, human) = (run(true).await.unwrap(), run(false).await.unwrap());
        assert!(json.status.success() && human.status.success(), "{json:?}");
        assert!(json.stdout.is_empty(), "{command}: {json:?}");
        let human = String::from_utf8(human.stdout).unwrap();
        assert!(human.contains("events recorded"), "{command}: {human}");
    }
}

#[tokio::test]
async fn watching_requires_admission_but_not_a_first_event() {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};

    for json in [false, true] {
        let server = test_support::spawn_mock_server(None).await;
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command
            .args(["--addr", &server.addr, "events", "watch"])
            .args(json.then_some("--json"))
            .env_remove("RUSTBGPD_TOKEN_FILE")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        *server.state.watch_events_admission_error.lock().await =
            Some((tonic::Code::ResourceExhausted, "full".into()));
        let rejected = command.output().await.unwrap();
        assert!(!rejected.status.success());
        assert_eq!(server.state.watch_events_calls.load(Ordering::SeqCst), 1);
        assert!(!String::from_utf8_lossy(&rejected.stderr).contains("watching"));
        assert!(rejected.stdout.is_empty());

        *server.state.watch_events_admission_error.lock().await = None;
        let mut child = command.spawn().unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
        let line = tokio::time::timeout(std::time::Duration::from_secs(5), stderr.next_line())
            .await
            .expect("idle subscription must signal readiness")
            .unwrap();
        assert_eq!(line.as_deref(), Some("watching"));
        assert_eq!(server.state.watch_events_active.load(Ordering::SeqCst), 1);
        child.kill().await.unwrap();
        let output = child.wait_with_output().await.unwrap();
        assert!(output.stdout.is_empty());
        assert_eq!(stderr.next_line().await.unwrap(), None);
    }
}
