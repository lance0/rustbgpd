//! End-to-end CLI pagination contracts for `ListNeighbors`,
//! `ListDynamicNeighbors`, `ListPeerGroups`, `ListRejectedRoutes`, and
//! `ListPrePolicyRoutes`.
use rustbgpd_api::proto;
use std::process::Command;
use std::sync::atomic::Ordering;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

fn run(addr: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr])
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run rbgp")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_list_commands_page_until_done() {
    let server = test_support::spawn_mock_server(None).await;

    // 1. rbgp neighbor (5 neighbors across 3 pages of 2)
    *server.state.list_neighbors_page_size.lock().await = Some(2);
    *server.state.list_neighbors_response.lock().await = (1..=5_u8)
        .map(|i| proto::NeighborState {
            config: Some(proto::NeighborConfig {
                address: format!("198.51.100.{i}"),
                remote_asn: 65000 + u32::from(i),
                ..Default::default()
            }),
            state: proto::SessionState::Established as i32,
            ..Default::default()
        })
        .collect();
    let out = run(&server.addr, &["--json", "neighbor"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(server.state.list_neighbors_calls.load(Ordering::SeqCst), 3);
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let addrs: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["address"].as_str().unwrap())
        .collect();
    assert_eq!(
        addrs,
        vec![
            "198.51.100.1",
            "198.51.100.2",
            "198.51.100.3",
            "198.51.100.4",
            "198.51.100.5",
        ]
    );

    // 2. rbgp dynamic-neighbor (3 ranges across 2 pages of 2)
    *server.state.list_dynamic_neighbors_page_size.lock().await = Some(2);
    *server.state.list_dynamic_neighbors_response.lock().await = (1..=3_u8)
        .map(|i| proto::DynamicNeighborRange {
            prefix: format!("10.{i}.0.0/16"),
            peer_group: "edge".into(),
            remote_asn: 65000 + u32::from(i),
            description: String::new(),
        })
        .collect();
    let out = run(&server.addr, &["--json", "dynamic-neighbor", "list"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        server
            .state
            .list_dynamic_neighbors_calls
            .load(Ordering::SeqCst),
        2
    );
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let prefixes: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["prefix"].as_str().unwrap())
        .collect();
    assert_eq!(prefixes, vec!["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"]);

    // 3. rbgp peer-group (5 peer groups across 3 pages of 2)
    *server.state.list_peer_groups_page_size.lock().await = Some(2);
    *server.state.list_peer_groups_response.lock().await =
        ["alpha", "bravo", "charlie", "delta", "echo"]
            .into_iter()
            .map(|name| proto::NamedPeerGroup {
                name: name.into(),
                definition: Some(proto::PeerGroupDefinition::default()),
            })
            .collect();
    let out = run(&server.addr, &["--json", "peer-group", "list"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        server.state.list_peer_groups_calls.load(Ordering::SeqCst),
        3
    );
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["alpha", "bravo", "charlie", "delta", "echo"]);

    // 4. rbgp rib received <peer> --rejected (5 rejected routes across 3 pages of 2)
    *server.state.list_rejected_routes_page_size.lock().await = Some(2);
    *server.state.list_rejected_routes_response.lock().await = (1..=5_u8)
        .map(|i| proto::RejectedRoute {
            prefix: format!("203.0.113.{i}"),
            prefix_length: 32,
            path_id: 0,
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            reason: "policy_reject".into(),
            ..Default::default()
        })
        .collect();
    let out = run(
        &server.addr,
        &["--json", "rib", "received", "198.51.100.1", "--rejected"],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        server
            .state
            .list_rejected_route_calls
            .load(Ordering::SeqCst),
        3
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let rejected: Vec<&str> = body["rejected_routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["prefix"].as_str().unwrap())
        .collect();
    assert_eq!(
        rejected,
        vec![
            "203.0.113.1/32",
            "203.0.113.2/32",
            "203.0.113.3/32",
            "203.0.113.4/32",
            "203.0.113.5/32",
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_commands_identify_the_link_local_neighbor() {
    let server = test_support::spawn_mock_server(None).await;
    let state = &server.state;
    let source = "fe80::1%eth0";
    let target = "fe80::1%eth1";
    let route = proto::Route {
        peer_address: "fe80::1".into(),
        peer_interface: "eth0".into(),
        prefix: "203.0.113.0".into(),
        prefix_length: 24,
        ..Default::default()
    };
    *state.list_route_pages.lock().await = vec![
        proto::ListRoutesResponse {
            routes: vec![route.clone()],
            total_count: 1,
            ..Default::default()
        };
        3
    ];
    *state.explain_best_path_response.lock().await = Some(proto::ExplainBestPathResponse {
        best_route: Some(route.clone()),
        ..Default::default()
    });
    let page = |accepted, next: &str| proto::ListPrePolicyRoutesResponse {
        peer_address: route.peer_address.clone(),
        peer_interface: route.peer_interface.clone(),
        retention_enabled: true,
        session_established: true,
        routes: vec![proto::PrePolicyRoute {
            route: Some(route.clone()),
            accepted,
        }],
        next_page_token: next.into(),
        ..Default::default()
    };
    let mut second = page(false, "");
    // Older replies can carry the interface only on the page.
    second.routes[0]
        .route
        .as_mut()
        .unwrap()
        .peer_interface
        .clear();
    *state.pre_policy_pages.lock().await = vec![page(true, "more"), second];
    macro_rules! row {
        ($entry:ident) => {
            proto::$entry {
                peer_address: route.peer_address.clone(),
                peer_interface: route.peer_interface.clone(),
                ..Default::default()
            }
        };
    }
    state.vpn_table.lock().await.push(row!(VpnRouteEntry));
    state
        .labeled_table
        .lock()
        .await
        .push(row!(LabeledRouteEntry));
    state.rtc_table.lock().await.push(row!(RtcRouteEntry));
    state.evpn_table.lock().await.push(row!(EvpnRouteEntry));
    state
        .bgpls_pages
        .lock()
        .await
        .push(proto::ListBgpLsRibRoutesResponse {
            routes: vec![row!(BgpLsRouteEntry)],
            ..Default::default()
        });
    state
        .list_flowspec_response
        .lock()
        .await
        .routes
        .push(row!(FlowSpecRouteEntry));
    state.watch_events_clean_end.store(true, Ordering::SeqCst);
    state
        .watch_events_response
        .lock()
        .await
        .push(proto::BgpEvent {
            category: proto::EventCategory::Route as i32,
            event_type: proto::BgpEventType::RouteAdded as i32,
            peer_address: route.peer_address.clone(),
            payload: Some(proto::bgp_event::Payload::Route(row!(RouteEvent))),
            ..Default::default()
        });

    let cases: &[(&[&str], &[&str])] = &[
        (&["rib"], &["/0/peer_address"]),
        (&["rib", "received", source], &["/0/peer_address"]),
        (&["rib", "advertised", target], &["/0/peer_address"]),
        (&["rib", "vpn"], &["/0/peer_address"]),
        (&["rib", "labeled"], &["/0/peer_address"]),
        (&["rib", "rtc"], &["/0/peer_address"]),
        (&["rib", "bgpls"], &["/0/peer_address"]),
        (&["flowspec"], &["/0/peer_address"]),
        (&["evpn"], &["/0/peer_address"]),
        (&["watch"], &["/peer_address"]),
        (
            &[
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "advertised",
                source,
                "--explain",
            ],
            &["/peer_address"],
        ),
        (
            &["rib", "received", source, "--rejected"],
            &["/peer_address"],
        ),
        (
            &["rib", "--prefix", "203.0.113.0/24", "--explain"],
            &["/best_route/peer_address"],
        ),
        (
            &["rib", "received", source, "--pre-policy"],
            &[
                "/peer_address",
                "/routes/0/peer_address",
                "/routes/1/peer_address",
            ],
        ),
    ];
    for &(args, paths) in cases {
        let out = run(&server.addr, &[&["--json"], args].concat());
        assert!(out.status.success(), "{args:?}: {out:?}");
        let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        for path in paths {
            assert_eq!(
                body.pointer(path).and_then(serde_json::Value::as_str),
                Some(source),
                "{args:?}: {path} in {body}"
            );
        }
    }
    let requests = state.pre_policy_requests.lock().await;
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|req| req.peer_address == source));
}

/// `rib received --pre-policy` pages, says which routes import policy rejects,
/// and says why a family is incomplete and what completes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_pre_policy_routes_page_and_name_the_fix() {
    let page = |rows: &[(u8, bool)], next: &str| proto::ListPrePolicyRoutesResponse {
        peer_address: "198.51.100.1".into(),
        retention_enabled: true,
        session_established: true,
        families: vec![
            proto::PrePolicyFamily {
                afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
                complete: true,
                routes: 3,
                ceiling: 100,
                ..Default::default()
            },
            proto::PrePolicyFamily {
                afi_safi: proto::AddressFamily::Ipv6Unicast as i32,
                reason: "started_late".into(),
                action: "route_refresh".into(),
                detail: "retention started late; request a route refresh: COMMAND".into(),
                ceiling: 100,
                ..Default::default()
            },
        ],
        routes: rows
            .iter()
            .map(|(last, accepted)| proto::PrePolicyRoute {
                route: Some(proto::Route {
                    prefix: format!("203.0.113.{last}"),
                    prefix_length: 32,
                    ..Default::default()
                }),
                accepted: *accepted,
            })
            .collect(),
        next_page_token: next.into(),
        ..Default::default()
    };
    let pages = || {
        vec![
            page(&[(1, true), (2, false)], "more"),
            page(&[(3, true)], ""),
        ]
    };
    let server = test_support::spawn_mock_server(None).await;
    let command = ["rib", "received", "198.51.100.1", "--pre-policy"];

    *server.state.pre_policy_pages.lock().await = pages();
    let out = run(&server.addr, &command);
    assert!(out.status.success(), "{out:?}");
    let tokens: Vec<String> = std::mem::take(&mut *server.state.pre_policy_requests.lock().await)
        .into_iter()
        .map(|request| request.page_token)
        .collect();
    assert_eq!(tokens, ["", "more"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.matches("Prefix").count(), 1, "{text}");
    let imports: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("203."))
        .map(|line| line.split_whitespace().nth(2).unwrap())
        .collect();
    assert_eq!(imports, ["accepted", "rejected", "accepted"]);
    assert!(
        text.contains("ipv4_unicast: complete, 3 routes received so far (no End-of-RIB yet)"),
        "{text}"
    );
    assert!(
        text.ends_with(
            "WARNING: ipv6_unicast: incomplete, 0 routes: retention started late; \
             request a route refresh: COMMAND\n"
        ),
        "{text}"
    );

    *server.state.pre_policy_pages.lock().await = pages();
    let out = run(
        &server.addr,
        &[&["--json"], &command[..], &["--limit", "2"]].concat(),
    );
    assert!(out.status.success(), "{out:?}");
    let requests = std::mem::take(&mut *server.state.pre_policy_requests.lock().await);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].page_size, 2);
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["truncated"], true);
    assert_eq!(body["routes"][1]["prefix"], "203.0.113.2/32");
    assert_eq!(body["routes"][1]["accepted"], false);
    assert_eq!(body["families"][1]["reason"], "started_late");
    assert_eq!(body["families"][1]["action"], "route_refresh");

    // Rows of a page read during a refresh stay in the listing after the
    // refresh ends, so the listing stays incomplete.
    let mut refreshing = pages();
    refreshing[0].families[0].complete = false;
    refreshing[0].families[0].reason = "refreshing".into();
    *server.state.pre_policy_pages.lock().await = refreshing;
    let out = run(&server.addr, &[&["--json"], &command[..]].concat());
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["truncated"], false);
    assert_eq!(body["families"][0]["complete"], false);
    assert_eq!(body["families"][0]["reason"], "refreshing");
    server.state.pre_policy_requests.lock().await.clear();

    // Off is said plainly, not shown as an empty table.
    *server.state.pre_policy_pages.lock().await = vec![proto::ListPrePolicyRoutesResponse {
        peer_address: "198.51.100.1".into(),
        ..Default::default()
    }];
    let out = run(&server.addr, &command);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        text,
        "Pre-policy routes are not kept for 198.51.100.1 (retain_pre_policy is off)\n"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_policy_failure_on_second_page_warns_only_for_streamed_rows() {
    let server = test_support::spawn_mock_server(None).await;
    for json in [true, false] {
        let mut command = vec!["rib", "received", "198.51.100.1", "--pre-policy"];
        if json {
            command.push("--json");
        }
        let first = proto::ListPrePolicyRoutesResponse {
            peer_address: "198.51.100.1".into(),
            retention_enabled: true,
            session_established: true,
            routes: vec![proto::PrePolicyRoute {
                route: Some(proto::Route {
                    prefix: "203.0.113.1".into(),
                    prefix_length: 32,
                    ..Default::default()
                }),
                accepted: true,
            }],
            next_page_token: "more".into(),
            ..Default::default()
        };
        server.state.pre_policy_requests.lock().await.clear();
        *server.state.pre_policy_pages.lock().await = vec![first.clone(), first];
        let out = run(&server.addr, &command);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("repeated page token"),
            "{out:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        if json {
            assert!(out.stdout.is_empty(), "{out:?}");
            assert!(!stderr.contains("pre-policy listing is incomplete"));
        } else {
            assert!(String::from_utf8_lossy(&out.stdout).contains("203.0.113.1/32"));
            assert_eq!(
                stderr.matches("pre-policy listing is incomplete").count(),
                1,
                "{out:?}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_rejected_routes_pages_35k_rows_past_4mib_message_cap() {
    use prost::Message;

    const ROWS: usize = 35_000;
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_rejected_routes_page_size.lock().await = Some(1000);
    let routes: Vec<proto::RejectedRoute> = (0..ROWS)
        .map(|i| {
            let b1 = u8::try_from((i >> 8) & 0xff).unwrap();
            let b2 = u8::try_from(i & 0xff).unwrap();
            proto::RejectedRoute {
                prefix: format!("10.{b1}.{b2}.0"),
                prefix_length: 24,
                path_id: 0,
                afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
                reason: "policy_reject".into(),
                reason_detail: "ixp-member-import:deny-bogons-and-unregistered-prefixes".into(),
                next_hop: "198.51.100.1".into(),
                as_path: "65001 65002 65003 65004 65005".into(),
                communities: vec![0x0001_0001, 0x0001_0002, 0x0001_0003],
                large_communities: vec!["65001:100:200".into(), "65001:100:201".into()],
                rpki_validation: "invalid".into(),
                aspa_validation: "unknown".into(),
                rejected_at_unix_ns: 1_700_000_000_000_000_000,
                ..Default::default()
            }
        })
        .collect();
    let encoded_unpaged = proto::ListRejectedRoutesResponse {
        peer_address: "198.51.100.1".into(),
        retention_enabled: true,
        capacity: u32::try_from(ROWS).unwrap(),
        routes: routes.clone(),
        ..Default::default()
    }
    .encoded_len();
    assert!(
        encoded_unpaged > 5 * 1024 * 1024,
        "fixture must exceed tonic's 4 MiB default message limit (got {encoded_unpaged} bytes)"
    );
    *server.state.list_rejected_routes_response.lock().await = routes;

    let out = run(
        &server.addr,
        &["--json", "rib", "received", "198.51.100.1", "--rejected"],
    );
    assert!(
        out.status.success(),
        "paged rejected-route listing must succeed past 4 MiB: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        server
            .state
            .list_rejected_route_calls
            .load(Ordering::SeqCst),
        35
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["rejected_routes"].as_array().unwrap().len(), ROWS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_rejected_routes_refreshes_eviction_count_across_pages() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_rejected_routes_page_size.lock().await = Some(2);
    *server.state.list_rejected_routes_response.lock().await = (1..=4_u8)
        .map(|i| proto::RejectedRoute {
            prefix: format!("203.0.113.{i}"),
            prefix_length: 32,
            path_id: 0,
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            reason: "policy_reject".into(),
            ..Default::default()
        })
        .collect();

    // JSON path: page 1 reports 0 evictions, page 2 reports 1 eviction.
    *server.state.list_rejected_routes_evictions.lock().await =
        std::collections::VecDeque::from([Some(0), Some(1)]);
    let json_out = run(
        &server.addr,
        &["--json", "rib", "received", "198.51.100.1", "--rejected"],
    );
    assert!(json_out.status.success(), "{json_out:?}");
    let body: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(body["evictions_since_reset"], 1);
    assert_eq!(body["rejected_routes"].as_array().unwrap().len(), 4);

    // Text path: page 1 reports 0 evictions, page 2 reports 1 eviction —
    // the completeness warning must still appear.
    *server.state.list_rejected_routes_evictions.lock().await =
        std::collections::VecDeque::from([Some(0), Some(1)]);
    let text_out = run(
        &server.addr,
        &["rib", "received", "198.51.100.1", "--rejected"],
    );
    assert!(text_out.status.success(), "{text_out:?}");
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        stdout.contains("WARNING: 1 older rejected route(s) were evicted"),
        "expected completeness warning when later page reports evictions, got:\n{stdout}"
    );
}
