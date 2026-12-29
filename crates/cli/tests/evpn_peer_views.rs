//! Peer EVPN command output and exit-code contracts over the existing mock server.

use std::process::Command;

use rustbgpd_api::proto;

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
async fn peer_evpn_output_and_rpc_errors() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_peer_evpn_response.lock().await = proto::ListPeerEvpnRoutesResponse {
        routes: vec![proto::EvpnRouteEntry {
            route_type: 3,
            rd: "65000:100".into(),
            next_hop: "192.0.2.1".into(),
            peer_address: "192.0.2.1".into(),
            communities: vec![(65000 << 16) | 100, rustbgpd_wire::COMMUNITY_NO_EXPORT],
            extended_communities: vec![0x0002_fde8_0000_0064, u64::MAX],
            ..Default::default()
        }],
        next_page_token: "opaque-next-page".into(),
        total_count: 2,
        page_version: Some(proto::RoutePageVersion {
            epoch: 1,
            generation: 2,
        }),
    };
    let output = run(
        &server.addr,
        &["evpn", "advertised", "192.0.2.2", "--limit", "1"],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        concat!(
            "Committed EVPN routes advertised to 192.0.2.2\n",
            "[imet] rd=65000:100 via 192.0.2.1 from 192.0.2.1\n",
            "Total matching rows: 2\n",
            "Next page token: opaque-next-page\n",
        )
    );
    // When any EVPN route is GR-stale or LLGR-stale, prepend the aligned S/L
    // marker column and emit conditional JSON keys.
    *server.state.list_peer_evpn_response.lock().await = proto::ListPeerEvpnRoutesResponse {
        routes: vec![
            proto::EvpnRouteEntry {
                route_type: 2,
                rd: "65000:100".into(),
                mac: "02:00:00:00:00:01".into(),
                next_hop: "192.0.2.1".into(),
                peer_address: "192.0.2.1".into(),
                ..Default::default()
            },
            proto::EvpnRouteEntry {
                route_type: 2,
                rd: "65000:100".into(),
                mac: "02:00:00:00:00:02".into(),
                next_hop: "192.0.2.1".into(),
                peer_address: "192.0.2.1".into(),
                stale: true,
                ..Default::default()
            },
            proto::EvpnRouteEntry {
                route_type: 2,
                rd: "65000:100".into(),
                mac: "02:00:00:00:00:03".into(),
                next_hop: "192.0.2.1".into(),
                peer_address: "192.0.2.1".into(),
                llgr_stale: true,
                ..Default::default()
            },
        ],
        total_count: 3,
        ..Default::default()
    };
    let output = run(&server.addr, &["evpn", "received", "192.0.2.1"]);
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(
            "  [mac-ip] rd=65000:100 mac=02:00:00:00:00:01 via 192.0.2.1 from 192.0.2.1\n"
        ) && text.contains(
            "S [mac-ip] rd=65000:100 mac=02:00:00:00:00:02 via 192.0.2.1 from 192.0.2.1\n"
        ) && text.contains(
            "L [mac-ip] rd=65000:100 mac=02:00:00:00:00:03 via 192.0.2.1 from 192.0.2.1\n"
        ),
        "{text}"
    );
    let output = run(&server.addr, &["--json", "evpn", "received", "192.0.2.1"]);
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(value["routes"][0].get("stale").is_none());
    assert!(value["routes"][0].get("llgr_stale").is_none());
    assert_eq!(value["routes"][1]["stale"], true);
    assert!(value["routes"][1].get("llgr_stale").is_none());
    assert!(value["routes"][2].get("stale").is_none());
    assert_eq!(value["routes"][2]["llgr_stale"], true);

    *server.state.list_peer_evpn_response.lock().await = proto::ListPeerEvpnRoutesResponse {
        routes: vec![proto::EvpnRouteEntry {
            route_type: 3,
            rd: "65000:100".into(),
            next_hop: "192.0.2.1".into(),
            peer_address: "192.0.2.1".into(),
            communities: vec![(65000 << 16) | 100, rustbgpd_wire::COMMUNITY_NO_EXPORT],
            extended_communities: vec![0x0002_fde8_0000_0064, u64::MAX],
            ..Default::default()
        }],
        next_page_token: "opaque-next-page".into(),
        total_count: 2,
        page_version: Some(proto::RoutePageVersion {
            epoch: 7_854_820_900_572_690_473,
            generation: 2,
        }),
    };
    server.state.list_peer_evpn_response.lock().await.routes[0].peer_address = "fe80::2".into();
    for (view, neighbor, source) in [
        ("received", "fe80::2%eth0", "fe80::2%eth0"),
        ("advertised", "192.0.2.2", "fe80::2"),
    ] {
        let output = run(&server.addr, &["--json", "evpn", view, neighbor]);
        assert!(output.status.success(), "{output:?}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["view"], view);
        assert_eq!(value["neighbor"], neighbor);
        assert_eq!(value["routes"][0]["peer_address"], source);
        assert_eq!(
            value["routes"][0]["communities"],
            serde_json::json!(["65000:100", "NO_EXPORT"])
        );
        assert_eq!(
            value["routes"][0]["extended_communities"],
            serde_json::json!(["RT:65000:100", "0xffffffffffffffff"])
        );
        assert_eq!(value["total_count"], 2);
        assert_eq!(value["next_page_token"], "opaque-next-page");
        assert_eq!(value["page_version"]["epoch"], "7854820900572690473");
        let wrapped = run(
            &server.addr,
            &["-j", "--json-version", "1", "evpn", view, neighbor],
        );
        let doc: serde_json::Value = serde_json::from_slice(&wrapped.stdout).unwrap();
        assert_eq!(doc["data"]["page_version"], value["page_version"]);
        assert_eq!(value["page_version"]["generation"], 2);
    }
    assert_eq!(
        server
            .state
            .last_list_received_evpn
            .lock()
            .await
            .as_ref()
            .unwrap()
            .neighbor_address,
        "fe80::2%eth0"
    );
    for (code, prefix) in [
        (tonic::Code::Unimplemented, "not supported by this daemon"),
        (tonic::Code::Aborted, "aborted"),
        (tonic::Code::InvalidArgument, "invalid argument"),
    ] {
        *server.state.list_peer_evpn_error.lock().await = Some((code, "restart query".into()));
        let output = run(&server.addr, &["evpn", "advertised", "192.0.2.2"]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains(prefix));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_evpn_route_types_forward_filters_and_render_page() {
    let server = test_support::spawn_mock_server(None).await;
    for view in ["received", "advertised"] {
        for route_type in 1..=5 {
            *server.state.list_peer_evpn_response.lock().await =
                proto::ListPeerEvpnRoutesResponse {
                    routes: vec![proto::EvpnRouteEntry {
                        route_type,
                        rd: "65000:100".into(),
                        next_hop: "192.0.2.1".into(),
                        peer_address: "192.0.2.1".into(),
                        ..Default::default()
                    }],
                    total_count: 1,
                    page_version: Some(proto::RoutePageVersion {
                        epoch: u64::MAX,
                        generation: 3,
                    }),
                    ..Default::default()
                };
            let route_type_arg = route_type.to_string();
            let output = run(
                &server.addr,
                &[
                    "--json",
                    "evpn",
                    view,
                    "192.0.2.2",
                    "--route-type",
                    &route_type_arg,
                ],
            );
            assert!(output.status.success(), "{view} {route_type}: {output:?}");
            let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(value["view"], view);
            assert_eq!(value["neighbor"], "192.0.2.2");
            assert_eq!(value["total_count"], 1);
            assert_eq!(value["next_page_token"], "");
            assert_eq!(
                value["page_version"],
                serde_json::json!({"epoch": "18446744073709551615", "generation": 3})
            );
            assert_eq!(value["routes"].as_array().unwrap().len(), 1);
            assert_eq!(
                value["routes"][0]["route_type"],
                serde_json::json!(route_type)
            );
            assert_ne!(value["routes"][0]["route_type_name"], "unknown");
            let request = if view == "received" {
                server.state.last_list_received_evpn.lock().await.clone()
            } else {
                server.state.last_list_advertised_evpn.lock().await.clone()
            }
            .unwrap();
            assert_eq!(request.neighbor_address, "192.0.2.2");
            assert_eq!(request.route_type_filter, route_type);
        }
    }
}

#[test]
fn invalid_peer_view_arguments_fail_before_connecting() {
    for args in [
        vec!["evpn", "received", "invalid"],
        vec!["evpn", "received", "192.0.2.1", "--rd", "invalid"],
        vec!["evpn", "--neighbor", "192.0.2.1", "advertised", "192.0.2.2"],
        vec!["evpn", "advertised", "192.0.2.1", "--limit", "1001"],
    ] {
        let output = run("http://127.0.0.1:1", &args);
        let expected = if args.contains(&"--limit") { 64 } else { 1 };
        assert_eq!(output.status.code(), Some(expected), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty());
        assert!(
            !String::from_utf8(output.stderr)
                .unwrap()
                .contains("cannot reach rustbgpd")
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn srv6_prefix_sid_survives_vpn_and_evpn_rpc_output() {
    let server = test_support::spawn_mock_server(None).await;
    let mut view = test_support::mock_prefix_sid();
    view.services[0].sids[0].reconstructed_sid = Some("fc00:0:1:0:1::".into());
    *server.state.vpn_table.lock().await = vec![proto::VpnRouteEntry {
        prefix_sid: Some(Box::new(view.clone())),
        ..Default::default()
    }];
    *server.state.list_peer_evpn_response.lock().await = proto::ListPeerEvpnRoutesResponse {
        routes: vec![proto::EvpnRouteEntry {
            prefix_sid: Some(Box::new(view)),
            ..Default::default()
        }],
        ..Default::default()
    };
    for args in [
        vec!["rib", "vpn"],
        vec!["evpn", "received", "192.0.2.1"],
        vec!["evpn", "advertised", "192.0.2.1"],
    ] {
        let mut json_args = vec!["--json"];
        json_args.extend(&args);
        let output = run(&server.addr, &json_args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let row = if value.is_array() {
            &value[0]
        } else {
            &value["routes"][0]
        };
        assert_eq!(row["prefix_sid"]["raw_value"], "deadbeef");
        assert_eq!(
            row["prefix_sid"]["services"][0]["sids"][0]["sid_value"],
            "fc00:0:1::"
        );
        assert_eq!(
            row["prefix_sid"]["services"][0]["sids"][0]["reconstructed_sid"],
            "fc00:0:1:0:1::"
        );
        assert_eq!(
            row["prefix_sid"]["services"][0]["sids"][0]["endpoint_behavior"],
            65535
        );
        let output = run(&server.addr, &args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            text.contains("sid-value=fc00:0:1:: behavior=65535"),
            "{text}"
        );
        assert!(text.contains("structure=40/24/16/0/16/64"), "{text}");
        assert!(text.contains("reconstructed-sid=fc00:0:1:0:1::"), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_advertised_keeps_source_peer_bare_while_received_restores_scope() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_peer_evpn_response.lock().await = proto::ListPeerEvpnRoutesResponse {
        routes: vec![proto::EvpnRouteEntry {
            route_type: 3,
            rd: "65000:100".into(),
            next_hop: "fe80::1".into(),
            peer_address: "fe80::1".into(),
            ..Default::default()
        }],
        total_count: 1,
        ..Default::default()
    };

    // Advertised view: header/JSON neighbor shows the queried destination peer
    // with its interface, while the route's source peer_address stays bare.
    let adv_json = run(
        &server.addr,
        &["--json", "evpn", "advertised", "fe80::1%eth0"],
    );
    assert!(adv_json.status.success(), "{adv_json:?}");
    let adv_value: serde_json::Value = serde_json::from_slice(&adv_json.stdout).unwrap();
    assert_eq!(adv_value["view"], "advertised");
    assert_eq!(adv_value["neighbor"], "fe80::1%eth0");
    assert_eq!(adv_value["routes"][0]["peer_address"], "fe80::1");

    let adv_human = run(&server.addr, &["evpn", "advertised", "fe80::1%eth0"]);
    assert!(adv_human.status.success(), "{adv_human:?}");
    let adv_text = String::from_utf8(adv_human.stdout).unwrap();
    assert!(
        adv_text.contains("Committed EVPN routes advertised to fe80::1%eth0"),
        "{adv_text}"
    );
    let adv_row = adv_text
        .lines()
        .find(|line| line.contains("65000:100"))
        .unwrap_or_else(|| panic!("{adv_text}"));
    assert!(
        adv_row.contains("fe80::1") && !adv_row.contains("fe80::1%eth0"),
        "advertised row stamped destination scope onto source peer: {adv_row}"
    );

    // Control: received view restores the queried peer's interface onto rows.
    let recv_json = run(
        &server.addr,
        &["--json", "evpn", "received", "fe80::1%eth0"],
    );
    assert!(recv_json.status.success(), "{recv_json:?}");
    let recv_value: serde_json::Value = serde_json::from_slice(&recv_json.stdout).unwrap();
    assert_eq!(recv_value["view"], "received");
    assert_eq!(recv_value["neighbor"], "fe80::1%eth0");
    assert_eq!(recv_value["routes"][0]["peer_address"], "fe80::1%eth0");

    let recv_human = run(&server.addr, &["evpn", "received", "fe80::1%eth0"]);
    assert!(recv_human.status.success(), "{recv_human:?}");
    let recv_text = String::from_utf8(recv_human.stdout).unwrap();
    let recv_row = recv_text
        .lines()
        .find(|line| line.contains("65000:100"))
        .unwrap_or_else(|| panic!("{recv_text}"));
    assert!(
        recv_row.contains("fe80::1%eth0"),
        "received control should keep scoped address: {recv_row}"
    );
}

/// Two neighbors on one link-local address: every EVPN view names each row's
/// own source, and explain names its source and destination neighbors.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evpn_views_name_the_interface_of_each_neighbor() {
    let server = test_support::spawn_mock_server(None).await;
    let route = |address: &str, interface: &str| proto::EvpnRouteEntry {
        route_type: 3,
        rd: "65000:100".into(),
        next_hop: "192.0.2.10".into(),
        peer_address: address.into(),
        peer_interface: interface.into(),
        ..Default::default()
    };
    let routes = vec![
        route("fe80::1", "eth0"),
        route("fe80::1", "eth1"),
        route("192.0.2.1", ""),
    ];
    let sources = ["fe80::1%eth0", "fe80::1%eth1", "192.0.2.1"];
    *server.state.list_evpn_page_response.lock().await = proto::ListBestEvpnRoutesResponse {
        routes: routes.clone(),
        ..Default::default()
    };
    *server.state.list_peer_evpn_response.lock().await = proto::ListPeerEvpnRoutesResponse {
        routes,
        ..Default::default()
    };
    for args in [
        vec!["evpn"],
        vec!["evpn", "best"],
        vec!["evpn", "advertised", "fe80::1%eth9"],
        vec!["evpn", "received", "fe80::1%eth9"],
    ] {
        let output = run(&server.addr, &[&["--json"], &args[..]].concat());
        assert!(output.status.success(), "{args:?}: {output:?}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = if value.is_array() {
            &value
        } else {
            &value["routes"]
        };
        let seen: Vec<_> = rows.as_array().unwrap().iter().collect();
        assert_eq!(seen.len(), sources.len(), "{args:?}: {value}");
        for (row, source) in seen.into_iter().zip(sources) {
            assert_eq!(row["peer_address"], source, "{args:?}");
        }
        let output = run(&server.addr, &args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        for source in sources {
            assert!(
                text.lines()
                    .any(|line| line.ends_with(&format!(" from {source}"))),
                "{args:?} {source}: {text}"
            );
        }
    }

    *server.state.explain_evpn_response.lock().await = proto::ExplainEvpnRouteResponse {
        received_from: "fe80::1".into(),
        received_from_interface: "eth1".into(),
        received: Some(route("fe80::1", "eth1")),
        best: Some(route("fe80::1", "eth0")),
        selection_best: Some(route("fe80::1", "eth0")),
        compared: Some(route("fe80::1", "eth1")),
        export: Some(proto::ExplainEvpnExport {
            peer_address: "fe80::1".into(),
            peer_interface: "eth2".into(),
            staged: Some(route("fe80::1", "eth0")),
            advertised: Some(route("fe80::1", "eth1")),
            ..Default::default()
        }),
        srv6_argument: Some(proto::ExplainSrv6Argument {
            scope: "received".into(),
            scope_peer: "fe80::1".into(),
            scope_peer_interface: "eth1".into(),
            companion: Some(route("fe80::1", "eth1")),
            ..Default::default()
        }),
        ..Default::default()
    };
    // Unscoped request values: the interfaces come from the reply alone.
    let args = [
        "evpn",
        "explain",
        "imet",
        "--rd",
        "65000:100",
        "--originator-ip",
        "192.0.2.3",
        "--received-from",
        "fe80::1",
    ];
    let output = run(&server.addr, &[&["--json"], &args[..]].concat());
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for (pointer, expected) in [
        ("/received_from", "fe80::1%eth1"),
        ("/received/peer_address", "fe80::1%eth1"),
        ("/best/peer_address", "fe80::1%eth0"),
        ("/selection_best/peer_address", "fe80::1%eth0"),
        ("/compared/peer_address", "fe80::1%eth1"),
        ("/export/peer_address", "fe80::1%eth2"),
        ("/export/staged/peer_address", "fe80::1%eth0"),
        ("/export/advertised/peer_address", "fe80::1%eth1"),
        ("/srv6_argument/scope_peer", "fe80::1%eth1"),
        ("/srv6_argument/companion/peer_address", "fe80::1%eth1"),
    ] {
        assert_eq!(value.pointer(pointer).unwrap(), expected, "{pointer}");
    }
    let output = run(&server.addr, &args);
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "Retained accepted source fe80::1%eth1",
        "Current export to fe80::1%eth2",
        "peer=fe80::1%eth1",
    ] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
}
