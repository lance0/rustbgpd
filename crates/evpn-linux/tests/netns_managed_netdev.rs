//! Privileged netns proof for ADR-0091 managed netdev lifecycle.
//!
//! Proves the real Linux netlink path for the bridge and fixed-VNI VXLAN
//! class slices:
//!
//! - create a bridge with the configured `vlan_filtering` value;
//! - stamp it with the durable `IFLA_ALT_IFNAME` ownership marker;
//! - treat a second create as restart adoption/idempotent success;
//! - reap the exact owned bridge on config removal;
//! - preserve a same-name unstamped foreign bridge.
//! - create a fixed-VNI VXLAN attached to an existing bridge;
//! - stamp/adopt/reap the exact owned VXLAN;
//! - preserve a same-name unstamped foreign VXLAN;
//! - create a VRF and L3VXLAN pair with the configured protected
//!   attributes;
//! - stamp/adopt/reap the exact owned VRF/L3VXLAN pair; and
//! - prove the managed pair can satisfy IP-VRF readiness.

#![cfg(target_os = "linux")]

use std::process::Command;

use rustbgpd_evpn::ip_vrf::IpVrfStatus;
use rustbgpd_evpn::{
    BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, IpVrf, IpVrfId, IpVrfTable,
    MacAddress, ManagedL3VxlanNetdevSpec, ManagedSvdVxlanBinding, ManagedSvdVxlanNetdevSpec,
    ManagedVlanUpperNetdevSpec, ManagedVrfNetdevSpec, ManagedVxlanNetdevSpec, RouteDistinguisher,
    RouteTarget,
};
use rustbgpd_evpn_linux::{Dataplane, DataplaneOp, FailureClass, InstanceProbe, LinuxDataplane};

fn netns_gate() -> bool {
    std::env::var("EVPN_LINUX_NETNS").as_deref() == Ok("1")
}

#[tokio::test]
async fn managed_vxlan_create_adopt_and_reap_round_trip() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("managed-vxlan") {
        managed_vxlan_create_adopt_and_reap_round_trip_inner().await;
        return;
    }

    let ns = NetnsFixture::create("managed-vxlan");
    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "managed_vxlan_create_adopt_and_reap_round_trip";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "managed-vxlan")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn managed_vxlan_create_adopt_and_reap_round_trip_inner() {
    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "br100",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    );

    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let create = DataplaneOp::CreateManagedVxlan {
        name: "vxmgd100".to_string(),
        spec: ManagedVxlanNetdevSpec {
            vni: 100,
            local_ip: "10.0.0.1".parse().unwrap(),
            dstport: 4789,
            bridge: "br100".to_string(),
        },
        ownership_stamp: "rustbgpd:vxlan:leaf-1:vxmgd100".to_string(),
    };
    dp.apply(&create).await.expect("create managed VXLAN");

    let first = dp.dump_snapshot().await.expect("dump after create");
    let link = first.vxlans.get("vxmgd100").expect("managed VXLAN exists");
    assert_eq!(link.vni, Some(100));
    assert_eq!(link.local_ip, Some("10.0.0.1".parse().unwrap()));
    assert_eq!(link.dstport, Some(4789));
    assert_eq!(link.learning_disabled, Some(true));
    assert!(!link.collect_metadata);
    assert!(!link.vnifilter);
    assert_eq!(link.bridge.as_deref(), Some("br100"));
    assert_eq!(link.altnames, vec!["rustbgpd:vxlan:leaf-1:vxmgd100"]);
    assert!(link.up, "managed VXLAN must be created up");
    let ifindex = link.ifindex;

    let mut restarted = LinuxDataplane::connect()
        .await
        .expect("fresh netlink connect inside netns");
    restarted
        .apply(&create)
        .await
        .expect("adopt existing managed VXLAN");
    let adopted = restarted.dump_snapshot().await.expect("dump after adopt");
    let link = adopted
        .vxlans
        .get("vxmgd100")
        .expect("managed VXLAN adopted");
    assert_eq!(link.ifindex, ifindex);
    assert_eq!(link.altnames, vec!["rustbgpd:vxlan:leaf-1:vxmgd100"]);

    restarted
        .apply(&DataplaneOp::RemoveManagedVxlan {
            name: "vxmgd100".to_string(),
            ownership_stamp: "rustbgpd:vxlan:leaf-1:vxmgd100".to_string(),
        })
        .await
        .expect("remove managed VXLAN");
    let removed = restarted.dump_snapshot().await.expect("dump after remove");
    assert!(!removed.vxlans.contains_key("vxmgd100"));

    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "vxforeign",
            "type",
            "vxlan",
            "id",
            "200",
            "local",
            "10.0.0.1",
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run(
        "ip",
        &["link", "set", "dev", "vxforeign", "master", "br100"],
    );
    let err = restarted
        .apply(&DataplaneOp::CreateManagedVxlan {
            name: "vxforeign".to_string(),
            spec: ManagedVxlanNetdevSpec {
                vni: 200,
                local_ip: "10.0.0.1".parse().unwrap(),
                dstport: 4789,
                bridge: "br100".to_string(),
            },
            ownership_stamp: "rustbgpd:vxlan:leaf-1:vxforeign".to_string(),
        })
        .await
        .expect_err("unstamped same-name VXLAN is foreign");
    assert_eq!(err.class(), FailureClass::Permanent);
    assert!(
        err.to_string().contains("ownership stamp"),
        "unexpected error: {err}"
    );
    let preserved = restarted
        .dump_snapshot()
        .await
        .expect("dump after foreign preserve");
    let link = preserved
        .vxlans
        .get("vxforeign")
        .expect("foreign VXLAN preserved");
    assert!(link.altnames.is_empty());
}

#[tokio::test]
async fn managed_svd_vxlan_create_adopt_and_reap_round_trip() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("managed-svd-vxlan") {
        managed_svd_vxlan_create_adopt_and_reap_round_trip_inner().await;
        return;
    }

    let ns = NetnsFixture::create("managed-svd-vxlan");
    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "managed_svd_vxlan_create_adopt_and_reap_round_trip";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "managed-svd-vxlan")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn managed_svd_vxlan_create_adopt_and_reap_round_trip_inner() {
    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "brsvd",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    );

    let spec = ManagedSvdVxlanNetdevSpec {
        local_ip: Some("10.0.0.1".parse().unwrap()),
        dstport: 4789,
        bridge: "brsvd".to_string(),
        bindings: vec![
            ManagedSvdVxlanBinding {
                bridge_vlan: 10,
                vni: 100,
            },
            ManagedSvdVxlanBinding {
                bridge_vlan: 11,
                vni: 101,
            },
            ManagedSvdVxlanBinding {
                bridge_vlan: 12,
                vni: 102,
            },
            ManagedSvdVxlanBinding {
                bridge_vlan: 20,
                vni: 200,
            },
        ],
    };
    let create = DataplaneOp::CreateManagedSvdVxlan {
        name: "vxsvd".to_string(),
        spec,
        ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxsvd".to_string(),
    };

    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    dp.apply(&create).await.expect("create managed SVD VXLAN");

    let first = dp.dump_snapshot().await.expect("dump after create");
    let link = first.vxlans.get("vxsvd").expect("managed SVD exists");
    assert!(
        link.has_no_fixed_vni(),
        "unexpected fixed VNI: {:?}",
        link.vni
    );
    assert_eq!(link.local_ip, Some("10.0.0.1".parse().unwrap()));
    assert_eq!(link.dstport, Some(4789));
    assert_eq!(link.learning_disabled, Some(true));
    assert!(link.collect_metadata);
    assert!(link.vnifilter);
    assert_eq!(link.bridge.as_deref(), Some("brsvd"));
    assert_eq!(link.altnames, vec!["rustbgpd:svd-vxlan:leaf-1:vxsvd"]);
    let ifindex = link.ifindex;
    let bridge = first.links.get("brsvd").expect("bridge exists");
    assert!(bridge.vlans.iter().any(|row| row.vid == 10));
    assert!(bridge.vlans.iter().any(|row| row.vid == 20));
    let port = bridge
        .port_vlan_inventory
        .iter()
        .find(|row| row.ifindex == ifindex)
        .expect("SVD bridge-port VLAN inventory");
    assert!(port.vlans.iter().any(|row| row.vid == 10));
    assert!(port.vlans.iter().any(|row| row.vid == 20));
    assert!(
        port.vlan_tunnels
            .iter()
            .any(|row| row.vid == Some(10) && row.tunnel_id == Some(100))
    );
    assert!(
        port.vlan_tunnels
            .iter()
            .any(|row| row.vid == Some(20) && row.tunnel_id == Some(200))
    );

    assert!(
        port.vlan_tunnels
            .iter()
            .any(|row| row.vid == Some(10) && row.flags.range_begin)
    );
    assert!(
        port.vlan_tunnels
            .iter()
            .any(|row| row.vid == Some(12) && row.flags.range_end)
    );
    assert!(
        !port.vlan_tunnels.iter().any(|row| row.vid == Some(11)),
        "fixture must contain a compressed interior"
    );

    // LAN-2951: an operator `ip link set ... down` makes the SVD instance
    // NotReady, and the convergent Create the reconciler re-emits raises
    // the owned link back to Ready.
    run("ip", &["link", "set", "dev", "brsvd", "up"]);
    let vni = EvpnInstanceId::new(100).unwrap();
    let mut instances = EvpnInstanceTable::new();
    for (raw_vni, vid) in [(100, 10), (101, 11), (102, 12)] {
        instances
            .insert(
                instance(raw_vni, Some("brsvd"), "10.0.0.1")
                    .with_bridge_vlan(Some(BridgeVlan::new(vid).unwrap())),
            )
            .unwrap();
    }
    let probes = dp.probe(&instances).await.expect("probe");
    let test_mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x42]);
    for (raw_vni, vid) in [(100, 10), (101, 11), (102, 12)] {
        let id = EvpnInstanceId::new(raw_vni).unwrap();
        assert_eq!(
            probes.get(id),
            Some(&InstanceProbe::Ready),
            "VNI {raw_vni} readiness"
        );
        dp.apply(&DataplaneOp::AddRemoteFdb {
            vni: id,
            mac: test_mac,
            vlan: Some(vid),
            dst: "127.0.0.20".parse().unwrap(),
        })
        .await
        .expect("program FDB on compressed binding");
    }
    let programmed = dp
        .dump_snapshot()
        .await
        .expect("dump compressed-binding FDB");
    for (raw_vni, vid) in [(100, 10), (101, 11), (102, 12)] {
        let entry = programmed
            .find_fdb_in_vlan(EvpnInstanceId::new(raw_vni).unwrap(), test_mac, Some(vid))
            .expect("VNI-scoped row for each endpoint/interior binding");
        assert_eq!(entry.dst, Some("127.0.0.20".parse().unwrap()));
        assert!(entry.flags.extern_learn);
    }
    dp.apply(&DataplaneOp::RemoveRemoteFdb {
        vni: EvpnInstanceId::new(101).unwrap(),
        mac: test_mac,
        vlan: Some(11),
        dst: Some("127.0.0.20".parse().unwrap()),
        nh_id: None,
    })
    .await
    .expect("withdraw compressed interior binding FDB");
    let withdrawn = dp
        .dump_snapshot()
        .await
        .expect("dump after interior withdrawal");
    assert!(
        withdrawn
            .find_fdb_in_vlan(EvpnInstanceId::new(101).unwrap(), test_mac, Some(11))
            .is_none()
    );
    for (raw_vni, vid) in [(100, 10), (102, 12)] {
        assert!(
            withdrawn
                .find_fdb_in_vlan(EvpnInstanceId::new(raw_vni).unwrap(), test_mac, Some(vid))
                .is_some(),
            "endpoint FDB rows must survive interior withdrawal"
        );
    }
    run("ip", &["link", "set", "dev", "vxsvd", "down"]);
    let down = dp.probe(&instances).await.expect("probe");
    assert!(
        matches!(
            down.get(vni),
            Some(InstanceProbe::NotReady { reason }) if reason.contains("administratively down")
        ),
        "SVD down must make the instance NotReady: {:?}",
        down.get(vni)
    );

    let mut restarted = LinuxDataplane::connect()
        .await
        .expect("fresh netlink connect inside netns");
    restarted
        .apply(&create)
        .await
        .expect("adopt existing managed SVD VXLAN");
    assert_eq!(
        restarted.probe(&instances).await.expect("probe").get(vni),
        Some(&InstanceProbe::Ready),
        "adopt must raise the owned SVD VXLAN"
    );
    let adopted = restarted.dump_snapshot().await.expect("dump after adopt");
    let link = adopted.vxlans.get("vxsvd").expect("managed SVD adopted");
    assert_eq!(link.ifindex, ifindex);
    assert_eq!(link.altnames, vec!["rustbgpd:svd-vxlan:leaf-1:vxsvd"]);

    restarted
        .apply(&DataplaneOp::RemoveManagedSvdVxlan {
            name: "vxsvd".to_string(),
            ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxsvd".to_string(),
        })
        .await
        .expect("remove managed SVD VXLAN");
    let removed = restarted.dump_snapshot().await.expect("dump after remove");
    assert!(!removed.vxlans.contains_key("vxsvd"));

    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "vxforeign",
            "type",
            "vxlan",
            "external",
            "vnifilter",
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run(
        "ip",
        &["link", "set", "dev", "vxforeign", "master", "brsvd"],
    );
    let err = restarted
        .apply(&DataplaneOp::CreateManagedSvdVxlan {
            name: "vxforeign".to_string(),
            spec: ManagedSvdVxlanNetdevSpec {
                local_ip: None,
                dstport: 4789,
                bridge: "brsvd".to_string(),
                bindings: vec![ManagedSvdVxlanBinding {
                    bridge_vlan: 30,
                    vni: 300,
                }],
            },
            ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxforeign".to_string(),
        })
        .await
        .expect_err("unstamped same-name SVD VXLAN is foreign");
    assert_eq!(err.class(), FailureClass::Permanent);
    assert!(
        err.to_string().contains("ownership stamp"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn managed_svd_vxlan_restart_prunes_removed_binding() {
    managed_svd_binding_change(false).await;
}

#[tokio::test]
async fn managed_svd_vxlan_restart_rekeys_binding() {
    managed_svd_binding_change(true).await;
}

async fn managed_svd_binding_change(rekey: bool) {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    let test_name = if rekey {
        "managed_svd_vxlan_restart_rekeys_binding"
    } else {
        "managed_svd_vxlan_restart_prunes_removed_binding"
    };
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() != Ok(test_name) {
        let ns = NetnsFixture::create(test_name);
        let status = Command::new("ip")
            .args(["netns", "exec", &ns.name])
            .arg(std::env::current_exe().expect("self-exe"))
            .args(["--exact", "--nocapture", test_name])
            .env("RUSTBGPD_NETNS_INNER", test_name)
            .env("EVPN_LINUX_NETNS", "1")
            .status()
            .expect("spawn inner");
        assert!(status.success(), "inner test invocation failed");
        return;
    }
    run(
        "ip",
        &[
            "link",
            "add",
            "brsvd",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    );
    run("ip", &["link", "set", "brsvd", "up"]);
    let mut spec = ManagedSvdVxlanNetdevSpec {
        local_ip: Some("10.0.0.1".parse().unwrap()),
        dstport: 4789,
        bridge: "brsvd".to_string(),
        bindings: vec![
            ManagedSvdVxlanBinding {
                bridge_vlan: 10,
                vni: 100,
            },
            ManagedSvdVxlanBinding {
                bridge_vlan: 20,
                vni: 200,
            },
            ManagedSvdVxlanBinding {
                bridge_vlan: 21,
                vni: 201,
            },
            ManagedSvdVxlanBinding {
                bridge_vlan: 22,
                vni: 202,
            },
        ],
    };
    let create = |spec| DataplaneOp::CreateManagedSvdVxlan {
        name: "vxsvd".to_string(),
        spec,
        ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxsvd".to_string(),
    };
    let mut dp = LinuxDataplane::connect().await.expect("connect");
    dp.apply(&create(spec.clone()))
        .await
        .expect("initial create");
    // Unrelated bridge-self and foreign-port memberships must survive adoption.
    run(
        "bridge",
        &["vlan", "add", "dev", "brsvd", "vid", "30", "self"],
    );
    run("ip", &["link", "add", "foreign0", "type", "dummy"]);
    run("ip", &["link", "set", "foreign0", "master", "brsvd"]);
    run("bridge", &["vlan", "add", "dev", "foreign0", "vid", "40"]);
    run(
        "bridge",
        &["vlan", "add", "dev", "brsvd", "vid", "40", "self"],
    );
    // A stale binding that also has a foreign member does not own bridge-self.
    run("bridge", &["vlan", "add", "dev", "vxsvd", "vid", "40"]);
    run(
        "bridge",
        &[
            "vlan",
            "add",
            "dev",
            "vxsvd",
            "vid",
            "40",
            "tunnel_info",
            "id",
            "400",
        ],
    );
    drop(dp);
    if rekey {
        spec.bindings.truncate(2);
        spec.bindings[1].vni = 300;
    } else {
        spec.bindings.truncate(1);
    }
    let mut restarted = LinuxDataplane::connect().await.expect("restart connect");
    restarted
        .apply(&create(spec.clone()))
        .await
        .expect("convergent restart adoption");
    let snapshot = restarted.dump_snapshot().await.expect("snapshot");
    let bridge = snapshot.links.get("brsvd").expect("bridge");
    let ifindex = snapshot.vxlans["vxsvd"].ifindex;
    let port = bridge
        .port_vlan_inventory
        .iter()
        .find(|port| port.ifindex == ifindex)
        .expect("SVD port");
    let mut observed: Vec<_> = port
        .vlan_tunnels
        .iter()
        .map(|row| (row.vid.unwrap(), row.tunnel_id.unwrap()))
        .collect();
    observed.sort_unstable();
    let expected = if rekey {
        vec![(10, 100), (20, 300)]
    } else {
        vec![(10, 100)]
    };
    assert_eq!(observed, expected, "exact tunnel set after restart");
    let mut port_vids: Vec<_> = port.vlans.iter().map(|row| row.vid).collect();
    port_vids.sort_unstable();
    assert_eq!(
        port_vids,
        expected.iter().map(|(vid, _)| *vid).collect::<Vec<_>>()
    );
    assert_eq!(bridge.vlans.iter().any(|row| row.vid == 20), rekey);
    assert!(
        bridge.vlans.iter().any(|row| row.vid == 30),
        "untraced bridge VLAN preserved"
    );
    assert!(
        bridge.vlans.iter().any(|row| row.vid == 40),
        "shared bridge VLAN preserved"
    );
    let foreign = bridge
        .port_vlan_inventory
        .iter()
        .find(|port| port.name.as_deref() == Some("foreign0"))
        .expect("foreign port");
    assert!(
        foreign.vlans.iter().any(|row| row.vid == 40),
        "foreign port preserved"
    );
    let (vni, vid) = if rekey { (300, 20) } else { (100, 10) };
    let instances = one_instance_table(
        instance(vni, Some("brsvd"), "10.0.0.1")
            .with_bridge_vlan(Some(BridgeVlan::new(vid).unwrap())),
    );
    assert_eq!(
        restarted
            .probe(&instances)
            .await
            .expect("probe")
            .get(EvpnInstanceId::new(vni).unwrap()),
        Some(&InstanceProbe::Ready)
    );
    restarted
        .apply(&create(spec))
        .await
        .expect("idempotent adoption");
}

#[tokio::test]
async fn managed_bridge_and_vxlan_make_instance_ready_round_trip() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("managed-ready") {
        managed_bridge_and_vxlan_make_instance_ready_round_trip_inner().await;
        return;
    }

    let ns = NetnsFixture::create("managed-ready");
    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "managed_bridge_and_vxlan_make_instance_ready_round_trip";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "managed-ready")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn managed_bridge_and_vxlan_make_instance_ready_round_trip_inner() {
    let instances = one_instance_table(instance(100, Some("brready"), "10.0.0.1"));
    let vni = EvpnInstanceId::new(100).unwrap();
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");

    let before = dp.probe(&instances).await.expect("probe");
    assert!(
        matches!(
            before.get(vni),
            Some(InstanceProbe::NotReady { reason }) if reason.contains("bridge brready not found")
        ),
        "instance unexpectedly ready before managed links exist: {:?}",
        before.get(vni)
    );

    dp.apply(&DataplaneOp::CreateManagedBridge {
        name: "brready".to_string(),
        vlan_filtering: false,
        ownership_stamp: "rustbgpd:bridge:leaf-1:brready".to_string(),
    })
    .await
    .expect("create managed bridge");
    dp.apply(&DataplaneOp::CreateManagedVxlan {
        name: "vxready100".to_string(),
        spec: ManagedVxlanNetdevSpec {
            vni: 100,
            local_ip: "10.0.0.1".parse().unwrap(),
            dstport: 4789,
            bridge: "brready".to_string(),
        },
        ownership_stamp: "rustbgpd:vxlan:leaf-1:vxready100".to_string(),
    })
    .await
    .expect("create managed VXLAN");

    let snapshot = dp.dump_snapshot().await.expect("dump managed topology");
    let bridge = snapshot
        .links
        .get("brready")
        .expect("managed bridge exists");
    assert!(!bridge.vlan_filtering);
    assert_eq!(bridge.altnames, vec!["rustbgpd:bridge:leaf-1:brready"]);
    let vxlan = snapshot
        .vxlans
        .get("vxready100")
        .expect("managed VXLAN exists");
    assert_eq!(vxlan.vni, Some(100));
    assert_eq!(vxlan.local_ip, Some("10.0.0.1".parse().unwrap()));
    assert_eq!(vxlan.dstport, Some(4789));
    assert_eq!(vxlan.bridge.as_deref(), Some("brready"));
    assert_eq!(vxlan.learning_disabled, Some(true));
    assert!(!vxlan.collect_metadata);
    assert!(!vxlan.vnifilter);
    assert_eq!(vxlan.altnames, vec!["rustbgpd:vxlan:leaf-1:vxready100"]);
    // LAN-2894: a created VXLAN that stayed administratively down dropped
    // every frame while the probe below still reported Ready.
    assert!(bridge.up, "managed bridge must be created up");
    assert!(vxlan.up, "managed VXLAN must be created up");
    let busy = dp
        .apply(&DataplaneOp::RemoveManagedBridge {
            name: "brready".to_string(),
            ownership_stamp: "rustbgpd:bridge:leaf-1:brready".to_string(),
        })
        .await
        .expect_err("VXLAN must prevent bridge removal");
    assert!(busy.to_string().contains("vxready100"), "{busy}");

    let after = dp.probe(&instances).await.expect("probe");
    assert_eq!(after.get(vni), Some(&InstanceProbe::Ready));

    // An operator `ip link set ... down` makes the instance NotReady, and
    // the convergent Create the reconciler re-emits raises the owned link.
    for (link, create) in [
        (
            "vxready100",
            DataplaneOp::CreateManagedVxlan {
                name: "vxready100".to_string(),
                spec: ManagedVxlanNetdevSpec {
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    dstport: 4789,
                    bridge: "brready".to_string(),
                },
                ownership_stamp: "rustbgpd:vxlan:leaf-1:vxready100".to_string(),
            },
        ),
        (
            "brready",
            DataplaneOp::CreateManagedBridge {
                name: "brready".to_string(),
                vlan_filtering: false,
                ownership_stamp: "rustbgpd:bridge:leaf-1:brready".to_string(),
            },
        ),
    ] {
        run("ip", &["link", "set", "dev", link, "down"]);
        let down = dp.probe(&instances).await.expect("probe");
        assert!(
            matches!(
                down.get(vni),
                Some(InstanceProbe::NotReady { reason }) if reason.contains("administratively down")
            ),
            "{link} down must make the instance NotReady: {:?}",
            down.get(vni)
        );
        dp.apply(&create)
            .await
            .expect("adopt raises the owned link");
        let raised = dp.probe(&instances).await.expect("probe");
        assert_eq!(raised.get(vni), Some(&InstanceProbe::Ready), "{link}");
    }
}

#[tokio::test]
async fn managed_vlan_upper_create_adopt_and_reap_round_trip() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("managed-vlan-upper") {
        managed_vlan_upper_create_adopt_and_reap_round_trip_inner().await;
        return;
    }

    let ns = NetnsFixture::create("managed-vlan-upper");
    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "managed_vlan_upper_create_adopt_and_reap_round_trip";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "managed-vlan-upper")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn managed_vlan_upper_create_adopt_and_reap_round_trip_inner() {
    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "br100",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    );
    run("ip", &["link", "set", "dev", "br100", "up"]);

    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let create = DataplaneOp::CreateManagedVlanUpper {
        name: "br100.10".to_string(),
        spec: ManagedVlanUpperNetdevSpec {
            bridge: "br100".to_string(),
            vlan: 10,
        },
        ownership_stamp: "rustbgpd:vlan-upper:leaf-1:br100.10".to_string(),
    };
    dp.apply(&create).await.expect("create managed VLAN upper");

    let first = dp.dump_snapshot().await.expect("dump after create");
    let parent = first.links.get("br100").expect("parent bridge exists");
    let link = first
        .vlan_uppers
        .get("br100.10")
        .expect("managed VLAN upper exists");
    assert_eq!(link.vlan, Some(10));
    assert_eq!(link.bridge.as_deref(), Some("br100"));
    assert_eq!(link.lower_ifindex, Some(parent.ifindex));
    assert!(link.up);
    assert_eq!(link.altnames, vec!["rustbgpd:vlan-upper:leaf-1:br100.10"]);
    let ifindex = link.ifindex;

    let mut restarted = LinuxDataplane::connect()
        .await
        .expect("fresh netlink connect inside netns");
    restarted
        .apply(&create)
        .await
        .expect("adopt existing managed VLAN upper");
    let adopted = restarted.dump_snapshot().await.expect("dump after adopt");
    let link = adopted
        .vlan_uppers
        .get("br100.10")
        .expect("managed VLAN upper adopted");
    assert_eq!(link.ifindex, ifindex);
    assert_eq!(link.altnames, vec!["rustbgpd:vlan-upper:leaf-1:br100.10"]);

    restarted
        .apply(&DataplaneOp::RemoveManagedVlanUpper {
            name: "br100.10".to_string(),
            ownership_stamp: "rustbgpd:vlan-upper:leaf-1:br100.10".to_string(),
        })
        .await
        .expect("remove managed VLAN upper");
    let removed = restarted.dump_snapshot().await.expect("dump after remove");
    assert!(!removed.vlan_uppers.contains_key("br100.10"));

    run(
        "ip",
        &[
            "link", "add", "link", "br100", "name", "br100.20", "type", "vlan", "id", "20",
        ],
    );
    let err = restarted
        .apply(&DataplaneOp::CreateManagedVlanUpper {
            name: "br100.20".to_string(),
            spec: ManagedVlanUpperNetdevSpec {
                bridge: "br100".to_string(),
                vlan: 20,
            },
            ownership_stamp: "rustbgpd:vlan-upper:leaf-1:br100.20".to_string(),
        })
        .await
        .expect_err("unstamped same-name VLAN upper is foreign");
    assert_eq!(err.class(), FailureClass::Permanent);
    assert!(
        err.to_string().contains("ownership stamp"),
        "unexpected error: {err}"
    );
    let preserved = restarted
        .dump_snapshot()
        .await
        .expect("dump after foreign preserve");
    let link = preserved
        .vlan_uppers
        .get("br100.20")
        .expect("foreign VLAN upper preserved");
    assert!(link.altnames.is_empty());
}

#[tokio::test]
async fn managed_vrf_and_l3vxlan_make_ip_vrf_ready_round_trip() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("managed-ip-vrf-ready") {
        managed_vrf_and_l3vxlan_make_ip_vrf_ready_round_trip_inner().await;
        return;
    }

    let ns = NetnsFixture::create("managed-ip-vrf-ready");
    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "managed_vrf_and_l3vxlan_make_ip_vrf_ready_round_trip";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "managed-ip-vrf-ready")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn managed_vrf_and_l3vxlan_make_ip_vrf_ready_round_trip_inner() {
    let router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x50, 0x00]);
    let l3vni = IpVrfId::new(5000).unwrap();
    let ip_vrfs = one_ip_vrf_table(ip_vrf(
        "tenant-blue",
        l3vni,
        "10.0.0.1",
        router_mac,
        "vrf5000",
        "l3vxlan5000",
        50_000,
    ));
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");

    let before = dp
        .probe_ip_vrfs(&ip_vrfs)
        .await
        .expect("complete link inventory");
    assert!(
        matches!(
            before.get(&l3vni),
            Some(IpVrfStatus::NotReady { reasons }) if !reasons.is_empty()
        ),
        "IP-VRF unexpectedly ready before managed links exist: {:?}",
        before.get(&l3vni)
    );

    let create_vrf = DataplaneOp::CreateManagedVrf {
        name: "vrf5000".to_string(),
        spec: ManagedVrfNetdevSpec { table_id: 50_000 },
        ownership_stamp: "rustbgpd:vrf:leaf-1:vrf5000".to_string(),
    };
    let create_l3vxlan = DataplaneOp::CreateManagedL3Vxlan {
        name: "l3vxlan5000".to_string(),
        spec: ManagedL3VxlanNetdevSpec {
            vni: 5000,
            local_ip: "10.0.0.1".parse().unwrap(),
            dstport: 4789,
            vrf: "vrf5000".to_string(),
            router_mac,
        },
        ownership_stamp: "rustbgpd:l3vxlan:leaf-1:l3vxlan5000".to_string(),
    };

    dp.apply(&create_vrf).await.expect("create managed VRF");
    dp.apply(&create_l3vxlan)
        .await
        .expect("create managed L3VXLAN");

    let snapshot = dp.dump_snapshot().await.expect("dump managed L3 topology");
    let vrf = snapshot.vrfs.get("vrf5000").expect("managed VRF exists");
    assert_eq!(vrf.table_id, Some(50_000));
    assert!(vrf.up);
    assert_eq!(vrf.altnames, vec!["rustbgpd:vrf:leaf-1:vrf5000"]);
    let vrf_ifindex = vrf.ifindex;

    let l3vxlan = snapshot
        .vxlans
        .get("l3vxlan5000")
        .expect("managed L3VXLAN exists");
    assert_eq!(l3vxlan.vni, Some(5000));
    assert_eq!(l3vxlan.local_ip, Some("10.0.0.1".parse().unwrap()));
    assert_eq!(l3vxlan.dstport, Some(4789));
    assert_eq!(l3vxlan.learning_disabled, Some(true));
    assert!(!l3vxlan.collect_metadata);
    assert!(!l3vxlan.vnifilter);
    assert_eq!(l3vxlan.master.as_deref(), Some("vrf5000"));
    assert_eq!(l3vxlan.mac, Some(router_mac));
    assert!(l3vxlan.up);
    assert_eq!(
        l3vxlan.altnames,
        vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan5000"]
    );
    let l3vxlan_ifindex = l3vxlan.ifindex;

    let after = dp
        .probe_ip_vrfs(&ip_vrfs)
        .await
        .expect("complete link inventory");
    assert!(
        matches!(
            after.get(&l3vni),
            Some(IpVrfStatus::Ready {
                vrf_ifindex: observed_vrf,
                l3vxlan_ifindex: observed_l3vxlan,
                table_id: 50_000,
                local_vtep_ip: observed_vtep,
                router_mac: observed_mac,
            }) if *observed_vrf == vrf_ifindex
                && *observed_l3vxlan == l3vxlan_ifindex
                && *observed_vtep == "10.0.0.1".parse::<std::net::IpAddr>().unwrap()
                && *observed_mac == router_mac
        ),
        "IP-VRF did not become ready after managed links: {:?}",
        after.get(&l3vni)
    );

    let mut restarted = LinuxDataplane::connect()
        .await
        .expect("fresh netlink connect inside netns");
    restarted
        .apply(&create_vrf)
        .await
        .expect("adopt existing managed VRF");
    restarted
        .apply(&create_l3vxlan)
        .await
        .expect("adopt existing managed L3VXLAN");
    let adopted = restarted.dump_snapshot().await.expect("dump after adopt");
    assert_eq!(
        adopted.vrfs.get("vrf5000").map(|vrf| vrf.ifindex),
        Some(vrf_ifindex)
    );

    // LAN-2951: an operator `ip link set ... down` makes the IP-VRF
    // NotReady, and the convergent Create the reconciler re-emits raises
    // the owned link.
    for (link, create) in [("l3vxlan5000", &create_l3vxlan), ("vrf5000", &create_vrf)] {
        run("ip", &["link", "set", "dev", link, "down"]);
        let down = restarted
            .probe_ip_vrfs(&ip_vrfs)
            .await
            .expect("complete link inventory");
        assert!(
            matches!(down.get(&l3vni), Some(IpVrfStatus::NotReady { .. })),
            "{link} down must make the IP-VRF NotReady: {:?}",
            down.get(&l3vni)
        );
        restarted
            .apply(create)
            .await
            .expect("adopt raises the owned link");
        let raised = restarted
            .probe_ip_vrfs(&ip_vrfs)
            .await
            .expect("complete link inventory");
        assert!(
            matches!(raised.get(&l3vni), Some(IpVrfStatus::Ready { .. })),
            "{link} must be raised back to Ready: {:?}",
            raised.get(&l3vni)
        );
    }
    assert_eq!(
        adopted.vxlans.get("l3vxlan5000").map(|vxlan| vxlan.ifindex),
        Some(l3vxlan_ifindex)
    );

    let busy = restarted
        .apply(&DataplaneOp::RemoveManagedVrf {
            name: "vrf5000".to_string(),
            ownership_stamp: "rustbgpd:vrf:leaf-1:vrf5000".to_string(),
        })
        .await
        .expect_err("VRF remove must refuse while L3VXLAN is still enslaved");
    assert_eq!(busy.class(), FailureClass::Transient);

    restarted
        .apply(&DataplaneOp::RemoveManagedL3Vxlan {
            name: "l3vxlan5000".to_string(),
            ownership_stamp: "rustbgpd:l3vxlan:leaf-1:l3vxlan5000".to_string(),
        })
        .await
        .expect("remove managed L3VXLAN");
    restarted
        .apply(&DataplaneOp::RemoveManagedVrf {
            name: "vrf5000".to_string(),
            ownership_stamp: "rustbgpd:vrf:leaf-1:vrf5000".to_string(),
        })
        .await
        .expect("remove managed VRF after L3VXLAN");
    let removed = restarted.dump_snapshot().await.expect("dump after remove");
    assert!(!removed.vxlans.contains_key("l3vxlan5000"));
    assert!(!removed.vrfs.contains_key("vrf5000"));
}

fn run(cmd: &str, args: &[&str]) -> std::process::Output {
    let out = Command::new(cmd).args(args).output().expect("spawn");
    if !out.status.success() {
        panic!(
            "{cmd} {args:?} failed: status={} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    out
}

fn try_run(cmd: &str, args: &[&str]) {
    let _ = Command::new(cmd).args(args).output();
}

fn rd(asn: u16, val: u32) -> RouteDistinguisher {
    let mut bytes = [0u8; 8];
    bytes[0..2].copy_from_slice(&[0, 0]);
    bytes[2..4].copy_from_slice(&asn.to_be_bytes());
    bytes[4..8].copy_from_slice(&val.to_be_bytes());
    RouteDistinguisher::new(bytes)
}

fn instance(v: u32, bridge: Option<&str>, vtep: &str) -> EvpnInstance {
    EvpnInstance::new(
        EvpnInstanceId::new(v).unwrap(),
        rd(65001, v),
        vec![RouteTarget::TwoOctetAs {
            asn: 65001,
            value: v,
        }],
        vtep.parse().unwrap(),
        bridge.map(String::from),
        false,
    )
    .unwrap()
}

fn one_instance_table(inst: EvpnInstance) -> EvpnInstanceTable {
    let mut table = EvpnInstanceTable::new();
    table.insert(inst).unwrap();
    table
}

fn ip_vrf(
    name: &str,
    id: IpVrfId,
    local: &str,
    router_mac: MacAddress,
    vrf_device: &str,
    l3vxlan_device: &str,
    table_id: u32,
) -> IpVrf {
    IpVrf::new(
        name.to_string(),
        id,
        rd(65001, id.as_u32()),
        vec![RouteTarget::TwoOctetAs {
            asn: 65001,
            value: id.as_u32(),
        }],
        local.parse().unwrap(),
        router_mac,
        vrf_device.to_string(),
        l3vxlan_device.to_string(),
        table_id,
    )
    .unwrap()
}

fn one_ip_vrf_table(vrf: IpVrf) -> IpVrfTable {
    let mut table = IpVrfTable::new();
    table.insert(vrf).unwrap();
    table
}

struct NetnsFixture {
    name: String,
}

impl NetnsFixture {
    fn create(test_name: &str) -> Self {
        let name = format!("rustbgpd-test-{test_name}-{}", std::process::id());
        try_run("ip", &["netns", "delete", &name]);
        run("ip", &["netns", "add", &name]);
        run("ip", &["-n", &name, "link", "set", "lo", "up"]);
        Self { name }
    }
}

impl Drop for NetnsFixture {
    fn drop(&mut self) {
        try_run("ip", &["netns", "delete", &self.name]);
    }
}

#[tokio::test]
async fn managed_bridge_create_adopt_and_reap_round_trip() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("managed-bridge") {
        managed_bridge_create_adopt_and_reap_round_trip_inner().await;
        return;
    }

    let ns = NetnsFixture::create("managed-bridge");
    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "managed_bridge_create_adopt_and_reap_round_trip";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "managed-bridge")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn managed_bridge_create_adopt_and_reap_round_trip_inner() {
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let create = DataplaneOp::CreateManagedBridge {
        name: "brmgd".to_string(),
        vlan_filtering: true,
        ownership_stamp: "rustbgpd:bridge:leaf-1:brmgd".to_string(),
    };
    dp.apply(&create).await.expect("create managed bridge");

    let first = dp.dump_snapshot().await.expect("dump after create");
    let link = first.links.get("brmgd").expect("managed bridge exists");
    assert!(link.vlan_filtering);
    assert_eq!(link.altnames, vec!["rustbgpd:bridge:leaf-1:brmgd"]);
    let ifindex = link.ifindex;

    // Simulate a daemon restart: a fresh dataplane connection sees the
    // existing stamped bridge and the same create op must adopt it as
    // already converged, not add a duplicate stamp or replace the link.
    let mut restarted = LinuxDataplane::connect()
        .await
        .expect("fresh netlink connect inside netns");
    restarted
        .apply(&create)
        .await
        .expect("adopt existing managed bridge");
    let adopted = restarted.dump_snapshot().await.expect("dump after adopt");
    let link = adopted.links.get("brmgd").expect("managed bridge adopted");
    assert_eq!(link.ifindex, ifindex);
    assert_eq!(link.altnames, vec!["rustbgpd:bridge:leaf-1:brmgd"]);

    run(
        "ip",
        &[
            "link",
            "set",
            "dev",
            "brmgd",
            "type",
            "bridge",
            "vlan_filtering",
            "0",
        ],
    );
    let err = restarted
        .apply(&create)
        .await
        .expect_err("vlan_filtering drift is owned-unsafe");
    assert_eq!(err.class(), FailureClass::Permanent);
    assert!(
        err.to_string().contains("vlan_filtering"),
        "unexpected error: {err}"
    );

    // An operator can attach either kind of link after the last plan.
    let remove = DataplaneOp::RemoveManagedBridge {
        name: "brmgd".to_string(),
        ownership_stamp: "rustbgpd:bridge:leaf-1:brmgd".to_string(),
    };
    run("ip", &["link", "add", "ce0", "type", "dummy"]);
    run("ip", &["link", "set", "ce0", "master", "brmgd"]);
    let err = restarted
        .apply(&remove)
        .await
        .expect_err("CE port must prevent deletion");
    assert!(err.to_string().contains("ce0"), "{err}");
    let held = restarted.dump_snapshot().await.unwrap();
    assert_eq!(held.links["brmgd"].ifindex, ifindex);
    assert!(held.bridge_ports.contains_key("ce0"));
    run("ip", &["link", "set", "ce0", "nomaster"]);
    run(
        "ip",
        &[
            "link", "add", "link", "brmgd", "name", "svi10", "type", "vlan", "id", "10",
        ],
    );
    let err = restarted
        .apply(&remove)
        .await
        .expect_err("VLAN upper must prevent deletion");
    assert!(err.to_string().contains("svi10"), "{err}");
    let held = restarted.dump_snapshot().await.unwrap();
    assert_eq!(held.vlan_uppers["svi10"].lower_ifindex, Some(ifindex));
    run("ip", &["link", "del", "svi10"]);
    run(
        "ip",
        &[
            "link", "add", "link", "brmgd", "name", "mv0", "type", "macvlan",
        ],
    );
    let err = restarted
        .apply(&remove)
        .await
        .expect_err("macvlan must prevent deletion");
    assert!(err.to_string().contains("mv0"), "{err}");
    run("ip", &["link", "del", "mv0"]);
    restarted
        .apply(&remove)
        .await
        .expect("remove managed bridge");
    let removed = restarted.dump_snapshot().await.expect("dump after remove");
    assert!(!removed.links.contains_key("brmgd"));

    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "brforeign",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    );
    let err = restarted
        .apply(&DataplaneOp::CreateManagedBridge {
            name: "brforeign".to_string(),
            vlan_filtering: true,
            ownership_stamp: "rustbgpd:bridge:leaf-1:brforeign".to_string(),
        })
        .await
        .expect_err("unstamped same-name bridge is foreign");
    assert!(
        err.to_string().contains("ownership stamp"),
        "unexpected error: {err}"
    );
    let preserved = restarted
        .dump_snapshot()
        .await
        .expect("dump after foreign preserve");
    let link = preserved
        .links
        .get("brforeign")
        .expect("foreign bridge preserved");
    assert!(link.altnames.is_empty());

    run("ip", &["link", "add", "name", "brdummy", "type", "dummy"]);
    let child = DataplaneOp::CreateManagedVxlan {
        name: "vxblocked".into(),
        spec: ManagedVxlanNetdevSpec {
            bridge: "brdummy".into(),
            local_ip: "10.0.0.1".parse().unwrap(),
            dstport: 4789,
            vni: 100,
        },
        ownership_stamp: "rustbgpd:vxlan:leaf-1:vxblocked".into(),
    };
    // A collision arriving between plan and apply needs another snapshot
    // before the actor can suppress a specific parent identity.
    assert_eq!(
        restarted.apply(&child).await.unwrap_err().class(),
        FailureClass::Transient
    );
    restarted.dump_snapshot().await.unwrap();
    assert_eq!(
        restarted.apply(&child).await.unwrap_err().class(),
        FailureClass::Permanent
    );
    run("ip", &["link", "del", "brdummy"]);
    run("ip", &["link", "add", "name", "brdummy", "type", "dummy"]);
    assert_eq!(
        restarted.apply(&child).await.unwrap_err().class(),
        FailureClass::Transient
    );
    let err = restarted
        .apply(&DataplaneOp::CreateManagedBridge {
            name: "brdummy".to_string(),
            vlan_filtering: true,
            ownership_stamp: "rustbgpd:bridge:leaf-1:brdummy".to_string(),
        })
        .await
        .expect_err("same-name non-bridge link is foreign");
    assert_eq!(err.class(), FailureClass::Transient);
    assert!(
        err.to_string().contains("non-bridge link"),
        "unexpected error: {err}"
    );
    let preserved = restarted
        .dump_snapshot()
        .await
        .expect("dump after non-bridge preserve");
    assert!(preserved.link_name_exists("brdummy"));
    assert!(!preserved.links.contains_key("brdummy"));

    // LAN-2909 L-E4: the ownership altname is already held by another
    // link, so the stamp step gets EEXIST. The bridge rustbgpd just
    // created must not be left behind unstamped (it would read as
    // foreign-present and never be reaped): the create rolls it back.
    run(
        "ip",
        &["link", "add", "name", "stampthief", "type", "dummy"],
    );
    run(
        "ip",
        &[
            "link",
            "property",
            "add",
            "dev",
            "stampthief",
            "altname",
            "rustbgpd:bridge:leaf-1:brstolen",
        ],
    );
    let err = restarted
        .apply(&DataplaneOp::CreateManagedBridge {
            name: "brstolen".to_string(),
            vlan_filtering: true,
            ownership_stamp: "rustbgpd:bridge:leaf-1:brstolen".to_string(),
        })
        .await
        .expect_err("a stamp held by another link cannot be applied");
    assert!(
        err.to_string().contains("ownership stamp"),
        "unexpected error: {err}"
    );
    let after = restarted
        .dump_snapshot()
        .await
        .expect("dump after stolen-stamp create");
    assert!(
        !after.link_name_exists("brstolen"),
        "unstamped just-created bridge must be rolled back"
    );
    // The conflict is retryable: once the other link gives the altname
    // up, the same create succeeds and stamps the new bridge.
    assert_eq!(err.class(), FailureClass::Transient, "{err}");
    run(
        "ip",
        &[
            "link",
            "property",
            "del",
            "dev",
            "stampthief",
            "altname",
            "rustbgpd:bridge:leaf-1:brstolen",
        ],
    );
    restarted
        .apply(&DataplaneOp::CreateManagedBridge {
            name: "brstolen".to_string(),
            vlan_filtering: true,
            ownership_stamp: "rustbgpd:bridge:leaf-1:brstolen".to_string(),
        })
        .await
        .expect("create resumes once the altname is free");
    let resumed = restarted.dump_snapshot().await.expect("dump after resume");
    assert_eq!(
        resumed
            .links
            .get("brstolen")
            .map(|link| link.altnames.clone()),
        Some(vec!["rustbgpd:bridge:leaf-1:brstolen".to_string()])
    );
}
