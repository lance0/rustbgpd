//! Kernel decision test for FIB-match route presence.

#![cfg(target_os = "linux")]

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use rustbgpd_evpn::{
    EvpnIpPrefixValue, IpVrf, IpVrfId, IpVrfTable, Ipv4Prefix, Ipv6Prefix, MacAddress,
    RouteDistinguisher, RouteTarget,
};
use rustbgpd_evpn_linux::{Dataplane, LinuxDataplane, RoutePresence};

fn run(cmd: &str, args: &[&str]) {
    let out = Command::new(cmd).args(args).output().expect("spawn");
    assert!(
        out.status.success(),
        "{cmd} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn netns_gate() -> bool {
    std::env::var("EVPN_LINUX_NETNS").as_deref() == Ok("1")
}

#[tokio::test]
async fn route_dump_skip_decision() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").is_err() {
        let name = format!("rustbgpd-route-decision-{}", std::process::id());
        let _ = Command::new("ip").args(["netns", "delete", &name]).output();
        run("ip", &["netns", "add", &name]);
        run("ip", &["-n", &name, "link", "set", "lo", "up"]);
        run(
            "ip",
            &[
                "netns", "exec", &name, "ip", "link", "add", "vrf1", "type", "vrf", "table", "1000",
            ],
        );
        run(
            "ip",
            &["netns", "exec", &name, "ip", "link", "set", "vrf1", "up"],
        );
        run(
            "ip",
            &[
                "netns", "exec", &name, "ip", "link", "add", "d0", "type", "dummy",
            ],
        );
        run(
            "ip",
            &[
                "netns", "exec", &name, "ip", "link", "set", "d0", "master", "vrf1",
            ],
        );
        run(
            "ip",
            &["netns", "exec", &name, "ip", "link", "set", "d0", "up"],
        );
        let exe = std::env::current_exe().expect("self-exe");
        let status = Command::new("ip")
            .args(["netns", "exec", &name])
            .arg(exe)
            .args(["--exact", "--nocapture", "route_dump_skip_decision"])
            .env("RUSTBGPD_NETNS_INNER", "1")
            .env("EVPN_LINUX_NETNS", "1")
            .status()
            .expect("spawn inner");
        let _ = Command::new("ip").args(["netns", "delete", &name]).output();
        assert!(status.success(), "inner test invocation failed");
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink");
    let mut table = IpVrfTable::new();
    table
        .insert(
            IpVrf::new(
                "vrf1".into(),
                IpVrfId::new(100).unwrap(),
                RouteDistinguisher::new([0, 0, 0, 0, 0, 0, 0, 100]),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 100,
                }],
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                MacAddress::new([2, 0, 0, 0, 0, 1]),
                "vrf1".into(),
                "l3vxlan0".into(),
                1000,
            )
            .unwrap(),
        )
        .unwrap();
    let _ = dp.dump_snapshot().await.expect("snapshot");
    let v6 = EvpnIpPrefixValue::V6(Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 64));
    let v4 = EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24));

    run(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "2001:db8:10::/64",
            "dev",
            "d0",
            "table",
            "1000",
        ],
    );
    run(
        "ip",
        &[
            "-4",
            "route",
            "add",
            "10.10.0.0/24",
            "dev",
            "d0",
            "table",
            "1000",
        ],
    );
    assert_eq!(
        dp.lookup_ip_vrf_route("vrf1", 1000, v6, v6).await,
        RoutePresence::SamePrefix
    );
    assert_eq!(
        dp.lookup_ip_vrf_route("vrf1", 1000, v4, v4).await,
        RoutePresence::SamePrefix
    );

    run(
        "ip",
        &["-6", "route", "del", "2001:db8:10::/64", "table", "1000"],
    );
    run(
        "ip",
        &["-4", "route", "del", "10.10.0.0/24", "table", "1000"],
    );
    assert_eq!(
        dp.lookup_ip_vrf_route("vrf1", 1000, v6, v6).await,
        RoutePresence::NoRoute
    );
    assert_eq!(
        dp.lookup_ip_vrf_route("vrf1", 1000, v4, v4).await,
        RoutePresence::NoRoute
    );

    // Another table answering the same prefix is unproven.
    run(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "2001:db8:10::/64",
            "dev",
            "d0",
            "table",
            "200",
        ],
    );
    run(
        "ip",
        &[
            "-4",
            "route",
            "add",
            "10.10.0.0/24",
            "dev",
            "d0",
            "table",
            "200",
        ],
    );
    run("ip", &["rule", "add", "priority", "100", "lookup", "200"]);
    // IPv6 does not apply the test rule inside this VRF lookup on this kernel.
    assert_eq!(
        dp.lookup_ip_vrf_route("vrf1", 1000, v6, v6).await,
        RoutePresence::NoRoute
    );
    assert_eq!(
        dp.lookup_ip_vrf_route("vrf1", 1000, v4, v4).await,
        RoutePresence::Unproven
    );
}
