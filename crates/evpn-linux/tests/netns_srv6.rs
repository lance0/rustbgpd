//! Run in the netns test container with `EVPN_LINUX_NETNS=1`. One PE uses
//! our route writer; the other uses iproute2. Each ping tests both directions.
#![cfg(target_os = "linux")]

use std::net::Ipv6Addr;
use std::process::Command;

use rustbgpd_evpn_linux::linux::srv6::{
    Behavior, EncapState, LocalState, Mode, Route, Routes, SidPath, v6_range,
};

struct Namespace(String);

impl Namespace {
    fn new(id: u8) -> Self {
        let name = format!("srv6-{}-{id}", std::process::id());
        run(Command::new("ip").args(["netns", "add", &name]));
        Self(name)
    }

    fn setup(&self, id: u8, other: u8) {
        run(Command::new("ip").args([
            "netns",
            "exec",
            &self.0,
            "sh",
            "-ec",
            &format!(
                "mount -t proc -o nosuid,nodev,noexec proc /mnt
             ip link set lo up
             ip link set uplink up
             ip link add red type vrf table 1001
             ip link set red up
             echo 1 > /mnt/sys/net/vrf/strict_mode
             echo 1 > /mnt/sys/net/ipv6/conf/all/forwarding
             echo 1 > /mnt/sys/net/ipv4/ip_forward
             echo 0 > /mnt/sys/net/ipv4/conf/all/rp_filter
             echo 0 > /mnt/sys/net/ipv4/conf/uplink/rp_filter
             ip -6 addr add fd00:20::{id}/64 dev uplink nodad
             ip -6 route add fd00:{other}::/32 via fd00:20::{other} dev uplink
             ip link add cust type veth peer name ce
             ip link set cust master red
             ip link set cust up
             ip link set ce up
             ip addr add 10.{id}.1.1/24 dev cust
             ip -6 addr add fd10:{id}::1/64 dev cust nodad
             ip route add table 1001 unreachable default metric 4278198272
             ip -6 route add table 1001 unreachable default metric 4278198272"
            ),
        ]));
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "delete", &self.0])
            .status();
    }
}

fn run(cmd: &mut Command) {
    assert!(cmd.status().unwrap().success(), "{cmd:?}");
}

#[test]
fn srv6_vpn() {
    in_pe("srv6_inner");
}

#[test]
fn srv6_vpn_forwarded() {
    in_pe("forwarded_inner");
}

fn in_pe(inner: &str) {
    if std::env::var("EVPN_LINUX_NETNS").as_deref() != Ok("1") {
        return;
    }
    let pe = Namespace::new(1);
    let peer = Namespace::new(2);
    run(Command::new("ip").args([
        "link", "add", "uplink", "netns", &pe.0, "type", "veth", "peer", "name", "uplink", "netns",
        &peer.0,
    ]));
    pe.setup(1, 2);
    peer.setup(2, 1);
    run(Command::new("ip").args(["netns", "exec", &peer.0, "sh", "-ec",
        "ip -6 route add fd00:2::1/128 encap seg6local action End.DT46 vrftable 1001 dev uplink
         ip -6 route add fd00:2::2/128 encap seg6local action End.DT46 vrftable 1001 dev uplink
         ip route add table 1001 10.1.1.0/24 encap seg6 mode encap segs fd00:1::1 dev uplink
         ip -6 route add table 1001 fd10:1::/64 encap seg6 mode encap.red segs fd00:1::1 dev uplink"]));
    run(Command::new("ip")
        .args(["netns", "exec", &pe.0])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", inner, "--ignored", "--nocapture"])
        .env("SRV6_TEST_NS", &pe.0)
        .env("SRV6_PEER_NS", &peer.0));
}

fn traffic(ipv4: bool, ipv6: bool) {
    for (src, dst, expected) in [
        ("10.1.1.1", "10.2.1.1", ipv4),
        ("fd10:1::1", "fd10:2::1", ipv6),
    ] {
        let out = Command::new("ping")
            .args(["-n", "-c1", "-W1", "-I", "red", "-I", src, dst])
            .output()
            .unwrap();
        assert_eq!(out.status.success(), expected, "{src} -> {dst}: {out:?}");
    }
}

async fn exact(routes: &mut Routes, expected: &[Route]) {
    let rows = routes.dump().await.unwrap();
    assert_eq!(
        rows.len(),
        expected.len(),
        "dump {rows:?}, wanted {expected:?}"
    );
    for route in expected {
        assert!(rows.contains(route), "missing {route:?} in {rows:?}");
    }
}

async fn encap_rows(routes: &mut Routes, table: u32) -> Vec<Route> {
    routes.encap_snapshot(table).await.unwrap().rows().collect()
}

fn ip6(verb: &str, args: &str) {
    run(Command::new("ip")
        .arg("-6")
        .args(verb.split(' '))
        .args(args.split(' ')));
}

fn ifindex(name: &str) -> u32 {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

// The kernel answer has to match what happens to a customer's packets.
async fn forwarded(routes: &mut Routes, customer: &Namespace, path: SidPath, case: &str) {
    let (sid, source) = ("fd00:2::1".parse().unwrap(), "fd00:20::1".parse().unwrap());
    assert_eq!(
        routes.sid_path(sid, source, ifindex("red")).await.unwrap(),
        path,
        "{case}"
    );
    // Each CPU keeps the path that an installed route used before, also after
    // a change in the VRF table. Any change of the rules ends that.
    ip6("rule add", "lookup main pref 32000");
    ip6("rule del", "lookup main pref 32000");
    for dst in ["10.2.1.1", "fd10:2::1"] {
        let out = Command::new("ip")
            .args([
                "netns",
                "exec",
                &customer.0,
                "ping",
                "-n",
                "-c1",
                "-W1",
                dst,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.success(),
            path == SidPath::Underlay,
            "{case}: {dst}: {out:?}"
        );
    }
}

#[tokio::test]
#[ignore = "invoked by srv6_vpn_forwarded inside its private namespace"]
async fn forwarded_inner() {
    let peer: Ipv6Addr = "fd00:2::1".parse().unwrap();
    let source: Ipv6Addr = "fd00:20::1".parse().unwrap();
    let eth = ifindex("uplink");
    let mut routes = Routes::connect().unwrap();
    let encap = |prefix: &str, len| {
        let prefix = prefix.parse().unwrap();
        Route::encap(prefix, len, 1001, peer, Mode::EncapRed, eth, 42760)
    };
    for route in [
        Route::local(
            "fd00:1::1".parse().unwrap(),
            Behavior::Dt46,
            1001,
            eth,
            42760,
        ),
        encap("10.2.1.0", 24),
        encap("fd10:2::", 64),
    ] {
        routes.add(&route).await.unwrap();
    }
    let customer = Namespace::new(3);
    run(Command::new("ip").args(["link", "set", "ce", "netns", &customer.0]));
    run(Command::new("ip").args([
        "netns",
        "exec",
        &customer.0,
        "sh",
        "-ec",
        "ip link set lo up
         ip link set ce up
         ip addr add 10.1.1.2/24 dev ce
         ip -6 addr add fd10:1::2/64 dev ce nodad
         ip route add default via 10.1.1.1
         ip -6 route add default via fd10:1::1",
    ]));
    let unreachable = "table 1001 unreachable default metric 4278198272";
    forwarded(&mut routes, &customer, SidPath::Vrf, "unreachable default").await;
    ip6("route del", unreachable);
    forwarded(&mut routes, &customer, SidPath::Underlay, "no default").await;
    for route in [
        "table 1001 default via fd10:1::2 dev cust",
        "table 1001 fd00::/16 via fd10:1::2 dev cust",
        // Another writer's route for exactly this SID.
        "table 1001 blackhole fd00:2::1/128 proto static metric 42760",
    ] {
        ip6("route add", route);
        forwarded(&mut routes, &customer, SidPath::Vrf, route).await;
        ip6("route del", route);
        forwarded(&mut routes, &customer, SidPath::Underlay, "route removed").await;
    }
    // Linux skips a route whose link is down only if it is told to. Then the
    // live route behind it counts, in either table. Otherwise packets are lost.
    let skip = |on: u8| {
        for dev in ["all", "alt"] {
            let path = format!("/mnt/sys/net/ipv6/conf/{dev}/ignore_routes_with_linkdown");
            std::fs::write(path, on.to_string()).unwrap();
        }
    };
    run(Command::new("sh").args([
        "-ec",
        "mount -t proc -o nosuid,nodev,noexec proc /mnt
         ip link add alt type veth peer name altpeer
         ip link set alt up
         ip link set altpeer up
         ip -6 addr add fd30::1/64 dev alt nodad
         ip link set altpeer down",
    ]));
    for (route, used) in [
        (
            "fd00:2::1/128 via fd30::2 dev alt metric 10",
            SidPath::Missing,
        ),
        (
            "table 1001 fd00:2::/48 via fd30::2 dev alt metric 10",
            SidPath::Vrf,
        ),
    ] {
        ip6("route add", &format!("{route} onlink"));
        skip(1);
        forwarded(&mut routes, &customer, SidPath::Underlay, route).await;
        skip(0);
        forwarded(&mut routes, &customer, used, route).await;
        ip6("route del", route);
    }
    // A rule can send the SID to another table although the main table has a
    // route. Linux then forwards, and the import waits all the same.
    ip6(
        "route add",
        "table 77 fd00:2::/32 via fd00:20::2 dev uplink",
    );
    for (select, path) in [
        ("to fd00:2::/32", SidPath::Missing),
        ("from fd00:20::1", SidPath::Vrf),
    ] {
        for pref in [800, 2000] {
            let rule = format!("{select} lookup 77 pref {pref}");
            ip6("rule add", &rule);
            let found = routes.sid_path(peer, source, ifindex("red")).await;
            assert_eq!(found.unwrap(), path, "{rule}");
            ip6("rule del", &rule);
            forwarded(&mut routes, &customer, SidPath::Underlay, "rule removed").await;
        }
    }
    ip6(
        "route del",
        "table 77 fd00:2::/32 via fd00:20::2 dev uplink",
    );
    // An address of the router in the VRF has a local row there at metric 0.
    // It hides a SID only if it is that SID.
    for (address, path) in [
        ("fd00:2::2/128", SidPath::Underlay),
        ("fd00:2::1/128", SidPath::Vrf),
    ] {
        ip6("addr add", &format!("{address} dev cust nodad"));
        forwarded(&mut routes, &customer, path, address).await;
        ip6("addr del", &format!("{address} dev cust"));
    }
    // This import hides its own SID.
    let default = encap("::", 0);
    routes.add(&default).await.unwrap();
    let red = ifindex("red");
    assert_eq!(
        routes.sid_path(peer, source, red).await.unwrap(),
        SidPath::Vrf
    );
    let any = v6_range("::".parse().unwrap(), 0);
    let none: [std::ops::RangeInclusive<Ipv6Addr>; 0] = [];
    for (select, sids) in [
        ("from fd00:20::1", any.clone()),
        ("from fd00:20::1 iif red", any),
        ("to fd00:2::/32", v6_range(peer, 32)),
    ] {
        let (main, end) = (
            format!("{select} lookup main pref 900"),
            format!("{select} unreachable pref 901"),
        );
        ip6("rule add", &main);
        assert_eq!(kept_in_main(&mut routes).await, none, "{main}");
        ip6("rule add", &end);
        assert_eq!(kept_in_main(&mut routes).await, [sids], "{select}");
        forwarded(&mut routes, &customer, SidPath::Underlay, select).await;
        // The underlay route goes away before its import does.
        ip6("route del", "fd00:2::/32 via fd00:20::2 dev uplink");
        assert_eq!(
            routes.sid_path(peer, source, red).await.unwrap(),
            SidPath::Missing
        );
        ip6("route add", "fd00:2::/32 via fd00:20::2 dev uplink");
        // A rule of the operator that leads to the VRF table first.
        ip6("rule add", "iif red lookup 1001 pref 800");
        assert_eq!(kept_in_main(&mut routes).await, none, "{select}");
        assert_eq!(
            routes.sid_path(peer, source, red).await.unwrap(),
            SidPath::Vrf
        );
        ip6("rule del", "iif red lookup 1001 pref 800");
        ip6("rule del", &main);
        ip6("rule del", &end);
    }
    // Behind the VRF rule they change nothing.
    ip6("rule add", "from fd00:20::1 lookup main pref 1001");
    ip6("rule add", "from fd00:20::1 unreachable pref 1002");
    assert_eq!(kept_in_main(&mut routes).await, none);
    assert_eq!(
        routes.sid_path(peer, source, red).await.unwrap(),
        SidPath::Vrf
    );
}

async fn kept_in_main(routes: &mut Routes) -> Vec<std::ops::RangeInclusive<Ipv6Addr>> {
    let rules = routes.underlay_rules().await.unwrap();
    rules.sids("fd00:20::1".parse().unwrap(), "red")
}

#[tokio::test]
#[ignore = "invoked by srv6_vpn inside its private namespace"]
async fn srv6_inner() {
    let namespace = std::env::var("SRV6_TEST_NS").unwrap();
    let peer_ns = std::env::var("SRV6_PEER_NS").unwrap();
    assert_eq!(
        Command::new("ip")
            .args(["netns", "identify"])
            .output()
            .unwrap()
            .stdout,
        format!("{namespace}\n").as_bytes()
    );
    let eth = std::fs::read_to_string("/sys/class/net/uplink/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut routes = Routes::connect().unwrap();
    let local = |behavior| Route::local("fd00:1::1".parse().unwrap(), behavior, 1001, eth, 100);
    let dt4 = local(Behavior::Dt4);
    let dt6 = local(Behavior::Dt6);
    let dt46 = local(Behavior::Dt46);
    let peer = "fd00:2::1".parse::<Ipv6Addr>().unwrap();
    let v4 = |sid, mode| Route::encap("10.2.1.0".parse().unwrap(), 24, 1001, sid, mode, eth, 100);
    let v6 = |sid, mode| Route::encap("fd10:2::".parse().unwrap(), 64, 1001, sid, mode, eth, 100);
    let full4 = v4(peer, Mode::Encap);
    let full6 = v6(peer, Mode::Encap);
    let red4 = v4(peer, Mode::EncapRed);
    let red6 = v6("fd00:2::2".parse().unwrap(), Mode::EncapRed);

    let vrf_ifindex = std::fs::read_to_string("/sys/class/net/red/ifindex")
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    assert_eq!(
        routes.check_device("red", 1001, "uplink").await.unwrap(),
        (eth, vrf_ifindex)
    );
    for (device, table, underlay) in [
        ("missing0", 1001, "uplink"),
        ("uplink", 1001, "uplink"),
        ("red", 1002, "uplink"),
        ("red", 1001, "missing0"),
    ] {
        assert!(
            routes.check_device(device, table, underlay).await.is_err(),
            "{device} {table} {underlay}"
        );
    }

    for (device, table) in [("red", Some(1001)), ("uplink", None), ("missing0", None)] {
        assert_eq!(routes.vrf_device_table(device).await.unwrap(), table);
    }

    assert_eq!(routes.local_state(&dt4).await.unwrap(), LocalState::Missing);

    run(Command::new("ip").args(["-6", "addr", "add", "fd00:1::99/128", "dev", "lo", "nodad"]));
    let local_addr = Route::local(
        "fd00:1::99".parse().unwrap(),
        Behavior::Dt46,
        1001,
        eth,
        42760,
    );
    assert_eq!(
        routes.local_state(&local_addr).await.unwrap(),
        LocalState::Conflict
    );
    run(Command::new("ip").args(["-6", "addr", "del", "fd00:1::99/128", "dev", "lo"]));
    assert_eq!(
        routes.local_state(&local_addr).await.unwrap(),
        LocalState::Missing
    );

    // An explicit local-table route shadows the SID without an address.
    run(Command::new("ip").args([
        "-6",
        "route",
        "add",
        "local",
        "fd00:1::77/128",
        "dev",
        "lo",
        "table",
        "local",
    ]));
    let shadowed = Route::local(
        "fd00:1::77".parse().unwrap(),
        Behavior::Dt46,
        1001,
        eth,
        42760,
    );
    assert_eq!(
        routes.local_state(&shadowed).await.unwrap(),
        LocalState::Conflict
    );
    run(Command::new("ip").args([
        "-6",
        "route",
        "del",
        "local",
        "fd00:1::77/128",
        "dev",
        "lo",
        "table",
        "local",
    ]));
    assert_eq!(
        routes.local_state(&shadowed).await.unwrap(),
        LocalState::Missing
    );

    // `ip netns exec` supplies a private mount namespace. Docker keeps
    // /proc/sys read-only; use a new proc mount for this namespace only.
    run(Command::new("mount").args(["-t", "proc", "-o", "nosuid,nodev,noexec", "proc", "/mnt"]));
    let strict = "/mnt/sys/net/vrf/strict_mode";
    std::fs::write(strict, "0").unwrap();
    assert!(
        routes
            .check_device("red", 1001, "uplink")
            .await
            .unwrap_err()
            .to_string()
            .contains("strict_mode")
    );
    assert!(
        routes
            .add(&dt4)
            .await
            .unwrap_err()
            .to_string()
            .contains("strict_mode")
    );
    std::fs::write(strict, "1").unwrap();
    for missing in [
        Route::local(peer, Behavior::Dt6, 77, eth, 100),
        Route::encap("::".parse().unwrap(), 0, 77, peer, Mode::Encap, eth, 100),
    ] {
        assert!(
            routes
                .add(&missing)
                .await
                .unwrap_err()
                .to_string()
                .contains("VRF device for table 77")
        );
    }
    exact(&mut routes, &[]).await;

    run(Command::new("ip").args([
        "-6",
        "route",
        "add",
        "fd00:1::1/128",
        "encap",
        "seg6local",
        "action",
        "End.DT4",
        "vrftable",
        "1001",
        "dev",
        "uplink",
        "proto",
        "static",
        "metric",
        "100",
    ]));
    exact(&mut routes, &[]).await;
    assert_eq!(
        routes.local_state(&dt4).await.unwrap(),
        LocalState::Conflict
    );
    assert!(routes.add(&dt4).await.is_err());
    assert!(routes.replace(&dt4, &dt6).await.is_err());
    assert!(routes.delete(&dt4).await.is_err());
    run(Command::new("ip").args([
        "-6",
        "route",
        "del",
        "fd00:1::1/128",
        "proto",
        "static",
        "metric",
        "100",
    ]));

    for route in [dt4, full4, full6] {
        routes.add(&route).await.unwrap();
    }
    exact(&mut routes, &[dt4, full4, full6]).await;
    assert_eq!(routes.local_state(&dt4).await.unwrap(), LocalState::Exact);
    assert_eq!(
        routes.local_state(&dt6).await.unwrap(),
        LocalState::Conflict
    );
    let other_metric = Route::local("fd00:1::1".parse().unwrap(), Behavior::Dt4, 1001, eth, 101);
    let batch = routes
        .check_local_sids([dt4, shadowed].into_iter())
        .await
        .unwrap();
    assert_eq!(
        batch[&"fd00:1::1".parse::<Ipv6Addr>().unwrap()],
        LocalState::Exact
    );
    assert_eq!(batch.len(), 2);
    assert_eq!(
        routes.local_state(&other_metric).await.unwrap(),
        LocalState::Conflict
    );
    traffic(true, false);
    for (wrong, new) in [(dt46, dt6), (red4, full4), (red6, full6)] {
        assert!(routes.add(&wrong).await.is_err());
        assert!(routes.replace(&wrong, &new).await.is_err());
        assert!(routes.delete(&wrong).await.is_err());
    }
    exact(&mut routes, &[dt4, full4, full6]).await;
    routes.replace(&dt4, &dt6).await.unwrap();
    exact(&mut routes, &[dt6, full4, full6]).await;
    traffic(false, true);
    routes.replace(&dt6, &dt46).await.unwrap();
    exact(&mut routes, &[dt46, full4, full6]).await;
    traffic(true, true);
    routes.replace(&full4, &red4).await.unwrap();
    routes.replace(&full6, &red6).await.unwrap();
    exact(&mut routes, &[dt46, red4, red6]).await;
    traffic(true, true);
    routes.delete(&dt46).await.unwrap();
    exact(&mut routes, &[red4, red6]).await;
    traffic(false, false);
    routes.delete(&red4).await.unwrap();
    routes.delete(&red6).await.unwrap();
    exact(&mut routes, &[]).await;

    routes.add(&dt4).await.unwrap();
    exact(&mut routes, &[dt4]).await;
    assert_eq!(routes.local_state(&dt4).await.unwrap(), LocalState::Exact);
    run(Command::new("ip").args([
        "-6",
        "route",
        "add",
        "fd00:1::1/128",
        "dev",
        "uplink",
        "proto",
        "static",
        "metric",
        "99",
    ]));
    assert_eq!(
        routes.local_state(&dt4).await.unwrap(),
        LocalState::Conflict
    );
    run(Command::new("ip").args([
        "-6",
        "route",
        "del",
        "fd00:1::1/128",
        "proto",
        "static",
        "metric",
        "99",
    ]));
    assert_eq!(routes.local_state(&dt4).await.unwrap(), LocalState::Exact);

    run(Command::new("ip").args(["link", "set", "red", "down"]));
    let down = routes
        .check_device("red", 1001, "uplink")
        .await
        .unwrap_err()
        .to_string();
    assert!(down.contains("administratively down"), "{down}");
    routes.delete(&dt4).await.unwrap();
    exact(&mut routes, &[]).await;
    run(Command::new("ip").args(["link", "set", "red", "up"]));

    routes.add(&dt4).await.unwrap();
    exact(&mut routes, &[dt4]).await;
    run(Command::new("ip").args([
        "netns", "exec", &peer_ns, "ip", "link", "set", "uplink", "down",
    ]));
    let down = routes
        .check_device("red", 1001, "uplink")
        .await
        .unwrap_err()
        .to_string();
    assert!(down.contains("carrier"), "{down}");
    assert_eq!(routes.local_state(&dt4).await.unwrap(), LocalState::Offline);
    routes.delete(&dt4).await.unwrap();
    exact(&mut routes, &[]).await;
    run(Command::new("ip").args([
        "netns", "exec", &peer_ns, "ip", "link", "set", "uplink", "up",
    ]));

    let encap = |prefix: &str, len: u8, sid: &str, mode: Mode| {
        Route::encap(
            prefix.parse().unwrap(),
            len,
            1001,
            sid.parse().unwrap(),
            mode,
            eth,
            42760,
        )
    };
    let owned = encap("10.2.1.0", 24, "fd00:2::1", Mode::EncapRed);
    assert!(routes.encap_snapshot(0).await.is_err());
    assert!(encap_rows(&mut routes, 1001).await.is_empty());
    routes.encap_add(&owned).await.unwrap();
    assert!(routes.encap_add(&owned).await.is_err());
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(!snapshot.has_ambiguity(42760));
    assert!(snapshot.matches(&owned).unwrap());
    assert_eq!(snapshot.rows().collect::<Vec<_>>(), vec![owned]);
    assert_eq!(routes.encap_state(&owned).await.unwrap(), EncapState::Exact);

    // A VRF lookup can fail with ENETUNREACH while its row survives.
    run(Command::new("ip").args(["link", "set", "red", "down"]));
    assert_eq!(encap_rows(&mut routes, 1001).await, vec![owned]);
    assert_eq!(
        routes.encap_state(&owned).await.unwrap(),
        EncapState::Shadowed
    );
    run(Command::new("ip").args(["link", "set", "red", "up"]));

    // Foreign protocol rows in the same table are excluded.
    run(Command::new("ip").args([
        "route",
        "add",
        "table",
        "1001",
        "10.9.0.0/24",
        "encap",
        "seg6",
        "mode",
        "encap.red",
        "segs",
        "fd00:2::9",
        "dev",
        "uplink",
        "proto",
        "static",
        "metric",
        "100",
    ]));
    assert_eq!(encap_rows(&mut routes, 1001).await, vec![owned]);
    // Strict per-table snapshots never return rows from the main table.
    let main_encap = Route::encap(
        "10.8.0.0".parse().unwrap(),
        24,
        254,
        "fd00:2::1".parse().unwrap(),
        Mode::Encap,
        eth,
        42760,
    );
    routes.encap_add(&main_encap).await.unwrap();
    assert_eq!(encap_rows(&mut routes, 1001).await, vec![owned]);
    let snapshot = routes.encap_snapshot(254).await.unwrap();
    assert!(!snapshot.has_ambiguity(42760));
    assert!(snapshot.matches(&main_encap).unwrap());
    assert_eq!(snapshot.rows().collect::<Vec<_>>(), vec![main_encap]);
    run(Command::new("ip").args([
        "route",
        "del",
        "10.8.0.0/24",
        "dev",
        "uplink",
        "proto",
        "197",
        "metric",
        "42760",
    ]));
    run(Command::new("ip").args([
        "route",
        "del",
        "table",
        "1001",
        "10.9.0.0/24",
        "proto",
        "static",
        "metric",
        "100",
    ]));

    // A foreign row at the same key is shadowed, not missing; delete refuses.
    run(Command::new("ip").args([
        "route",
        "add",
        "table",
        "1001",
        "10.2.2.0/24",
        "encap",
        "seg6",
        "mode",
        "encap",
        "segs",
        "fd00:2::2",
        "dev",
        "uplink",
        "proto",
        "static",
        "metric",
        "42760",
    ]));
    let foreign = encap("10.2.2.0", 24, "fd00:2::2", Mode::Encap);
    assert_eq!(
        routes.encap_state(&foreign).await.unwrap(),
        EncapState::Shadowed
    );
    assert!(routes.encap_delete(&foreign).await.is_err());
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(!snapshot.has_ambiguity(42760));
    assert!(!snapshot.matches(&foreign).unwrap());
    assert_eq!(snapshot.rows().collect::<Vec<_>>(), vec![owned]);
    run(Command::new("ip").args([
        "route",
        "del",
        "table",
        "1001",
        "10.2.2.0/24",
        "proto",
        "static",
        "metric",
        "42760",
    ]));

    // An unreachable default returns EHOSTUNREACH, not a route body. The
    // strict table read proves the key absent, so delete is success.
    let missing = encap("192.0.2.0", 24, "fd00:2::1", Mode::Encap);
    assert_eq!(
        routes.encap_state(&missing).await.unwrap(),
        EncapState::Shadowed
    );
    routes.encap_delete(&missing).await.unwrap();

    let replaced = encap("10.2.1.0", 24, "fd00:2::2", Mode::Encap);
    routes.encap_replace(&owned, &replaced).await.unwrap();
    assert_eq!(encap_rows(&mut routes, 1001).await, vec![replaced]);
    assert!(routes.encap_replace(&owned, &replaced).await.is_err());
    routes.encap_delete(&replaced).await.unwrap();
    routes.encap_delete(&replaced).await.unwrap();
    assert!(encap_rows(&mut routes, 1001).await.is_empty());

    // A local static route shadows an installed encap row. The lookup says
    // Shadowed; once a strict snapshot confirms the full row, the confirmed
    // delete removes only our row and leaves the static route.
    let shadowed = encap("10.2.3.0", 24, "fd00:2::1", Mode::EncapRed);
    routes.encap_add(&shadowed).await.unwrap();
    run(Command::new("ip").args([
        "route",
        "add",
        "table",
        "1001",
        "10.2.3.0/24",
        "dev",
        "cust",
        "proto",
        "static",
        "metric",
        "10",
    ]));
    assert_eq!(
        routes.encap_state(&shadowed).await.unwrap(),
        EncapState::Shadowed
    );
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(!snapshot.has_ambiguity(42760));
    assert!(snapshot.matches(&shadowed).unwrap());
    assert_eq!(snapshot.rows().collect::<Vec<_>>(), vec![shadowed]);
    routes.encap_delete_confirmed(&shadowed).await.unwrap();
    assert!(encap_rows(&mut routes, 1001).await.is_empty());
    run(Command::new("ip").args([
        "route",
        "del",
        "table",
        "1001",
        "10.2.3.0/24",
        "proto",
        "static",
        "metric",
        "10",
    ]));
    routes.encap_delete_confirmed(&shadowed).await.unwrap();

    // A /24 covers the base address of the /8, so FIB_MATCH cannot prove
    // the /8 row. A strict table read confirms it for replace and delete.
    let wide = encap("10.0.0.0", 8, "fd00:2::1", Mode::EncapRed);
    let narrow = encap("10.0.0.0", 24, "fd00:2::2", Mode::Encap);
    routes.encap_add(&wide).await.unwrap();
    routes.encap_add(&narrow).await.unwrap();
    assert_eq!(
        routes.encap_state(&wide).await.unwrap(),
        EncapState::Shadowed
    );
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(!snapshot.has_ambiguity(42760));
    assert!(snapshot.matches(&wide).unwrap());
    assert!(snapshot.matches(&narrow).unwrap());
    assert_eq!(snapshot.rows().count(), 2);

    let wide_next = encap("10.0.0.0", 8, "fd00:2::9", Mode::EncapRed);
    routes.encap_replace(&wide, &wide_next).await.unwrap();
    assert_eq!(
        routes.encap_state(&wide_next).await.unwrap(),
        EncapState::Shadowed
    );
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(snapshot.matches(&wide_next).unwrap());
    assert!(!snapshot.matches(&wide).unwrap());
    assert!(snapshot.matches(&narrow).unwrap());

    // The confirmed replace sends no lookup; require_exact falls back to the
    // same strict read for the generic replace and delete.
    let wide_last = encap("10.0.0.0", 8, "fd00:2::10", Mode::EncapRed);
    routes
        .encap_replace_confirmed(&wide_next, &wide_last)
        .await
        .unwrap();
    routes.replace(&wide_last, &wide).await.unwrap();
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(snapshot.matches(&wide).unwrap());
    routes.delete(&wide).await.unwrap();
    assert_eq!(encap_rows(&mut routes, 1001).await, vec![narrow]);
    routes.encap_delete(&narrow).await.unwrap();
    assert!(encap_rows(&mut routes, 1001).await.is_empty());

    // Two raw rows at one key are ambiguous. The lookup is shadowed by the
    // /25, the snapshot marks the key ambiguous, and no delete or replace is
    // proven. The key is left out of the unique rows.
    let blocked = encap("10.2.4.0", 24, "fd00:2::1", Mode::EncapRed);
    let cover = encap("10.2.4.0", 25, "fd00:2::2", Mode::EncapRed);
    routes.encap_add(&blocked).await.unwrap();
    routes.encap_add(&cover).await.unwrap();
    run(Command::new("ip").args([
        "route",
        "append",
        "table",
        "1001",
        "10.2.4.0/24",
        "encap",
        "seg6",
        "mode",
        "encap.red",
        "segs",
        "fd00:2::9",
        "dev",
        "uplink",
        "proto",
        "static",
        "metric",
        "42760",
    ]));
    assert_eq!(
        routes.encap_state(&blocked).await.unwrap(),
        EncapState::Shadowed
    );
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(snapshot.has_ambiguity(42760));
    assert!(snapshot.matches(&blocked).is_err());
    assert_eq!(snapshot.rows().collect::<Vec<_>>(), vec![cover]);
    let other = encap("10.2.4.0", 24, "fd00:2::9", Mode::Encap);
    assert!(routes.encap_replace(&blocked, &other).await.is_err());
    assert!(routes.encap_delete(&blocked).await.is_err());
    assert!(routes.replace(&blocked, &other).await.is_err());
    assert!(routes.delete(&blocked).await.is_err());
    assert_eq!(encap_rows(&mut routes, 1001).await, vec![cover]);
    run(Command::new("ip").args([
        "route",
        "del",
        "table",
        "1001",
        "10.2.4.0/24",
        "proto",
        "static",
        "metric",
        "42760",
    ]));
    routes.encap_delete(&blocked).await.unwrap();
    routes.encap_delete(&cover).await.unwrap();
    assert!(encap_rows(&mut routes, 1001).await.is_empty());

    // An appended duplicate behind our IPv4 row does not make the lookup or
    // the actual replace and delete unsafe: all three take the first row at
    // the key without a covering /25 or a strict table read. Exercise the
    // first row and then the promoted duplicate independently.
    let first = encap("10.2.5.0", 24, "fd00:2::1", Mode::EncapRed);
    let second = encap("10.2.5.0", 24, "fd00:2::9", Mode::EncapRed);
    routes.encap_add(&first).await.unwrap();
    run(Command::new("ip").args([
        "route",
        "append",
        "table",
        "1001",
        "10.2.5.0/24",
        "encap",
        "seg6",
        "mode",
        "encap.red",
        "segs",
        "fd00:2::9",
        "dev",
        "uplink",
        "scope",
        "global",
        "proto",
        "197",
        "metric",
        "42760",
    ]));
    assert_eq!(routes.encap_state(&first).await.unwrap(), EncapState::Exact);
    assert_eq!(
        routes.encap_state(&second).await.unwrap(),
        EncapState::Shadowed
    );
    assert!(
        routes
            .encap_snapshot(1001)
            .await
            .unwrap()
            .has_ambiguity(42760)
    );
    // First row: actual replace, then actual delete, with the duplicate behind.
    let first_next = encap("10.2.5.0", 24, "fd00:2::2", Mode::Encap);
    routes.encap_replace(&first, &first_next).await.unwrap();
    assert_eq!(
        routes.encap_state(&first_next).await.unwrap(),
        EncapState::Exact
    );
    assert!(
        routes
            .encap_snapshot(1001)
            .await
            .unwrap()
            .has_ambiguity(42760)
    );
    routes.encap_delete(&first_next).await.unwrap();
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(!snapshot.has_ambiguity(42760));
    assert!(snapshot.matches(&second).unwrap());
    // Promoted duplicate: replace and delete it as the first row.
    let second_next = encap("10.2.5.0", 24, "fd00:2::3", Mode::Encap);
    assert_eq!(
        routes.encap_state(&second).await.unwrap(),
        EncapState::Exact
    );
    routes.encap_replace(&second, &second_next).await.unwrap();
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(!snapshot.has_ambiguity(42760));
    assert!(snapshot.matches(&second_next).unwrap());
    routes.encap_delete(&second_next).await.unwrap();
    assert!(encap_rows(&mut routes, 1001).await.is_empty());

    // Linux ignores the encap and device of an IPv6 delete when the row uses a
    // nexthop object. Only the read right before keeps such a row, even at our
    // protocol and metric.
    let ip = |args: &str| {
        let out = Command::new("ip").args(args.split(' ')).output().unwrap();
        assert!(out.status.success(), "{args}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    ip("nexthop add id 5 via fd00:20::2 dev uplink");
    let sid = Route::local(
        "fd00:1::55".parse().unwrap(),
        Behavior::Dt46,
        1001,
        eth,
        42760,
    );
    let import = encap("fd10:5::", 64, "fd00:2::1", Mode::EncapRed);
    for (ours, key) in [(sid, "fd00:1::55/128"), (import, "fd10:5::/64 table 1001")] {
        let show = || ip(&format!("-6 route show {key}"));
        routes.add(&ours).await.unwrap();
        ip(&format!(
            "-6 route replace {key} nhid 5 proto 197 metric 42760"
        ));
        let before = show();
        assert!(before.contains("nhid 5") && before.lines().count() == 1);
        assert!(routes.delete(&ours).await.is_err());
        assert_eq!(show(), before);
        if ours == import {
            assert_ne!(routes.encap_state(&ours).await.unwrap(), EncapState::Exact);
            let snapshot = routes.encap_snapshot(1001).await.unwrap();
            assert!(!snapshot.matches(&ours).unwrap_or(false));
            assert!(routes.encap_delete(&ours).await.is_err());
            assert_eq!(show(), before);
            // The write that a caller may send only after such a proof.
            routes.encap_delete_confirmed(&ours).await.unwrap();
            assert_eq!(show(), "");
        } else {
            assert_eq!(
                routes.local_state(&ours).await.unwrap(),
                LocalState::Conflict
            );
            ip(&format!("-6 route del {key}"));
        }
    }
    ip("nexthop del id 5");

    // SID path: main-table unicast nondefault only. The VRF has an
    // unreachable default, so a SID with such a route is still hidden.
    let source: Ipv6Addr = "fd00:20::1".parse().unwrap();
    for (route, sid, path) in [
        ("", "fd00:2::1", SidPath::Vrf),
        ("", "fd99::1", SidPath::Missing),
        (
            "default via fd00:20::2 dev uplink metric 999",
            "fd99::1",
            SidPath::Missing,
        ),
        ("unreachable fd99:1::/64", "fd99:1::1", SidPath::Missing),
        ("blackhole fd99:2::/64", "fd99:2::1", SidPath::Missing),
        (
            "fd99:3::/64 dev cust table 1001",
            "fd99:3::1",
            SidPath::Missing,
        ),
        ("local fd99:4::1/128 dev lo", "fd99:4::1", SidPath::Missing),
    ] {
        if !route.is_empty() {
            ip6("route add", route);
        }
        assert_eq!(
            routes
                .sid_path(sid.parse().unwrap(), source, vrf_ifindex)
                .await
                .unwrap(),
            path,
            "{route} {sid}"
        );
        if !route.is_empty() {
            ip6("route del", route);
        }
    }

    // Source: explicit namespace tunsrc or unique default source on underlay.
    run(Command::new("ip").args(["sr", "tunsrc", "set", "::"]));
    routes.check_source(source, eth).await.unwrap();
    assert!(
        routes
            .check_source("fd00:20::2".parse().unwrap(), eth)
            .await
            .is_err()
    );
    assert!(routes.check_source(source, 0).await.is_err());
    assert!(
        routes
            .check_source("fe80::1".parse().unwrap(), eth)
            .await
            .is_err()
    );
    run(Command::new("ip").args([
        "-6",
        "addr",
        "add",
        "fd00:21::1/64",
        "dev",
        "uplink",
        "nodad",
    ]));
    assert!(routes.check_source(source, eth).await.is_err());
    run(Command::new("ip").args(["-6", "addr", "del", "fd00:21::1/64", "dev", "uplink"]));
    routes.check_source(source, eth).await.unwrap();
    run(Command::new("ip").args(["sr", "tunsrc", "set", "fd00:21::1"]));
    assert!(routes.check_source(source, eth).await.is_err());
    run(Command::new("ip").args(["sr", "tunsrc", "set", "fd00:20::1"]));
    routes.check_source(source, eth).await.unwrap();
    run(Command::new("ip").args(["-6", "addr", "del", "fd00:20::1/64", "dev", "uplink"]));
    routes.check_source(source, eth).await.unwrap();
    run(Command::new("ip").args([
        "-6",
        "addr",
        "add",
        "fd00:20::1/64",
        "dev",
        "uplink",
        "nodad",
    ]));
    run(Command::new("ip").args(["sr", "tunsrc", "set", "::"]));
    routes.check_source(source, eth).await.unwrap();

    run(Command::new("ip").args(["link", "set", "uplink", "down"]));
    let down = routes
        .check_device("red", 1001, "uplink")
        .await
        .unwrap_err()
        .to_string();
    assert!(down.contains("administratively down"), "{down}");

    run(Command::new("ip").args(["link", "set", "uplink", "up"]));

    // With ignore_routes_with_linkdown the lookup passes over our row while
    // the underlay has no carrier, and a wider route answers. The row is still
    // installed and forwards again when carrier returns. Withdraw one of each
    // family during the outage and one only after it.
    let quiet = |value: &str, state: &str| {
        run(Command::new("sh").args([
            "-ec",
            &format!(
                "mount -t proc -o nosuid,nodev,noexec proc /mnt
                 for name in ipv4/conf/all ipv4/conf/uplink ipv6/conf/all ipv6/conf/uplink; do
                     echo {value} > /mnt/sys/net/$name/ignore_routes_with_linkdown
                 done
                 umount /mnt"
            ),
        ]));
        run(Command::new("ip").args([
            "netns", "exec", &peer_ns, "ip", "link", "set", "uplink", state,
        ]));
        // Linux reports carrier changes up to one second late.
        std::thread::sleep(std::time::Duration::from_millis(1500));
    };
    for (family, wide) in [("-4", "10.0.0.0/8"), ("-6", "fd10::/16")] {
        run(Command::new("ip").args([family, "route", "add", "table", "1001", wide, "dev", "cust"]));
    }
    let hidden = [
        encap("10.2.9.0", 24, "fd00:2::1", Mode::EncapRed),
        encap("fd10:9::", 64, "fd00:2::1", Mode::EncapRed),
    ];
    let kept = [
        encap("10.2.10.0", 24, "fd00:2::1", Mode::EncapRed),
        encap("fd10:10::", 64, "fd00:2::1", Mode::EncapRed),
    ];
    for row in hidden.iter().chain(&kept) {
        routes.encap_add(row).await.unwrap();
        assert_eq!(routes.encap_state(row).await.unwrap(), EncapState::Exact);
    }
    quiet("1", "down");
    for row in hidden.iter().chain(&kept) {
        assert_eq!(routes.encap_state(row).await.unwrap(), EncapState::Shadowed);
        let snapshot = routes.encap_snapshot(1001).await.unwrap();
        assert!(snapshot.matches(row).unwrap(), "{row:?}");
    }
    for row in &hidden {
        routes.encap_delete(row).await.unwrap();
    }
    quiet("0", "up");
    let rows = encap_rows(&mut routes, 1001).await;
    assert!(rows.len() == 2 && kept.iter().all(|row| rows.contains(row)));
    for row in &hidden {
        routes.encap_add(row).await.unwrap();
    }
    for row in hidden.iter().chain(&kept) {
        assert_eq!(routes.encap_state(row).await.unwrap(), EncapState::Exact);
        routes.encap_delete(row).await.unwrap();
    }
    assert!(encap_rows(&mut routes, 1001).await.is_empty());

    // Deleting the VRF device leaves the imported encap rows (they use the
    // underlay) and makes the cached VRF ifindex stale. The failed lookup
    // drops the cached mapping and falls back to a strict table read for
    // replace and delete; a VRF that was never mapped takes the same path.
    let stale = encap("10.2.6.0", 24, "fd00:2::1", Mode::EncapRed);
    let stale_next = encap("10.2.6.0", 24, "fd00:2::9", Mode::Encap);
    let absent = encap("10.2.7.0", 24, "fd00:2::2", Mode::EncapRed);
    routes.encap_add(&stale).await.unwrap();
    routes.encap_add(&absent).await.unwrap();
    assert_eq!(routes.encap_state(&stale).await.unwrap(), EncapState::Exact);
    run(Command::new("ip").args(["link", "del", "red"]));
    assert_eq!(
        routes.encap_state(&stale).await.unwrap(),
        EncapState::Shadowed
    );
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(snapshot.matches(&stale).unwrap());
    assert!(snapshot.matches(&absent).unwrap());
    routes.encap_replace(&stale, &stale_next).await.unwrap();
    let snapshot = routes.encap_snapshot(1001).await.unwrap();
    assert!(snapshot.matches(&stale_next).unwrap());
    assert!(snapshot.matches(&absent).unwrap());
    assert_eq!(
        routes.encap_state(&stale_next).await.unwrap(),
        EncapState::Shadowed
    );
    routes.encap_delete(&stale_next).await.unwrap();
    assert_eq!(
        routes.encap_state(&absent).await.unwrap(),
        EncapState::Shadowed
    );
    routes.encap_delete(&absent).await.unwrap();
    assert!(encap_rows(&mut routes, 1001).await.is_empty());

    // A fresh Routes instance has no mapping entry at all for the deleted VRF.
    let orphan = encap("10.2.8.0", 24, "fd00:2::2", Mode::EncapRed);
    routes.encap_add(&orphan).await.unwrap();
    let mut fresh = Routes::connect().unwrap();
    assert_eq!(
        fresh.encap_state(&orphan).await.unwrap(),
        EncapState::Shadowed
    );
    fresh.encap_delete(&orphan).await.unwrap();
    assert!(encap_rows(&mut routes, 1001).await.is_empty());
}
