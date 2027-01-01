//! Run in the netns test container with `EVPN_LINUX_NETNS=1`. One PE uses
//! our route writer; the other uses iproute2. Each ping tests both directions.
#![cfg(target_os = "linux")]

use std::net::Ipv6Addr;
use std::process::Command;

use rustbgpd_evpn_linux::linux::srv6::{Behavior, LocalState, Mode, Route, Routes};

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
        .args(["--exact", "srv6_inner", "--ignored", "--nocapture"])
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
    run(Command::new("ip").args(["link", "set", "uplink", "down"]));
    let down = routes
        .check_device("red", 1001, "uplink")
        .await
        .unwrap_err()
        .to_string();
    assert!(down.contains("administratively down"), "{down}");
}
