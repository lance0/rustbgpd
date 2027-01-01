//! Run in the netns test container with `EVPN_LINUX_NETNS=1`. Observe one
//! VRF table through the EVPN dataplane's existing route and link listener.
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::process::Command;
use std::time::Duration;

use rustbgpd_evpn::{EvpnIpPrefixValue, Ipv4Prefix, Ipv6Prefix};
use rustbgpd_evpn_linux::{LinuxDataplane, VrfPrefixes};
use tokio::sync::watch;

struct Namespace(String);

impl Namespace {
    fn new() -> Self {
        let name = format!("vrf-routes-{}", std::process::id());
        run(Command::new("ip").args(["netns", "add", &name]));
        Self(name)
    }

    fn setup(&self) {
        run(Command::new("ip").args([
            "netns",
            "exec",
            &self.0,
            "sh",
            "-ec",
            "mount -t proc -o nosuid,nodev,noexec proc /mnt
             ip link set lo up
             ip link add red type vrf table 1001
             ip link set red up
             ip link add cust type veth peer name custpeer
             ip link set cust master red
             ip link set cust up
             ip link set custpeer up
             ip addr add 10.1.1.1/24 dev cust
             ip -6 addr add fd10:1::1/64 dev cust nodad
             ip link add alt type veth peer name altpeer
             ip link set alt master red
             ip link set alt up
             ip link set altpeer up
             ip addr add 10.3.3.1/24 dev alt
             ip -6 addr add fd30:3::1/64 dev alt nodad
             ip link add loopred type dummy
             ip link set loopred master red
             ip link set loopred up
             ip -6 addr add 2001:db8::1/128 dev loopred nodad
             echo 1 > /mnt/sys/net/ipv4/conf/all/ignore_routes_with_linkdown
             echo 1 > /mnt/sys/net/ipv6/conf/all/ignore_routes_with_linkdown
             echo 1 > /mnt/sys/net/ipv4/conf/alt/ignore_routes_with_linkdown
             echo 1 > /mnt/sys/net/ipv6/conf/alt/ignore_routes_with_linkdown",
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

fn ip(args: &[&str]) {
    run(Command::new("ip").args(args));
}

fn v4(addr: [u8; 4], len: u8) -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V4(Ipv4Prefix::new(addr.into(), len))
}

fn v6(addr: &str, len: u8) -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V6(Ipv6Prefix::new(addr.parse().unwrap(), len))
}

async fn wait_for(rx: &mut watch::Receiver<VrfPrefixes>, expected: &BTreeSet<EvpnIpPrefixValue>) {
    let wanted = VrfPrefixes::Known(expected.clone());
    let reached = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            {
                if *rx.borrow_and_update() == wanted {
                    return;
                }
            }
            rx.changed().await.expect("observer task ended");
        }
    })
    .await;
    assert!(
        reached.is_ok(),
        "prefix state did not reach {expected:?}; current {:?}",
        rx.borrow()
    );
}

#[test]
fn vrf_route_source() {
    if std::env::var("EVPN_LINUX_NETNS").as_deref() != Ok("1") {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the VRF route source test");
        return;
    }
    let namespace = Namespace::new();
    namespace.setup();
    run(Command::new("ip")
        .args(["netns", "exec", &namespace.0])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "vrf_routes_inner", "--ignored", "--nocapture"])
        .env("VRF_ROUTES_TEST_NS", &namespace.0));
}

#[tokio::test]
#[ignore = "invoked by vrf_route_source inside its private namespace"]
async fn vrf_routes_inner() {
    let namespace = std::env::var("VRF_ROUTES_TEST_NS").unwrap();
    assert_eq!(
        Command::new("ip")
            .args(["netns", "identify"])
            .output()
            .unwrap()
            .stdout,
        format!("{namespace}\n").as_bytes()
    );

    let mut expected = BTreeSet::new();
    expected.insert(v4([10, 1, 1, 0], 24));
    expected.insert(v4([10, 3, 3, 0], 24));
    expected.insert(v6("fd10:1::", 64));
    expected.insert(v6("fd30:3::", 64));
    // The address also has a local row at metric 0 in this table.
    expected.insert(v6("2001:db8::1", 128));
    if std::env::var("VRF_SNAPSHOT_100K").as_deref() == Ok("1") {
        measure_snapshot(&expected).await;
        return;
    }
    let dataplane = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let mut updates = dataplane
        .observe_vrf_routes(1001)
        .await
        .expect("VRF route observer");

    wait_for(&mut updates, &expected).await;

    // Excluded rows added before the next accepted routes: default routes,
    // local, blackhole, protocol bgp, and another table.
    ip(&[
        "route", "add", "default", "via", "10.1.1.2", "dev", "cust", "table", "1001",
    ]);
    ip(&[
        "-6",
        "route",
        "add",
        "default",
        "via",
        "fd10:1::2",
        "dev",
        "cust",
        "table",
        "1001",
    ]);
    ip(&[
        "route",
        "add",
        "local",
        "10.1.1.99",
        "dev",
        "cust",
        "table",
        "1001",
    ]);
    ip(&["route", "add", "blackhole", "192.0.2.0/24", "table", "1001"]);
    ip(&[
        "route",
        "add",
        "198.18.0.0/15",
        "dev",
        "cust",
        "proto",
        "bgp",
        "table",
        "1001",
    ]);
    ip(&[
        "route",
        "add",
        "198.19.0.0/16",
        "dev",
        "lo",
        "table",
        "1002",
    ]);
    ip(&[
        "-6",
        "route",
        "add",
        "fd99::/48",
        "dev",
        "lo",
        "table",
        "1002",
    ]);

    // Connected (kernel) routes are already present. Add boot and static
    // routes in both families.
    ip(&[
        "route",
        "add",
        "203.0.113.0/24",
        "via",
        "10.1.1.2",
        "dev",
        "cust",
        "table",
        "1001",
    ]);
    ip(&[
        "route",
        "add",
        "198.51.100.0/24",
        "dev",
        "cust",
        "proto",
        "static",
        "table",
        "1001",
    ]);
    ip(&[
        "-6",
        "route",
        "add",
        "fd20::/48",
        "via",
        "fd10:1::2",
        "dev",
        "cust",
        "table",
        "1001",
    ]);
    ip(&[
        "-6",
        "route",
        "add",
        "fd40::/48",
        "dev",
        "cust",
        "proto",
        "static",
        "table",
        "1001",
    ]);
    expected.insert(v4([203, 0, 113, 0], 24));
    expected.insert(v4([198, 51, 100, 0], 24));
    expected.insert(v6("fd20::", 48));
    expected.insert(v6("fd40::", 48));
    wait_for(&mut updates, &expected).await;

    ip(&["route", "del", "203.0.113.0/24", "table", "1001"]);
    expected.remove(&v4([203, 0, 113, 0], 24));
    wait_for(&mut updates, &expected).await;

    // An excluded replacement may not produce a delete for the original.
    // No other event may be needed to withdraw it.
    ip(&[
        "route",
        "replace",
        "198.51.100.0/24",
        "dev",
        "cust",
        "proto",
        "bgp",
        "table",
        "1001",
    ]);
    expected.remove(&v4([198, 51, 100, 0], 24));
    wait_for(&mut updates, &expected).await;
    ip(&[
        "route",
        "add",
        "192.0.2.1/32",
        "dev",
        "cust",
        "proto",
        "static",
        "table",
        "1001",
    ]);
    expected.insert(v4([192, 0, 2, 1], 32));
    wait_for(&mut updates, &expected).await;

    // A lower-metric unreachable route wins the Linux lookup and hides a
    // static prefix; removing it restores the export.
    ip(&[
        "route",
        "add",
        "192.0.2.128/25",
        "dev",
        "cust",
        "proto",
        "static",
        "metric",
        "200",
        "table",
        "1001",
    ]);
    expected.insert(v4([192, 0, 2, 128], 25));
    wait_for(&mut updates, &expected).await;
    ip(&[
        "route",
        "add",
        "unreachable",
        "192.0.2.128/25",
        "metric",
        "100",
        "table",
        "1001",
    ]);
    expected.remove(&v4([192, 0, 2, 128], 25));
    wait_for(&mut updates, &expected).await;
    ip(&[
        "route",
        "del",
        "table",
        "1001",
        "192.0.2.128/25",
        "metric",
        "100",
    ]);
    expected.insert(v4([192, 0, 2, 128], 25));
    wait_for(&mut updates, &expected).await;
    ip(&[
        "route",
        "del",
        "table",
        "1001",
        "192.0.2.128/25",
        "proto",
        "static",
        "metric",
        "200",
    ]);
    expected.remove(&v4([192, 0, 2, 128], 25));
    wait_for(&mut updates, &expected).await;

    // A foreign route hides a static one, and its removal shows it again.
    // Neither a wake nor the prefix may wait for the periodic read.
    let route = |verb, args: &[&str]| {
        ip(&[
            &["route", verb, "table", "1001", "198.51.100.0/24"][..],
            args,
        ]
        .concat());
    };
    route("del", &["proto", "bgp"]);
    route("add", &["dev", "cust", "proto", "bgp", "metric", "100"]);
    route("add", &["dev", "cust", "proto", "static", "metric", "200"]);
    // Order this after both adds.
    ip(&[
        "route",
        "add",
        "192.0.2.3/32",
        "dev",
        "cust",
        "table",
        "1001",
    ]);
    expected.insert(v4([192, 0, 2, 3], 32));
    wait_for(&mut updates, &expected).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    wait_for(&mut updates, &expected).await;
    route("del", &["proto", "bgp", "metric", "100"]);
    expected.insert(v4([198, 51, 100, 0], 24));
    wait_for(&mut updates, &expected).await;

    // The preferred path of this prefix dies below. Linux then uses the
    // static route behind it, so the prefix stays exported.
    for (metric, dev) in [("100", "alt"), ("200", "cust")] {
        ip(&[
            "route",
            "add",
            "192.0.2.4/32",
            "dev",
            dev,
            "proto",
            "static",
            "metric",
            metric,
            "table",
            "1001",
        ]);
    }
    expected.insert(v4([192, 0, 2, 4], 32));
    wait_for(&mut updates, &expected).await;

    // Losing the carrier can mark an existing row down without a route delete.
    ip(&["link", "set", "altpeer", "down"]);
    expected.remove(&v4([10, 3, 3, 0], 24));
    expected.remove(&v6("fd30:3::", 64));
    wait_for(&mut updates, &expected).await;
}

/// Run only inside the private namespace, before opening the listener so
/// population traffic cannot race with the snapshot being measured.
async fn measure_snapshot(expected: &BTreeSet<EvpnIpPrefixValue>) {
    use std::io::{BufWriter, Write};
    use std::process::Stdio;
    let mut batch = Command::new("ip")
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut input = BufWriter::new(batch.stdin.take().unwrap());
        for index in 0..100_000u32 {
            let addr = std::net::Ipv4Addr::from(0xac10_0000 + index);
            writeln!(input, "route add {addr}/32 dev cust proto bgp table 1001").unwrap();
        }
        input.flush().unwrap();
    }
    assert!(batch.wait().unwrap().success());
    let output = Command::new("ip")
        .args(["-o", "-4", "route", "show", "table", "1001", "proto", "bgp"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        output.stdout.split_inclusive(|b| *b == b'\n').count(),
        100_000
    );
    drop(output);
    let dataplane = LinuxDataplane::connect().await.unwrap();
    let start = std::time::Instant::now();
    let state = dataplane.observe_vrf_routes(1001).await.unwrap();
    let elapsed = start.elapsed();
    assert_eq!(*state.borrow(), VrfPrefixes::Known(expected.clone()));
    eprintln!(
        "100000 BGP IPv4 routes, {} connected prefixes: initial VRF snapshot {elapsed:?}",
        expected.len()
    );
}
