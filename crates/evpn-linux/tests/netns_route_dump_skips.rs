//! Counts IPv6 route-dump reads that omit live stable prefixes while other
//! routes churn, against a real kernel in an isolated network namespace.

#![cfg(target_os = "linux")]

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustbgpd_evpn::{
    EvpnIpPrefixValue, IpVrf, IpVrfId, IpVrfTable, MacAddress, RouteDistinguisher, RouteTarget,
};
use rustbgpd_evpn_linux::{Dataplane, LinuxDataplane};

const STABLE: usize = 2_000;

fn netns_gate() -> bool {
    std::env::var("EVPN_LINUX_NETNS").as_deref() == Ok("1")
}

fn run(cmd: &str, args: &[&str]) {
    let out = Command::new(cmd).args(args).output().expect("spawn");
    assert!(
        out.status.success(),
        "{cmd} {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn try_run(cmd: &str, args: &[&str]) {
    let _ = Command::new(cmd).args(args).output();
}

struct Netns {
    name: String,
}

impl Netns {
    fn create(test: &str) -> Self {
        let name = format!("rustbgpd-test-{test}-{}", std::process::id());
        try_run("ip", &["netns", "delete", &name]);
        run("ip", &["netns", "add", &name]);
        run("ip", &["-n", &name, "link", "set", "lo", "up"]);
        Self { name }
    }

    fn batch(&self, text: &str) {
        let path = format!("/tmp/{}-batch", self.name);
        std::fs::write(&path, text).expect("write batch");
        try_run(
            "ip",
            &[
                "netns", "exec", &self.name, "ip", "-6", "-force", "-batch", &path,
            ],
        );
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        try_run("ip", &["netns", "delete", &self.name]);
    }
}

fn stable_route(i: usize) -> String {
    format!("route add 2001:db8:50:{i:x}::/64 dev d0 table 1000\n")
}

fn churn_route(slot: usize, i: usize) -> String {
    format!(
        "route add 2001:db8:{}:{i:x}::/64 dev c{slot} table 1000\n",
        0x40 + slot
    )
}

fn churn_cycle(slot: usize) {
    let path = format!("/tmp/churn-{slot}.batch");
    let mut add = String::new();
    for i in 0..500usize {
        add.push_str(&churn_route(slot, i));
    }
    std::fs::write(&path, add).unwrap();
    run("ip", &["-6", "-batch", &path]);
    let device = format!("c{slot}");
    let shown = Command::new("ip")
        .args(["-6", "route", "show", "table", "1000", "dev", &device])
        .output()
        .unwrap();
    assert!(!shown.stdout.is_empty(), "churn routes were installed");
    run("ip", &["link", "set", &device, "down"]);
    let after = Command::new("ip")
        .args(["-6", "route", "show", "table", "1000", "dev", &device])
        .output()
        .unwrap();
    assert!(
        after.stdout.is_empty(),
        "link down removed the churn routes"
    );
    run("ip", &["link", "set", &device, "up"]);
}

fn is_stable(prefix: EvpnIpPrefixValue) -> bool {
    let EvpnIpPrefixValue::V6(p) = prefix else {
        return false;
    };
    p.addr.segments()[2] == 0x50
}

#[tokio::test]
async fn netns_route_dump_skips() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").is_err() {
        let ns = Netns::create("route-dump-skips");
        run(
            "ip",
            &[
                "netns", "exec", &ns.name, "ip", "link", "add", "vrf100", "type", "vrf", "table",
                "1000",
            ],
        );
        run(
            "ip",
            &[
                "netns", "exec", &ns.name, "ip", "link", "set", "vrf100", "up",
            ],
        );
        for device in ["c0", "c1", "d0"] {
            run(
                "ip",
                &[
                    "netns", "exec", &ns.name, "ip", "link", "add", device, "type", "dummy",
                ],
            );
            run(
                "ip",
                &[
                    "netns", "exec", &ns.name, "ip", "link", "set", device, "master", "vrf100",
                ],
            );
            run(
                "ip",
                &[
                    "netns", "exec", &ns.name, "ip", "link", "set", device, "master", "vrf100",
                ],
            );
            run(
                "ip",
                &["netns", "exec", &ns.name, "ip", "link", "set", device, "up"],
            );
        }
        let mut batch = String::new();
        for i in 0..STABLE {
            batch.push_str(&stable_route(i));
        }
        ns.batch(&batch);

        let exe = std::env::current_exe().expect("self-exe");
        let status = Command::new("ip")
            .args(["netns", "exec", &ns.name])
            .arg(&exe)
            .args(["--exact", "--nocapture", "netns_route_dump_skips"])
            .env("RUSTBGPD_NETNS_INNER", "route-dump-skips")
            .env("EVPN_LINUX_NETNS", "1")
            .status()
            .expect("spawn inner");
        assert!(status.success(), "inner test invocation failed");
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let mut table = IpVrfTable::new();
    table
        .insert(
            IpVrf::new(
                "vrf100".to_string(),
                IpVrfId::new(100).unwrap(),
                RouteDistinguisher::new([0, 0, 0, 0, 0, 0, 0, 100]),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 100,
                }],
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                MacAddress::new([0x02, 0, 0, 0, 0, 1]),
                "vrf100".to_string(),
                "l3vxlan0".to_string(),
                1000,
            )
            .unwrap(),
        )
        .unwrap();

    let churn_stop = Arc::new(AtomicBool::new(false));
    let cycles = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut churners = Vec::new();
    for slot in 0..2 {
        let stop = Arc::clone(&churn_stop);
        let cycles = Arc::clone(&cycles);
        churners.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                churn_cycle(slot);
                cycles.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    let reads: usize = std::env::var("READS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(800);
    let mut miss_reads = 0usize;
    let mut missing_total = 0usize;
    let mut errors = 0usize;
    for _ in 0..reads {
        match dp.dump_ip_vrf_routes(&table).await {
            Ok(first) => {
                let count = |dump: &rustbgpd_evpn::IpVrfRouteDump| {
                    dump.observations
                        .get(&IpVrfId::new(100).unwrap())
                        .map_or(0, |rows| {
                            rows.iter().filter(|r| is_stable(r.prefix)).count()
                        })
                };
                let present = count(&first);
                assert!(
                    present <= STABLE,
                    "stable prefix count {present} exceeds {STABLE}"
                );
                let missing = STABLE - present;
                if missing > 0 {
                    miss_reads += 1;
                    missing_total += missing;
                    eprintln!("read missing {missing} stable prefixes (present {present})");
                    let second = dp.dump_ip_vrf_routes(&table).await.expect("second read");
                    let merged = first.merged_with(second);
                    let merged_missing = STABLE - count(&merged);
                    assert_eq!(
                        merged_missing, 0,
                        "merged read still misses {merged_missing}"
                    );
                }
            }
            Err(e) => {
                errors += 1;
                eprintln!("read error: {e}");
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    churn_stop.store(true, Ordering::Relaxed);
    for churner in churners {
        churner.join().unwrap();
    }
    eprintln!(
        "SUMMARY reads={reads} stable={STABLE} churn_cycles={} miss_reads={miss_reads} missing_total={missing_total} errors={errors}",
        cycles.load(Ordering::Relaxed)
    );

    run(
        "ip",
        &[
            "-6",
            "route",
            "del",
            "2001:db8:50:0::/64",
            "dev",
            "d0",
            "table",
            "1000",
        ],
    );
    let first = dp
        .dump_ip_vrf_routes(&table)
        .await
        .expect("first after delete");
    let second = dp
        .dump_ip_vrf_routes(&table)
        .await
        .expect("second after delete");
    let merged = first.merged_with(second);
    let present = merged
        .observations
        .get(&IpVrfId::new(100).unwrap())
        .map_or(0, |rows| {
            rows.iter().filter(|r| is_stable(r.prefix)).count()
        });
    assert_eq!(present, STABLE - 1, "the deleted prefix is gone");
}
