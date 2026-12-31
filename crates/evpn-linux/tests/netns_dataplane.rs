//! Privileged netns integration test for [`LinuxDataplane`].
//!
//! This test exercises the real netlink path against an isolated
//! Linux network namespace: creates a bridge + VXLAN port, programs
//! a remote-MAC FDB entry through the dataplane crate, dumps the FDB
//! via `bridge fdb show` (run as a subprocess inside the netns), and
//! verifies the entry lands with `extern_learn`. Then withdraws the
//! entry and asserts a pre-loaded foreign static entry survives the
//! drain (ADR-0054 §5/§7 foreign-entry preservation).
//!
//! ## Why gated
//!
//! Creating a netns and bridge requires `CAP_NET_ADMIN`, so direct
//! `cargo test` execution is gated by the `EVPN_LINUX_NETNS=1`
//! environment variable and the caller's capabilities. The Kernel Dataplane
//! workflow runs exact tests from this binary inside a capability-bearing
//! Docker container for lab-relevant PRs, non-documentation pushes to `main`,
//! and manual dispatch.
//!
//! Set the variable and run:
//!
//! ```bash
//! sudo -E env EVPN_LINUX_NETNS=1 \
//!   cargo test -p rustbgpd-evpn-linux --test netns_dataplane
//! ```
//!
//! The current process must already have CAP_NET_ADMIN — the test
//! does not attempt privilege escalation.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn::{
    BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, LocalMacObservation, MacAddress,
    RouteDistinguisher, RouteTarget,
};
use rustbgpd_evpn_linux::local_hosts::LocalMacEvent;
use rustbgpd_evpn_linux::{
    Dataplane, DataplaneOp, InstanceProbe, KernelEvent, LinuxDataplane, LocalHostIps,
    LocalHostReader, LocalHosts, ReapOutcome,
};

fn netns_gate() -> bool {
    std::env::var("EVPN_LINUX_NETNS").as_deref() == Ok("1")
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

struct NetnsFixture {
    name: String,
}

impl NetnsFixture {
    fn create(test_name: &str) -> Self {
        let name = format!("rustbgpd-test-{test_name}-{}", std::process::id());
        // Best-effort cleanup of leftovers from a previous failed run.
        try_run("ip", &["netns", "delete", &name]);

        run("ip", &["netns", "add", &name]);
        // Bring up loopback inside the netns so VXLAN binding to a
        // local IP succeeds.
        run("ip", &["-n", &name, "link", "set", "lo", "up"]);
        Self { name }
    }

    /// Run a command inside the netns and return the captured stdout.
    fn exec(&self, cmd: &str, args: &[&str]) -> String {
        let mut full = vec!["netns", "exec", &self.name, cmd];
        full.extend(args);
        let out = run("ip", &full);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

impl Drop for NetnsFixture {
    fn drop(&mut self) {
        try_run("ip", &["netns", "delete", &self.name]);
    }
}

fn vni() -> EvpnInstanceId {
    EvpnInstanceId::new(2_000_100).unwrap()
}

fn mac(b: u8) -> MacAddress {
    MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, b])
}

fn mac_str(m: MacAddress) -> String {
    let o = m.octets();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        o[0], o[1], o[2], o[3], o[4], o[5]
    )
}

fn rd_for(vni: EvpnInstanceId) -> RouteDistinguisher {
    let mut bytes = [0u8; 8];
    bytes[2..4].copy_from_slice(&65001u16.to_be_bytes());
    bytes[4..8].copy_from_slice(&vni.as_u32().to_be_bytes());
    RouteDistinguisher::new(bytes)
}

fn table_with_vlan_instances(local_ip: &str) -> EvpnInstanceTable {
    let mut table = EvpnInstanceTable::new();
    for (raw_vni, vlan) in [(100, 10), (200, 20)] {
        let vni = EvpnInstanceId::new(raw_vni).unwrap();
        table
            .insert(
                EvpnInstance::new(
                    vni,
                    rd_for(vni),
                    vec![RouteTarget::TwoOctetAs {
                        asn: 65001,
                        value: raw_vni,
                    }],
                    local_ip.parse::<IpAddr>().unwrap(),
                    Some("brvlan".to_string()),
                    false,
                )
                .expect("EvpnInstance")
                .with_bridge_vlan(Some(BridgeVlan::new(vlan).unwrap())),
            )
            .expect("insert");
    }
    table
}

fn setup_vlan_aware_vxlan_topology(ns: &NetnsFixture, local_ip: &str) {
    ns.exec(
        "ip",
        &["addr", "add", &format!("{local_ip}/32"), "dev", "lo"],
    );
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "name",
            "brvlan",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
            "vlan_default_pvid",
            "0",
        ],
    );
    ns.exec("ip", &["link", "set", "brvlan", "up"]);
    for (vxlan, vni, vlan) in [("vxlan100", "100", "10"), ("vxlan200", "200", "20")] {
        ns.exec(
            "ip",
            &[
                "link",
                "add",
                "name",
                vxlan,
                "type",
                "vxlan",
                "id",
                vni,
                "local",
                local_ip,
                "dstport",
                "4789",
                "nolearning",
            ],
        );
        ns.exec("ip", &["link", "set", vxlan, "master", "brvlan"]);
        ns.exec("ip", &["link", "set", vxlan, "up"]);
        ns.exec(
            "bridge",
            &["vlan", "add", "vid", vlan, "dev", "brvlan", "self"],
        );
        ns.exec("bridge", &["vlan", "add", "vid", vlan, "dev", vxlan]);
    }
}

fn setup_vlan_access_port(ns: &NetnsFixture) {
    ns.exec(
        "ip",
        &[
            "link", "add", "swp1", "type", "veth", "peer", "name", "host1",
        ],
    );
    ns.exec("ip", &["link", "set", "swp1", "master", "brvlan"]);
    ns.exec("ip", &["link", "set", "swp1", "up"]);
    ns.exec("ip", &["link", "set", "host1", "up"]);
    ns.exec(
        "bridge",
        &["vlan", "add", "vid", "30", "dev", "brvlan", "self"],
    );
    for vlan in ["10", "20", "30"] {
        ns.exec("bridge", &["vlan", "add", "vid", vlan, "dev", "swp1"]);
    }
}

fn setup_vlan_upper_devices(ns: &NetnsFixture) {
    for vlan in ["10", "20"] {
        let dev = format!("brvlan.{vlan}");
        ns.exec(
            "ip",
            &[
                "link", "add", "link", "brvlan", "name", &dev, "type", "vlan", "id", vlan,
            ],
        );
        ns.exec("ip", &["link", "set", &dev, "up"]);
    }
}

async fn expect_learned(
    rx: &mut tokio::sync::mpsc::Receiver<LocalMacEvent>,
    want_vni: u32,
    want_mac: MacAddress,
) {
    let obs = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for local MAC observation")
        .expect("local MAC channel closed");
    assert!(
        matches!(
            obs.observation,
            LocalMacObservation::Learned { vni, mac, .. }
                if vni.as_u32() == want_vni && mac == want_mac
        ),
        "unexpected observation: {obs:?}"
    );

    while let Ok(Some(extra)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
        assert!(
            matches!(
                extra.observation,
                LocalMacObservation::Learned { vni, mac, .. }
                    if vni.as_u32() == want_vni && mac == want_mac
            ),
            "cross-VLAN or unrelated observation: {extra:?}"
        );
    }
}

async fn expect_ip_added(
    rx: &mut tokio::sync::mpsc::Receiver<LocalMacEvent>,
    want_vni: u32,
    want_mac: MacAddress,
    want_ip: IpAddr,
) {
    let obs = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for local MAC+IP observation")
        .expect("local MAC channel closed");
    assert!(
        matches!(
            obs.observation,
            LocalMacObservation::IpAdded { vni, mac, ip }
                if vni.as_u32() == want_vni && mac == want_mac && ip == want_ip
        ),
        "unexpected observation: {obs:?}"
    );

    while let Ok(Some(extra)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
        assert!(
            matches!(
                extra.observation,
                LocalMacObservation::IpAdded { vni, mac, ip }
                    if vni.as_u32() == want_vni && mac == want_mac && ip == want_ip
            ),
            "cross-VLAN or unrelated observation: {extra:?}"
        );
    }
}

async fn expect_ip_rebound(
    rx: &mut tokio::sync::mpsc::Receiver<LocalMacEvent>,
    want_vni: u32,
    _old_mac: MacAddress,
    new_mac: MacAddress,
    want_ip: IpAddr,
) {
    // Displacement of the prior MAC now lives in the originator's IP owner
    // index, so the dataplane forwards the kernel's in-place replacement as
    // a single `IpAdded` for the new MAC.
    expect_ip_added(rx, want_vni, new_mac, want_ip).await;
}

async fn expect_no_observation(rx: &mut tokio::sync::mpsc::Receiver<LocalMacEvent>) {
    match tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
        Err(_) => {}
        Ok(None) => panic!("local MAC channel closed"),
        Ok(Some(obs)) => panic!("unexpected observation: {obs:?}"),
    }
}

fn fdb_dump_for_dev(dev: &str) -> String {
    let out = run("bridge", &["fdb", "show", "dev", dev]).stdout;
    String::from_utf8_lossy(&out).into_owned()
}

fn fdb_rows_for_mac(dump: &str, mac: MacAddress) -> Vec<&str> {
    let mac_string = mac_str(mac);
    dump.lines()
        .filter(|line| line.to_lowercase().contains(&mac_string))
        .collect()
}

fn row_has_key_value(row: &str, key: &str, value: &str) -> bool {
    let mut tokens = row.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == key && tokens.next() == Some(value) {
            return true;
        }
    }
    false
}

fn row_has_vlan(row: &str, vlan: u16) -> bool {
    row_has_key_value(row, "vlan", &vlan.to_string())
}

fn row_has_ownership_marker(row: &str) -> bool {
    row.contains("extern_learn") || row.contains("offload")
}

fn assert_vlan_remote_fdb_present(dev: &str, mac: MacAddress, vlan: u16, dst: &str) {
    let dump = fdb_dump_for_dev(dev);
    let rows = fdb_rows_for_mac(&dump, mac);
    assert!(
        !rows.is_empty(),
        "programmed MAC missing from bridge fdb show dev {dev}:\n{dump}"
    );

    assert!(
        rows.iter().any(|row| row_has_vlan(row, vlan)),
        "programmed MAC rows on {dev} are missing vlan {vlan}:\n{dump}"
    );
    assert!(
        rows.iter().any(|row| row.contains("master")
            && row_has_vlan(row, vlan)
            && row_has_ownership_marker(row)),
        "programmed MAC missing bridge-master row in vlan {vlan} on {dev}:\n{dump}"
    );
    assert!(
        rows.iter().any(|row| row.contains("self")
            && row_has_key_value(row, "dst", dst)
            && row_has_ownership_marker(row)),
        "programmed MAC missing VXLAN-self+dst row on {dev} (dst={dst}):\n{dump}"
    );
}

fn assert_vlan_remote_fdb_absent(dev: &str, mac: MacAddress, vlan: u16) {
    let dump = fdb_dump_for_dev(dev);
    let rows = fdb_rows_for_mac(&dump, mac);
    assert!(
        rows.is_empty(),
        "removed MAC still present on {dev} after vlan {vlan} delete:\n{dump}"
    );
}

#[tokio::test]
async fn linux_dataplane_programs_remote_mac_with_extern_learn() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let ns = NetnsFixture::create("program");
    let bridge = "br100";
    let vxlan = "vxlan100";
    let local_ip = "10.255.0.10";
    let remote_ip = "127.0.0.20";

    // Topology: dummy "lo" address binding for VXLAN local source +
    // bridge + VXLAN port (no learning, control-plane-owned FDB).
    ns.exec(
        "ip",
        &["addr", "add", &format!("{local_ip}/32"), "dev", "lo"],
    );
    ns.exec("ip", &["link", "add", "name", bridge, "type", "bridge"]);
    ns.exec("ip", &["link", "set", bridge, "up"]);
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "name",
            vxlan,
            "type",
            "vxlan",
            "id",
            "2000100",
            "local",
            local_ip,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    ns.exec("ip", &["link", "set", vxlan, "master", bridge]);
    ns.exec("ip", &["link", "set", vxlan, "up"]);

    // Pre-load a foreign static entry that must survive the drain.
    let foreign_mac = mac_str(mac(0x99));
    ns.exec(
        "bridge",
        &[
            "fdb",
            "add",
            &foreign_mac,
            "dev",
            vxlan,
            "dst",
            "127.0.0.99",
            "permanent",
        ],
    );

    // Run the dataplane test code inside the netns. We achieve this
    // by re-execing ourselves with a marker env var; the inner
    // invocation does the actual test work.
    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").is_ok();
    if !inner_marker {
        let exe = std::env::current_exe().expect("self-exe");
        let test_name = "linux_dataplane_programs_remote_mac_with_extern_learn";
        let status = Command::new("ip")
            .args(["netns", "exec", &ns.name])
            .arg(&exe)
            .args(["--exact", "--nocapture", test_name])
            .env("RUSTBGPD_NETNS_INNER", "1")
            .env("EVPN_LINUX_NETNS", "1")
            .status()
            .expect("spawn inner");
        assert!(status.success(), "inner test invocation failed");

        // After the inner test completes, verify the foreign entry
        // survived from the parent netns context.
        let foreign_dump = ns.exec("bridge", &["fdb", "show", "dev", vxlan]);
        assert!(
            foreign_dump.contains(&foreign_mac),
            "foreign static FDB entry was not preserved: {foreign_dump}"
        );
        return;
    }

    // ── inner: actually open netlink and program FDB. ──
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");

    // Build an EvpnInstanceTable matching the topology we created
    // and run probe() first. probe() refreshes the LinuxDataplane's
    // internal link cache, which apply() reads to resolve
    // (VNI -> VXLAN ifindex). Without this, apply() would hit
    // LinkNotFound because the cache is empty at startup.
    let mut bytes = [0u8; 8];
    bytes[2..4].copy_from_slice(&65001u16.to_be_bytes());
    bytes[4..8].copy_from_slice(&vni().as_u32().to_be_bytes());
    let mut table = EvpnInstanceTable::new();
    table
        .insert(
            EvpnInstance::new(
                vni(),
                RouteDistinguisher::new(bytes),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: vni().as_u32(),
                }],
                local_ip.parse::<IpAddr>().unwrap(),
                Some(bridge.to_string()),
                false,
            )
            .expect("EvpnInstance"),
        )
        .expect("insert");

    let probes = dp.probe(&table).await.expect("probe");
    match probes.get(vni()) {
        Some(InstanceProbe::Ready) => {}
        Some(other) => panic!("instance not Ready in real netns: {other:?}"),
        None => panic!("probe returned no result for VNI"),
    }

    let test_mac = mac(0x42);
    let dst: IpAddr = remote_ip.parse().unwrap();

    dp.apply(&DataplaneOp::AddRemoteFdb {
        vni: vni(),
        mac: test_mac,
        vlan: None,
        dst,
    })
    .await
    .expect("AddRemoteFdb");

    let after_add = run("bridge", &["fdb", "show", "dev", vxlan]).stdout;
    let after_add = String::from_utf8_lossy(&after_add);
    let mac_string = mac_str(test_mac);
    let mac_rows: Vec<&str> = after_add
        .lines()
        .filter(|l| l.to_lowercase().contains(&mac_string))
        .collect();
    assert!(
        !mac_rows.is_empty(),
        "programmed MAC missing from bridge fdb show:\n{after_add}"
    );

    // The kernel must produce TWO rows from one RTM_NEWNEIGH that
    // carries NTF_SELF | NTF_MASTER | NTF_EXT_LEARNED + dst:
    //
    //   1. bridge-master row: shows `master <bridge>` (no dst). Without
    //      this row the bridge would flood instead of unicasting through
    //      vxlanX — control plane works but data plane is wrong.
    //   2. VXLAN-self+dst row: shows `self` and `dst <remote>`. Without
    //      this row the VXLAN driver has no encap target for the MAC.
    //
    // Both rows must independently carry `extern_learn` (the kernel
    // propagates `NTF_EXT_LEARNED` to both legs of the combined-flag
    // RTM_NEWNEIGH). Asserting per-row rather than "any row" catches
    // regressions where extern_learn would be set on one leg only —
    // which would let kernel-learned entries spuriously match
    // rustbgpd-owned entries in the diff loop's classification.
    let extern_learn_or_offload = |l: &&str| l.contains("extern_learn") || l.contains("offload");
    let has_master_row_with_extern_learn = mac_rows
        .iter()
        .any(|l| l.contains("master") && extern_learn_or_offload(l));
    let has_self_dst_row_with_extern_learn = mac_rows
        .iter()
        .any(|l| l.contains("self") && l.contains(remote_ip) && extern_learn_or_offload(l));

    assert!(
        has_master_row_with_extern_learn,
        "programmed MAC missing the bridge-master row with extern_learn:\n{after_add}"
    );
    assert!(
        has_self_dst_row_with_extern_learn,
        "programmed MAC missing the VXLAN-self+dst row with extern_learn (dst={remote_ip}):\n{after_add}"
    );

    // Adopted reap: stale/claimed rows stay; exact and partial legs delete alone.
    macro_rules! reap_is {
        ($mac:expr, $dst:expr, $live:expr, $want:pat) => {
            assert!(matches!(
                dp.reap_remote_fdb(vni(), None, $mac, $dst, || $live).await,
                Ok($want)
            ));
        };
    }
    let other: IpAddr = "127.0.0.99".parse().unwrap();
    reap_is!(test_mac, Some(other), true, ReapOutcome::Replaced);
    reap_is!(test_mac, Some(dst), false, ReapOutcome::Deferred);
    reap_is!(test_mac, Some(dst), true, ReapOutcome::Removed);
    let master_only = mac(0x44);
    let cmd = format!(
        "bridge fdb add {} dev {vxlan} master extern_learn permanent",
        mac_str(master_only)
    );
    run("sh", &["-ec", &cmd]);
    reap_is!(master_only, None, true, ReapOutcome::Replaced);
    let self_only = mac(0x45);
    let cmd = format!(
        "bridge fdb add {} dev {vxlan} self dst 127.0.0.30 extern_learn permanent",
        mac_str(self_only)
    );
    run("sh", &["-ec", &cmd]);
    let self_dst: IpAddr = "127.0.0.30".parse().unwrap();
    reap_is!(self_only, Some(self_dst), true, ReapOutcome::Removed);
    let after_reap = dp.dump_snapshot().await.unwrap();
    assert!(
        after_reap.find_fdb(vni(), master_only).is_some(),
        "unstamped master was reaped"
    );
    for removed in [test_mac, self_only] {
        assert!(
            after_reap.find_fdb(vni(), removed).is_none(),
            "reap left {removed}"
        );
    }
    // Change only the VXLAN destination after the final dump. A delete
    // without NDA_DST would silently remove the replacement.
    let add_self = |verb, addr| {
        run(
            "bridge",
            &[
                "fdb",
                verb,
                &mac_str(self_only),
                "dev",
                vxlan,
                "self",
                "dst",
                addr,
                "extern_learn",
                "permanent",
            ],
        );
    };
    add_self("add", "127.0.0.30");
    dp.reap_remote_fdb(vni(), None, self_only, Some(self_dst), || {
        add_self("replace", "127.0.0.99");
        true
    })
    .await
    .unwrap();
    assert_eq!(
        dp.dump_snapshot()
            .await
            .unwrap()
            .find_fdb(vni(), self_only)
            .and_then(|row| row.dst),
        Some(other)
    );
    dp.apply(&DataplaneOp::AddRemoteFdb {
        vni: vni(),
        mac: test_mac,
        vlan: None,
        dst,
    })
    .await
    .unwrap();
    dp.apply(&DataplaneOp::RemoveRemoteFdb {
        vni: vni(),
        mac: test_mac,
        vlan: None,
        dst: Some(dst),
        nh_id: None,
    })
    .await
    .expect("RemoveRemoteFdb");

    let after_rem = run("bridge", &["fdb", "show", "dev", vxlan]).stdout;
    let after_rem = String::from_utf8_lossy(&after_rem);
    assert!(
        !after_rem.contains(&mac_str(test_mac)),
        "removed MAC still present:\n{after_rem}"
    );
}

#[tokio::test]
async fn linux_dataplane_programs_vlan_scoped_remote_mac_add_remove() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("vlan-fdb") {
        linux_dataplane_programs_vlan_scoped_remote_mac_add_remove_inner().await;
        return;
    }

    let ns = NetnsFixture::create("vlan-fdb");
    let local_ip = "10.255.0.10";
    setup_vlan_aware_vxlan_topology(&ns, local_ip);
    // A port without VLANs must not read as a gap in the VLAN list.
    ns.exec("ip", &["link", "add", "bare0", "type", "dummy"]);
    ns.exec("ip", &["link", "set", "bare0", "master", "brvlan"]);

    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "linux_dataplane_programs_vlan_scoped_remote_mac_add_remove";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "vlan-fdb")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn linux_dataplane_programs_vlan_scoped_remote_mac_add_remove_inner() {
    let local_ip = "10.255.0.10";
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let table = table_with_vlan_instances(local_ip);
    let probes = dp.probe(&table).await.expect("probe");
    for raw_vni in [100, 200] {
        let vni = EvpnInstanceId::new(raw_vni).unwrap();
        match probes.get(vni) {
            Some(InstanceProbe::Ready) => {}
            Some(other) => panic!("VNI {raw_vni} not Ready in real netns: {other:?}"),
            None => panic!("probe returned no result for VNI {raw_vni}"),
        }
    }

    let shared_mac = mac(0x72);
    let dst_vlan10 = "127.0.0.20";
    let dst_vlan20 = "127.0.0.30";

    dp.apply(&DataplaneOp::AddRemoteFdb {
        vni: EvpnInstanceId::new(100).unwrap(),
        mac: shared_mac,
        vlan: Some(10),
        dst: dst_vlan10.parse().unwrap(),
    })
    .await
    .expect("AddRemoteFdb vlan 10");
    assert_vlan_remote_fdb_present("vxlan100", shared_mac, 10, dst_vlan10);

    dp.apply(&DataplaneOp::AddRemoteFdb {
        vni: EvpnInstanceId::new(200).unwrap(),
        mac: shared_mac,
        vlan: Some(20),
        dst: dst_vlan20.parse().unwrap(),
    })
    .await
    .expect("AddRemoteFdb vlan 20");
    assert_vlan_remote_fdb_present("vxlan200", shared_mac, 20, dst_vlan20);

    // Every VLAN-scoped row returned by dump_snapshot must match lookup_remote_fdb.
    let snapshot = dp.dump_snapshot().await.expect("VLAN dump_snapshot");
    assert!(snapshot.fdb_len() >= 2);
    for ((row_vni, row_mac), row) in snapshot.iter_fdb() {
        let looked = dp
            .lookup_remote_fdb(row_vni, row_mac, row.vlan)
            .await
            .expect("VLAN lookup_remote_fdb");
        assert_eq!(
            looked.as_ref(),
            Some(row),
            "VLAN lookup_remote_fdb must match dump_snapshot for ({row_vni:?}, {:?}, {row_mac})",
            row.vlan
        );
    }

    dp.apply(&DataplaneOp::RemoveRemoteFdb {
        vni: EvpnInstanceId::new(100).unwrap(),
        mac: shared_mac,
        vlan: Some(10),
        dst: Some(dst_vlan10.parse().unwrap()),
        nh_id: None,
    })
    .await
    .expect("RemoveRemoteFdb vlan 10");

    assert_vlan_remote_fdb_absent("vxlan100", shared_mac, 10);
    assert_vlan_remote_fdb_present("vxlan200", shared_mac, 20, dst_vlan20);
    assert_eq!(
        dp.lookup_remote_fdb(EvpnInstanceId::new(100).unwrap(), shared_mac, Some(10))
            .await
            .expect("VLAN 10 absent lookup_remote_fdb"),
        None
    );

    dp.apply(&DataplaneOp::RemoveRemoteFdb {
        vni: EvpnInstanceId::new(200).unwrap(),
        mac: shared_mac,
        vlan: Some(20),
        dst: Some(dst_vlan20.parse().unwrap()),
        nh_id: None,
    })
    .await
    .expect("RemoveRemoteFdb vlan 20");
    assert_vlan_remote_fdb_absent("vxlan200", shared_mac, 20);

    // A port or bridge that really has no VLANs is a verdict, not an
    // unreadable list.
    let vni = EvpnInstanceId::new(100).unwrap();
    let del = |vid, dev: &[&str]| {
        run(
            "bridge",
            &[&["vlan", "del", "vid", vid, "dev"], dev].concat(),
        );
    };
    for (bridge_too, want) in [
        (false, "has no VLAN inventory"),
        (true, "does not carry VLAN 10"),
    ] {
        if bridge_too {
            del("10", &["brvlan", "self"]);
            del("20", &["brvlan", "self"]);
        } else {
            del("10", &["vxlan100"]);
        }
        let probes = dp.probe(&table).await.expect("probe without VLANs");
        match probes.get(vni) {
            Some(InstanceProbe::NotReady { reason }) if reason.contains(want) => {}
            other => panic!("want {want:?}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn linux_dataplane_attributes_vlan_local_mac_observations() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("vlan-local-mac") {
        linux_dataplane_attributes_vlan_local_mac_observations_inner().await;
        return;
    }

    let ns = NetnsFixture::create("vlan-local-mac");
    let local_ip = "10.255.0.10";
    setup_vlan_aware_vxlan_topology(&ns, local_ip);
    setup_vlan_access_port(&ns);

    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "linux_dataplane_attributes_vlan_local_mac_observations";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "vlan-local-mac")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn linux_dataplane_attributes_vlan_local_mac_observations_inner() {
    let local_ip = "10.255.0.10";
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let mut rx = dp.take_local_mac_rx().expect("local MAC receiver");
    let table = table_with_vlan_instances(local_ip);
    let probes = dp.probe(&table).await.expect("probe");
    for raw_vni in [100, 200] {
        let vni = EvpnInstanceId::new(raw_vni).unwrap();
        match probes.get(vni) {
            Some(InstanceProbe::Ready) => {}
            Some(other) => panic!("VNI {raw_vni} not Ready in real netns: {other:?}"),
            None => panic!("probe returned no result for VNI {raw_vni}"),
        }
    }

    let shared_mac = mac(0x63);
    let shared_mac_str = mac_str(shared_mac);
    run(
        "bridge",
        &[
            "fdb",
            "add",
            &shared_mac_str,
            "dev",
            "swp1",
            "master",
            "vlan",
            "10",
            "static",
        ],
    );
    expect_learned(&mut rx, 100, shared_mac).await;

    run(
        "bridge",
        &[
            "fdb",
            "add",
            &shared_mac_str,
            "dev",
            "swp1",
            "master",
            "vlan",
            "20",
            "static",
        ],
    );
    expect_learned(&mut rx, 200, shared_mac).await;

    let foreign_vlan_mac = mac(0x64);
    run(
        "bridge",
        &[
            "fdb",
            "add",
            &mac_str(foreign_vlan_mac),
            "dev",
            "swp1",
            "master",
            "vlan",
            "30",
            "static",
        ],
    );
    expect_no_observation(&mut rx).await;
}

#[tokio::test]
async fn linux_dataplane_attributes_vlan_mac_ip_observations() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("vlan-mac-ip") {
        linux_dataplane_attributes_vlan_mac_ip_observations_inner().await;
        return;
    }

    let ns = NetnsFixture::create("vlan-mac-ip");
    let local_ip = "10.255.0.10";
    setup_vlan_aware_vxlan_topology(&ns, local_ip);
    setup_vlan_upper_devices(&ns);

    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "linux_dataplane_attributes_vlan_mac_ip_observations";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "vlan-mac-ip")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn linux_dataplane_attributes_vlan_mac_ip_observations_inner() {
    let local_ip = "10.255.0.10";
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let mut rx = dp.take_local_mac_rx().expect("local MAC receiver");
    let table = table_with_vlan_instances(local_ip);
    let probes = dp.probe(&table).await.expect("probe");
    for raw_vni in [100, 200] {
        let vni = EvpnInstanceId::new(raw_vni).unwrap();
        match probes.get(vni) {
            Some(InstanceProbe::Ready) => {}
            Some(other) => panic!("VNI {raw_vni} not Ready in real netns: {other:?}"),
            None => panic!("probe returned no result for VNI {raw_vni}"),
        }
    }

    let shared_mac = mac(0x65);
    let shared_ip: IpAddr = "192.0.2.65".parse().unwrap();
    let shared_mac_str = mac_str(shared_mac);
    let shared_ip_str = shared_ip.to_string();

    run(
        "ip",
        &[
            "neigh",
            "replace",
            &shared_ip_str,
            "lladdr",
            &shared_mac_str,
            "dev",
            "brvlan.10",
            "nud",
            "reachable",
        ],
    );
    expect_ip_added(&mut rx, 100, shared_mac, shared_ip).await;

    run(
        "ip",
        &[
            "neigh",
            "replace",
            &shared_ip_str,
            "lladdr",
            &shared_mac_str,
            "dev",
            "brvlan.20",
            "nud",
            "reachable",
        ],
    );
    expect_ip_added(&mut rx, 200, shared_mac, shared_ip).await;

    // Rebind the IP to a new MAC on the VNI 100 upper. The kernel
    // updates the row in place with one RTM_NEWNEIGH and no delete;
    // the observation layer must surface the displaced MAC first.
    let rebound_mac = mac(0x67);
    run(
        "ip",
        &[
            "neigh",
            "replace",
            &shared_ip_str,
            "lladdr",
            &mac_str(rebound_mac),
            "dev",
            "brvlan.10",
            "nud",
            "reachable",
        ],
    );
    expect_ip_rebound(&mut rx, 100, shared_mac, rebound_mac, shared_ip).await;

    run(
        "ip",
        &[
            "neigh",
            "replace",
            "192.0.2.66",
            "lladdr",
            &mac_str(mac(0x66)),
            "dev",
            "brvlan",
            "nud",
            "reachable",
        ],
    );
    expect_no_observation(&mut rx).await;

    run(
        "ip",
        &[
            "-6",
            "neigh",
            "replace",
            "2001:db8::66",
            "lladdr",
            &mac_str(mac(0x66)),
            "dev",
            "brvlan",
            "nud",
            "reachable",
        ],
    );
    expect_no_observation(&mut rx).await;
}

#[tokio::test]
async fn linux_dataplane_peer_sync_local_fdb_forwards_with_flood_off() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok("peer-sync") {
        peer_sync_local_fdb_inner().await;
        return;
    }
    let ns = NetnsFixture::create("peer-sync");
    setup_vlan_aware_vxlan_topology(&ns, "10.255.0.10");
    setup_vlan_access_port(&ns);
    setup_vlan_upper_devices(&ns);
    ns.exec(
        "bridge",
        &[
            "link",
            "set",
            "dev",
            "swp1",
            "flood",
            "off",
            "mcast_flood",
            "off",
            "bcast_flood",
            "off",
        ],
    );
    ns.exec("ip", &["addr", "add", "192.0.2.1/24", "dev", "brvlan.10"]);
    ns.exec(
        "ip",
        &[
            "neigh",
            "replace",
            "192.0.2.2",
            "lladdr",
            &mac_str(mac(0x79)),
            "nud",
            "permanent",
            "dev",
            "brvlan.10",
        ],
    );
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "linux_dataplane_peer_sync_local_fdb_forwards_with_flood_off",
        ])
        .env("RUSTBGPD_NETNS_INNER", "peer-sync")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .unwrap();
    assert!(status.success());
}

async fn peer_sync_local_fdb_inner() {
    let mut dp = LinuxDataplane::connect().await.unwrap();
    let instances = table_with_vlan_instances("10.255.0.10");
    assert_eq!(
        dp.probe(&instances)
            .await
            .expect("probe")
            .get(EvpnInstanceId::new(100).unwrap()),
        Some(&InstanceProbe::Ready)
    );
    let snapshot = dp.dump_snapshot().await.unwrap();
    let ifindex = snapshot.bridge_ports["swp1"].ifindex;
    let m = mac(0x79);
    let vni100 = EvpnInstanceId::new(100).unwrap();
    let key = (vni100, Some(10), m);
    let add = DataplaneOp::AddPeerSyncFdb {
        vni: vni100,
        mac: m,
        vlan: Some(10),
        ifindex,
    };
    let remove = DataplaneOp::RemovePeerSyncFdb {
        vni: vni100,
        mac: m,
        vlan: Some(10),
        ifindex,
    };
    run("tc", &["qdisc", "add", "dev", "swp1", "clsact"]);
    run(
        "tc",
        &[
            "filter",
            "add",
            "dev",
            "swp1",
            "egress",
            "protocol",
            "all",
            "pref",
            "1",
            "flower",
            "dst_mac",
            &mac_str(m),
            "action",
            "pass",
        ],
    );
    let sent_to_ce = || -> u64 {
        let output = run("tc", &["-s", "filter", "show", "dev", "swp1", "egress"]);
        let text = String::from_utf8(output.stdout).unwrap();
        text.lines()
            .find(|line| line.trim_start().starts_with("Sent "))
            .unwrap()
            .split_whitespace()
            .nth(3)
            .unwrap()
            .parse()
            .unwrap()
    };
    let send_frame = || {
        // A permanent neighbor avoids ARP; the CE has no IP and never replies.
        let output = Command::new("ping")
            .args(["-c", "1", "-W", "1", "-I", "brvlan.10", "192.0.2.2"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
    };
    let before = sent_to_ce();
    send_frame();
    assert_eq!(
        sent_to_ce(),
        before,
        "unknown unicast is blocked by non-DF flood off"
    );
    dp.apply(&add).await.unwrap();
    let row = dp.dump_snapshot().await.unwrap().local_fdb[&key].clone();
    assert_eq!(row.0, ifindex);
    assert!(row.1.is_extern_learned());
    assert!(row.1.dst.is_none() && row.1.nh_id.is_none() && !row.1.flags.self_flag);
    send_frame();
    assert_eq!(
        sent_to_ce(),
        before + 1,
        "peer-sync row forwards known unicast with flood off"
    );
    dp.apply(&remove).await.unwrap();
    send_frame();
    assert_eq!(
        sent_to_ce(),
        before + 1,
        "withdrawal restores the missing-row control"
    );

    // A stale planned add or remove must preserve a row already taken over.
    for state in ["dynamic", "static"] {
        run(
            "bridge",
            &[
                "fdb",
                "add",
                &mac_str(m),
                "dev",
                "swp1",
                "master",
                "vlan",
                "10",
                state,
            ],
        );
        assert!(dp.apply(&add).await.is_err());
        dp.apply(&remove).await.unwrap();
        assert!(
            !dp.dump_snapshot().await.unwrap().local_fdb[&key]
                .1
                .is_extern_learned()
        );
        run(
            "bridge",
            &[
                "fdb",
                "del",
                &mac_str(m),
                "dev",
                "swp1",
                "master",
                "vlan",
                "10",
            ],
        );
    }

    // A second local VLAN retains its independent peer-sync row.
    let vni200 = EvpnInstanceId::new(200).unwrap();
    dp.apply(&DataplaneOp::AddPeerSyncFdb {
        vni: vni200,
        mac: m,
        vlan: Some(20),
        ifindex,
    })
    .await
    .unwrap();
    dp.apply(&add).await.unwrap();
    dp.apply(&remove).await.unwrap();
    assert!(
        dp.dump_snapshot()
            .await
            .unwrap()
            .local_fdb
            .contains_key(&(vni200, Some(20), m))
    );
    peer_sync_legacy_vlan_guard(&mut dp, instances).await;
}

async fn peer_sync_legacy_vlan_guard(dp: &mut LinuxDataplane, mut instances: EvpnInstanceTable) {
    run("ip", &["link", "add", "brlegacy", "type", "bridge"]);
    run("ip", &["link", "add", "eslegacy", "type", "dummy"]);
    run(
        "ip",
        &[
            "link",
            "add",
            "vxlegacy",
            "type",
            "vxlan",
            "id",
            "300",
            "local",
            "10.255.0.10",
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    for name in ["eslegacy", "vxlegacy"] {
        run("ip", &["link", "set", name, "master", "brlegacy"]);
        run("ip", &["link", "set", name, "up"]);
    }
    run("ip", &["link", "set", "brlegacy", "up"]);
    let v = EvpnInstanceId::new(300).unwrap();
    instances
        .insert(
            EvpnInstance::new(
                v,
                rd_for(v),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 300,
                }],
                "10.255.0.10".parse().unwrap(),
                Some("brlegacy".into()),
                false,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        dp.probe(&instances).await.expect("probe").get(v),
        Some(&InstanceProbe::Ready)
    );
    let ifindex = dp.dump_snapshot().await.unwrap().bridge_ports["eslegacy"].ifindex;
    peer_sync_legacy_reconciliation(dp, &instances, v, ifindex).await;
    let m = mac(0x7a);
    let add = DataplaneOp::AddPeerSyncFdb {
        vni: v,
        mac: m,
        vlan: None,
        ifindex,
    };
    let remove = DataplaneOp::RemovePeerSyncFdb {
        vni: v,
        mac: m,
        vlan: None,
        ifindex,
    };
    dp.apply(&add).await.unwrap();
    let rows = dp.dump_snapshot().await.unwrap().local_fdb;
    for vlan in [None, Some(1)] {
        assert!(rows[&(v, vlan, m)].1.is_extern_learned());
    }
    // Legacy VLAN-zero requests also affect the port's default PVID row.
    run(
        "bridge",
        &[
            "fdb",
            "del",
            &mac_str(m),
            "dev",
            "eslegacy",
            "master",
            "vlan",
            "1",
        ],
    );
    run(
        "bridge",
        &[
            "fdb",
            "add",
            &mac_str(m),
            "dev",
            "eslegacy",
            "master",
            "vlan",
            "1",
            "static",
        ],
    );
    assert!(
        dp.apply(&remove).await.is_err(),
        "legacy delete must not erase a foreign PVID sibling"
    );
    assert!(
        !dp.dump_snapshot().await.unwrap().local_fdb[&(v, Some(1), m)]
            .1
            .is_extern_learned()
    );
    // Delete both rows explicitly as the test's owner, then leave only foreign PVID 1.
    run(
        "bridge",
        &["fdb", "del", &mac_str(m), "dev", "eslegacy", "master"],
    );
    run(
        "bridge",
        &[
            "fdb",
            "add",
            &mac_str(m),
            "dev",
            "eslegacy",
            "master",
            "vlan",
            "1",
            "dynamic",
        ],
    );
    assert!(
        dp.apply(&add).await.is_err(),
        "legacy add must not replace a foreign PVID sibling"
    );
    assert!(
        !dp.dump_snapshot().await.unwrap().local_fdb[&(v, Some(1), m)]
            .1
            .is_extern_learned()
    );
}

/// Exercise the actor against actual partial kernel sets, including startup adoption.
async fn peer_sync_legacy_reconciliation(
    dp: &mut LinuxDataplane,
    instances: &EvpnInstanceTable,
    vni: EvpnInstanceId,
    ifindex: u32,
) {
    use std::sync::Arc;

    use rustbgpd_evpn::{DataplaneIntent, RemoteMacTable};
    use rustbgpd_evpn_linux::{ReconcileActor, ReconcileActorConfig};
    use tokio::sync::{mpsc, watch};
    use tokio_util::sync::CancellationToken;

    let m = mac(0x7b);
    for missing in [None, Some(1)] {
        dp.apply(&DataplaneOp::AddPeerSyncFdb {
            vni,
            mac: m,
            vlan: None,
            ifindex,
        })
        .await
        .unwrap();
        if missing.is_none() {
            // Unscoped DEL removes the complete pair on Linux. Explicitly stage
            // a marked VLAN 1 orphan; never assume DEL leaves that sibling.
            run(
                "bridge",
                &["fdb", "del", &mac_str(m), "dev", "eslegacy", "master"],
            );
            run(
                "bridge",
                &[
                    "fdb",
                    "add",
                    &mac_str(m),
                    "dev",
                    "eslegacy",
                    "master",
                    "vlan",
                    "1",
                    "extern_learn",
                ],
            );
        } else {
            run(
                "bridge",
                &[
                    "fdb",
                    "del",
                    &mac_str(m),
                    "dev",
                    "eslegacy",
                    "master",
                    "vlan",
                    "1",
                ],
            );
        }
        eprintln!(
            "raw partial FDB: {}",
            String::from_utf8(run("bridge", &["-j", "fdb", "show", "dev", "eslegacy"]).stdout)
                .unwrap()
        );
        let before = dp.dump_snapshot().await.unwrap();
        assert!(!before.local_fdb.contains_key(&(vni, missing, m)));
        let remaining = if missing.is_none() { Some(1) } else { None };
        assert!(before.local_fdb[&(vni, remaining, m)].1.is_extern_learned());
        eprintln!(
            "peer-sync partial set before repair: missing={missing:?} rows={:?}",
            before.local_fdb
        );

        let mut desired = RemoteMacTable::new();
        desired.set_peer_sync_fdb(vni, m, "eslegacy".into());
        if missing.is_none() {
            peer_sync_partial_plan_preserves_takeover(dp, instances, &desired, vni, m).await;
        }
        let mut intent = DataplaneIntent::empty();
        intent.generation = 1;
        intent.instances = Arc::new(instances.clone());
        intent.remote_macs = Arc::new(desired);
        let (_intent_tx, intent_rx) = watch::channel(Arc::new(intent));
        let (report_tx, mut report_rx) = mpsc::channel(16);
        let shutdown = CancellationToken::new();
        let actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            LinuxDataplane::connect().await.unwrap(),
            intent_rx,
            report_tx,
            shutdown.clone(),
        );
        let task = tokio::spawn(actor.run());
        let report = tokio::time::timeout(Duration::from_secs(5), report_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(report.intent_generation, 1);
        assert!(report.failed.is_empty(), "{report:?}");
        eprintln!(
            "raw repaired FDB: {}",
            String::from_utf8(run("bridge", &["-j", "fdb", "show", "dev", "eslegacy"]).stdout)
                .unwrap()
        );
        let after = dp.dump_snapshot().await.unwrap();
        for vlan in [None, Some(1)] {
            let (port, row) = &after.local_fdb[&(vni, vlan, m)];
            assert_eq!(*port, ifindex);
            assert!(row.is_extern_learned());
        }
        eprintln!(
            "peer-sync complete set after repair: missing={missing:?} rows={:?}",
            after.local_fdb
        );
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        let drained = dp.dump_snapshot().await.unwrap();
        assert!(
            !drained
                .local_fdb
                .keys()
                .any(|(v, _, mac)| *v == vni && *mac == m)
        );
    }
}

/// A takeover after planning must survive the real backend's fresh guards.
async fn peer_sync_partial_plan_preserves_takeover(
    dp: &mut LinuxDataplane,
    instances: &EvpnInstanceTable,
    desired: &rustbgpd_evpn::RemoteMacTable,
    vni: EvpnInstanceId,
    m: MacAddress,
) {
    use rustbgpd_evpn_linux::group_state::GroupOwnedMap;
    use rustbgpd_evpn_linux::{OwnedSet, compute_diff};

    let probes = dp.probe(instances).await.expect("probe");
    let plan = compute_diff(
        desired,
        &dp.dump_snapshot().await.unwrap(),
        &OwnedSet::new(),
        &probes,
        &GroupOwnedMap::new(),
        instances,
    );
    assert!(matches!(
        plan.ops.as_slice(),
        [
            DataplaneOp::RemovePeerSyncFdb { vlan: Some(1), .. },
            DataplaneOp::AddPeerSyncFdb { vlan: None, .. },
        ]
    ));
    for state in ["dynamic", "static"] {
        run(
            "bridge",
            &[
                "fdb",
                "del",
                &mac_str(m),
                "dev",
                "eslegacy",
                "master",
                "vlan",
                "1",
            ],
        );
        run(
            "bridge",
            &[
                "fdb",
                "add",
                &mac_str(m),
                "dev",
                "eslegacy",
                "master",
                "vlan",
                "1",
                state,
            ],
        );
        let foreign = dp.dump_snapshot().await.unwrap().local_fdb;
        assert!(!foreign[&(vni, Some(1), m)].1.is_extern_learned());
        dp.apply(&plan.ops[0]).await.unwrap();
        assert!(dp.apply(&plan.ops[1]).await.is_err());
        assert_eq!(dp.dump_snapshot().await.unwrap().local_fdb, foreign);
        eprintln!(
            "raw preserved post-plan {state} FDB: {}",
            String::from_utf8(run("bridge", &["-j", "fdb", "show", "dev", "eslegacy"]).stdout)
                .unwrap()
        );
    }
    run(
        "bridge",
        &[
            "fdb",
            "del",
            &mac_str(m),
            "dev",
            "eslegacy",
            "master",
            "vlan",
            "1",
        ],
    );
    run(
        "bridge",
        &[
            "fdb",
            "add",
            &mac_str(m),
            "dev",
            "eslegacy",
            "master",
            "vlan",
            "1",
            "extern_learn",
        ],
    );
}

async fn drain_expect_no_learned(
    rx: &mut tokio::sync::mpsc::Receiver<LocalMacEvent>,
    context: &str,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
    while let Ok(Some(obs)) = tokio::time::timeout_at(deadline, rx.recv()).await {
        assert!(
            !matches!(obs.observation, LocalMacObservation::Learned { .. }),
            "{context}: unexpected Learned observation {obs:?}"
        );
    }
}

async fn expect_aged(
    rx: &mut tokio::sync::mpsc::Receiver<LocalMacEvent>,
    expected_vni: u32,
    expected_mac: MacAddress,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let obs = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .unwrap_or_else(|_| {
                panic!("timed out waiting for Aged vni={expected_vni} mac={expected_mac}")
            })
            .expect("local MAC observation channel closed");
        if matches!(
            obs.observation,
            LocalMacObservation::Aged { vni, mac }
                if vni.as_u32() == expected_vni && mac == expected_mac
        ) {
            return;
        }
    }
}

async fn expect_no_aged_for(
    rx: &mut tokio::sync::mpsc::Receiver<LocalMacEvent>,
    vni_raw: u32,
    mac_addr: MacAddress,
    context: &str,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
    while let Ok(Some(obs)) = tokio::time::timeout_at(deadline, rx.recv()).await {
        assert!(
            !matches!(
                obs.observation,
                LocalMacObservation::Aged { vni, mac }
                    if vni.as_u32() == vni_raw && mac == mac_addr
            ),
            "{context}: unexpected Aged observation {obs:?}"
        );
    }
}

fn send_ethernet_frame(dev: &str, src_mac: &str) {
    let script = format!(
        "import socket; s=socket.socket(socket.AF_PACKET, socket.SOCK_RAW); \
         s.bind(({dev:?}, 0)); \
         s.send(bytes.fromhex('ffffffffffff') + bytes.fromhex({src_mac:?}.replace(':','')) + b'\\x08\\x06' + b'\\x00'*46); \
         s.close()"
    );
    run("python3", &["-c", &script]);
}

#[tokio::test]
async fn linux_dataplane_ignores_port_permanent_macs_in_vlan_unaware_and_aware_bridges() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("port-permanent-macs") {
        linux_dataplane_ignores_port_permanent_macs_inner().await;
        return;
    }

    let ns = NetnsFixture::create("port-perm-macs");
    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "linux_dataplane_ignores_port_permanent_macs_in_vlan_unaware_and_aware_bridges";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "port-permanent-macs")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn linux_dataplane_ignores_port_permanent_macs_inner() {
    let local_ip = "10.255.0.10";
    run("ip", &["link", "set", "lo", "up"]);
    run(
        "ip",
        &["addr", "add", &format!("{local_ip}/32"), "dev", "lo"],
    );

    // 1. VLAN-unaware bridge (vlan_filtering=0) that inherits its MAC from ports.
    run(
        "ip",
        &[
            "link",
            "add",
            "br100",
            "type",
            "bridge",
            "vlan_filtering",
            "0",
        ],
    );
    run(
        "ip",
        &[
            "link",
            "add",
            "vxlan100",
            "type",
            "vxlan",
            "id",
            "100",
            "local",
            local_ip,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan100", "master", "br100"]);
    run(
        "ip",
        &[
            "link", "add", "veth0", "type", "veth", "peer", "name", "host0",
        ],
    );
    run(
        "ip",
        &["link", "set", "veth0", "address", "02:aa:00:00:00:01"],
    );
    run("ip", &["link", "set", "veth0", "master", "br100"]);
    run("ip", &["link", "set", "br100", "up"]);
    run("ip", &["link", "set", "vxlan100", "up"]);
    run("ip", &["link", "set", "veth0", "up"]);
    run("ip", &["link", "set", "host0", "addrgenmode", "none"]);
    run("ip", &["link", "set", "host0", "up"]);

    // 2. VLAN-aware bridge (vlan_filtering=1) that inherits its MAC from ports.
    run(
        "ip",
        &[
            "link",
            "add",
            "brvlan",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    );
    run(
        "bridge",
        &["vlan", "add", "vid", "10", "dev", "brvlan", "self"],
    );
    run(
        "ip",
        &[
            "link",
            "add",
            "vxlan200",
            "type",
            "vxlan",
            "id",
            "200",
            "local",
            local_ip,
            "dstport",
            "4790",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan200", "master", "brvlan"]);
    run(
        "bridge",
        &[
            "vlan", "add", "vid", "10", "dev", "vxlan200", "pvid", "untagged",
        ],
    );
    run(
        "ip",
        &[
            "link", "add", "veth1", "type", "veth", "peer", "name", "host1",
        ],
    );
    run(
        "ip",
        &["link", "set", "veth1", "address", "02:bb:00:00:00:01"],
    );
    run("ip", &["link", "set", "veth1", "master", "brvlan"]);
    run(
        "bridge",
        &[
            "vlan", "add", "vid", "10", "dev", "veth1", "pvid", "untagged",
        ],
    );
    run("ip", &["link", "set", "brvlan", "up"]);
    run("ip", &["link", "set", "vxlan200", "up"]);
    run("ip", &["link", "set", "veth1", "up"]);
    run("ip", &["link", "set", "host1", "addrgenmode", "none"]);
    run("ip", &["link", "set", "host1", "up"]);

    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let mut rx = dp.take_local_mac_rx().expect("local MAC receiver");
    let mut table = EvpnInstanceTable::new();
    let vni100 = EvpnInstanceId::new(100).unwrap();
    table
        .insert(
            EvpnInstance::new(
                vni100,
                rd_for(vni100),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 100,
                }],
                local_ip.parse::<IpAddr>().unwrap(),
                Some("br100".to_string()),
                false,
            )
            .expect("EvpnInstance 100"),
        )
        .expect("insert 100");
    let vni200 = EvpnInstanceId::new(200).unwrap();
    table
        .insert(
            EvpnInstance::new(
                vni200,
                rd_for(vni200),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 200,
                }],
                local_ip.parse::<IpAddr>().unwrap(),
                Some("brvlan".to_string()),
                false,
            )
            .expect("EvpnInstance 200")
            .with_bridge_vlan(Some(BridgeVlan::new(10).unwrap())),
        )
        .expect("insert 200");
    let probes = dp.probe(&table).await.expect("probe");
    assert_eq!(probes.get(vni100), Some(&InstanceProbe::Ready));
    assert_eq!(probes.get(vni200), Some(&InstanceProbe::Ready));

    // --- VLAN-unaware bridge (VNI 100) ---
    // Join ac1, change its MAC, detach & re-attach (bridge inherits address),
    // and add default-permanent master row: none may emit Learned.
    run("ip", &["link", "add", "ac1", "type", "dummy"]);
    run(
        "ip",
        &["link", "set", "ac1", "address", "02:aa:00:00:00:02"],
    );
    run("ip", &["link", "set", "ac1", "master", "br100"]);
    run("ip", &["link", "set", "ac1", "up"]);
    let _ = dp.probe(&table).await.expect("probe after ac1 join");
    run(
        "ip",
        &["link", "set", "ac1", "address", "02:aa:00:00:00:03"],
    );
    run("ip", &["link", "set", "ac1", "nomaster"]);
    run("ip", &["link", "set", "ac1", "master", "br100"]);
    let _ = dp.probe(&table).await.expect("probe after ac1 rejoin");
    run(
        "bridge",
        &["fdb", "add", "02:aa:00:00:00:04", "dev", "ac1", "master"],
    );
    drain_expect_no_learned(&mut rx, "vlan_filtering=0 port join/change/leave/permanent").await;

    // Dynamic host learn on veth0 (vlan=None) MUST emit Learned.
    let dyn_mac_0 = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x01]);
    send_ethernet_frame("host0", "02:ee:00:00:00:01");
    expect_learned(&mut rx, 100, dyn_mac_0).await;

    // Permanent entry on vlan 1 coexists with vlan=None dynamic host: must NOT withdraw!
    run(
        "bridge",
        &[
            "fdb",
            "add",
            "02:ee:00:00:00:01",
            "dev",
            "ac1",
            "vlan",
            "1",
            "master",
        ],
    );
    expect_no_aged_for(&mut rx, 100, dyn_mac_0, "vlan_filtering=0 vlan 1 permanent").await;

    // NTF_SELF NIC filter on veth0 must neither learn nor withdraw the live host.
    run(
        "bridge",
        &["fdb", "add", "02:ee:00:00:00:01", "dev", "veth0", "self"],
    );
    run(
        "bridge",
        &["fdb", "del", "02:ee:00:00:00:01", "dev", "veth0", "self"],
    );
    expect_no_aged_for(&mut rx, 100, dyn_mac_0, "vlan_filtering=0 self filter").await;

    // Replacing the learned vlan=None key with permanent MUST withdraw as Aged.
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            "02:ee:00:00:00:01",
            "dev",
            "veth0",
            "master",
        ],
    );
    expect_aged(&mut rx, 100, dyn_mac_0).await;
    // Unscoped `replace` on vlan_filtering=0 also notifies vlan=1 permanent;
    // drain that duplicate Aged before checking the next Learned event.
    drain_expect_no_learned(
        &mut rx,
        "vlan_filtering=0 replace trailing vlan=1 permanent",
    )
    .await;

    // `master static` (NUD_NOARP) still advertises and withdraws cleanly.
    let static_mac_0 = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x02]);
    run(
        "bridge",
        &[
            "fdb",
            "add",
            "02:ee:00:00:00:02",
            "dev",
            "veth0",
            "master",
            "static",
        ],
    );
    expect_learned(&mut rx, 100, static_mac_0).await;
    run(
        "bridge",
        &["fdb", "del", "02:ee:00:00:00:02", "dev", "veth0", "master"],
    );
    expect_aged(&mut rx, 100, static_mac_0).await;

    // --- VLAN-aware bridge (VNI 200, VLAN 10) ---
    run("ip", &["link", "add", "ac2", "type", "dummy"]);
    run(
        "ip",
        &["link", "set", "ac2", "address", "02:bb:00:00:00:02"],
    );
    run("ip", &["link", "set", "ac2", "master", "brvlan"]);
    run(
        "bridge",
        &["vlan", "add", "vid", "10", "dev", "ac2", "pvid", "untagged"],
    );
    run("ip", &["link", "set", "ac2", "up"]);
    let _ = dp.probe(&table).await.expect("probe after ac2 join");
    run(
        "ip",
        &["link", "set", "ac2", "address", "02:bb:00:00:00:03"],
    );
    run("ip", &["link", "set", "ac2", "nomaster"]);
    run("ip", &["link", "set", "ac2", "master", "brvlan"]);
    run(
        "bridge",
        &["vlan", "add", "vid", "10", "dev", "ac2", "pvid", "untagged"],
    );
    let _ = dp.probe(&table).await.expect("probe after ac2 rejoin");
    run(
        "bridge",
        &[
            "fdb",
            "add",
            "02:bb:00:00:00:04",
            "dev",
            "ac2",
            "vlan",
            "10",
            "master",
        ],
    );
    drain_expect_no_learned(&mut rx, "vlan_filtering=1 port join/change/leave/permanent").await;

    // Dynamic host learn on veth1 (vid 10) MUST emit Learned, then replace -> Aged.
    let dyn_mac_1 = MacAddress::new([0x02, 0xff, 0x00, 0x00, 0x00, 0x01]);
    send_ethernet_frame("host1", "02:ff:00:00:00:01");
    expect_learned(&mut rx, 200, dyn_mac_1).await;
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            "02:ff:00:00:00:01",
            "dev",
            "veth1",
            "vlan",
            "10",
            "master",
        ],
    );
    expect_aged(&mut rx, 200, dyn_mac_1).await;

    // `vlan 10 master static` (NUD_NOARP) still advertises and withdraws cleanly.
    let static_mac_1 = MacAddress::new([0x02, 0xff, 0x00, 0x00, 0x00, 0x02]);
    run(
        "bridge",
        &[
            "fdb",
            "add",
            "02:ff:00:00:00:02",
            "dev",
            "veth1",
            "vlan",
            "10",
            "master",
            "static",
        ],
    );
    expect_learned(&mut rx, 200, static_mac_1).await;
    run(
        "bridge",
        &[
            "fdb",
            "del",
            "02:ff:00:00:00:02",
            "dev",
            "veth1",
            "vlan",
            "10",
            "master",
        ],
    );
    expect_aged(&mut rx, 200, static_mac_1).await;
}

/// Changing an instance's bridge VLAN withdraws a host only on the old VLAN
/// and advertises one only on the new one; a host on both stays.
#[tokio::test]
async fn linux_dataplane_follows_a_bridge_vlan_reload() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok("vlan-reload") {
        linux_dataplane_follows_a_bridge_vlan_reload_inner().await;
        return;
    }
    let ns = NetnsFixture::create("vlan-reload");
    setup_vlan_aware_vxlan_topology(&ns, "10.255.0.10");
    setup_vlan_access_port(&ns);
    ns.exec("bridge", &["vlan", "add", "vid", "30", "dev", "vxlan100"]);
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "linux_dataplane_follows_a_bridge_vlan_reload",
        ])
        .env("RUSTBGPD_NETNS_INNER", "vlan-reload")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .unwrap();
    assert!(status.success(), "inner vlan-reload test failed");
}

async fn linux_dataplane_follows_a_bridge_vlan_reload_inner() {
    let local_ip = "10.255.0.10";
    let macs = [0x71, 0x72, 0x73].map(mac);
    for (mac, vlan) in [
        (macs[0], "10"),
        (macs[1], "30"),
        (macs[2], "10"),
        (macs[2], "30"),
    ] {
        run(
            "bridge",
            &[
                "fdb",
                "add",
                &mac_str(mac),
                "dev",
                "swp1",
                "master",
                "vlan",
                vlan,
                "static",
            ],
        );
    }
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("LinuxDataplane::connect");
    let reader = dp.take_local_host_reader().expect("local host reader");
    let table = |vlan: u32| {
        let mut table = EvpnInstanceTable::new();
        let id = EvpnInstanceId::new(100).unwrap();
        table
            .insert(
                EvpnInstance::new(
                    id,
                    rd_for(id),
                    vec![RouteTarget::TwoOctetAs {
                        asn: 65001,
                        value: 100,
                    }],
                    local_ip.parse::<IpAddr>().unwrap(),
                    Some("brvlan".to_string()),
                    false,
                )
                .unwrap()
                .with_bridge_vlan(Some(BridgeVlan::new(vlan).unwrap())),
            )
            .unwrap();
        Arc::new(table)
    };
    let port = std::fs::read_to_string("/sys/class/net/swp1/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let table10 = table(10);
    dp.probe(&table10).await.expect("probe binds VLAN 10");
    tokio::time::timeout(Duration::ZERO, reader.resync_needed())
        .await
        .expect("the VLAN 10 probe asks for a comparison");
    let mut held = LocalHosts::new();
    let first = reader
        .request(Arc::clone(&table10), held.clone(), LocalHostIps::new())
        .expect("reader idle")
        .await
        .expect("read")
        .expect("first read");
    assert_eq!(
        first,
        vec![
            LocalMacObservation::Learned {
                vni: EvpnInstanceId::new(100).unwrap(),
                mac: macs[0],
                ifindex: port
            },
            LocalMacObservation::Learned {
                vni: EvpnInstanceId::new(100).unwrap(),
                mac: macs[2],
                ifindex: port
            },
        ]
    );
    held.insert(
        EvpnInstanceId::new(100).unwrap(),
        std::collections::BTreeMap::from([(macs[0], port), (macs[2], port)]),
    );
    let table30 = table(30);
    dp.probe(&table30).await.expect("probe binds VLAN 30");
    tokio::time::timeout(Duration::from_secs(2), reader.resync_needed())
        .await
        .expect("the VLAN 30 probe asks for a new comparison");
    let second = reader
        .request(Arc::clone(&table30), held, LocalHostIps::new())
        .expect("reader idle")
        .await
        .expect("read")
        .expect("second read");
    assert!(
        second.contains(&LocalMacObservation::Aged {
            vni: EvpnInstanceId::new(100).unwrap(),
            mac: macs[0],
        }),
        "{second:?}"
    );
    assert!(
        second.contains(&LocalMacObservation::Learned {
            vni: EvpnInstanceId::new(100).unwrap(),
            mac: macs[1],
            ifindex: port,
        }),
        "{second:?}"
    );
    assert!(
        !second.iter().any(|change| matches!(
            change,
            LocalMacObservation::Aged { mac, .. } if *mac == macs[2]
        )),
        "the shared host must stay: {second:?}"
    );
}

/// Send `count` Ethernet frames from `02:d0:00:00:XX:YY` (`start..start+count`)
/// over `dev` in one raw AF_PACKET socket so the bridge learns all of them
/// quickly without spawning thousands of subprocesses.
fn send_ethernet_frames_batch(dev: &str, start: u32, count: u32) {
    let script = format!(
        "import socket; s=socket.socket(socket.AF_PACKET, socket.SOCK_RAW); \
         s.bind(({dev:?}, 0)); \
         dst = b'\\xff'*6; tail = b'\\x08\\x06' + b'\\x00'*46; \
         \nfor i in range({start}, {start} + {count}):\n \
           src = bytes([0x02, 0xd0, 0x00, 0x00, (i >> 8) & 0xff, i & 0xff]); \
           s.send(dst + src + tail)\n\
         s.close()"
    );
    run("python3", &["-c", &script]);
}

/// Local hosts and IPs a test holds in the originator's place.
#[derive(Default)]
struct HeldHosts(LocalHosts, LocalHostIps);

impl HeldHosts {
    fn apply(&mut self, observation: &LocalMacObservation) {
        match *observation {
            LocalMacObservation::Learned { vni, mac, ifindex } => {
                self.0.entry(vni).or_default().insert(mac, ifindex);
            }
            LocalMacObservation::Aged { vni, mac }
            | LocalMacObservation::ObservedOnVxlanPort { vni, mac } => {
                self.0.entry(vni).or_default().remove(&mac);
                if let Some(vni_ips) = self.1.get_mut(&vni) {
                    vni_ips.remove(&mac);
                }
            }
            LocalMacObservation::IpAdded { vni, mac, ip } => {
                if let Some(vni_ips) = self.1.get_mut(&vni) {
                    vni_ips.retain(|&m, ips| {
                        if m != mac {
                            ips.remove(&ip);
                        }
                        !ips.is_empty()
                    });
                }
                self.1
                    .entry(vni)
                    .or_default()
                    .entry(mac)
                    .or_default()
                    .insert(ip);
            }
            LocalMacObservation::IpRemoved { vni, mac, ip } => {
                if let Some(vni_ips) = self.1.get_mut(&vni) {
                    if let Some(mac) = mac {
                        if let Some(set) = vni_ips.get_mut(&mac) {
                            set.remove(&ip);
                            if set.is_empty() {
                                vni_ips.remove(&mac);
                            }
                        }
                    } else {
                        vni_ips.retain(|_, set| {
                            set.remove(&ip);
                            !set.is_empty()
                        });
                    }
                }
            }
        }
    }

    /// Apply live events until none has come for 500 ms.
    async fn drain(&mut self, rx: &mut tokio::sync::mpsc::Receiver<LocalMacEvent>) {
        while let Ok(Some(observation)) =
            tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
        {
            self.apply(&observation.observation);
        }
    }

    /// One comparison with the kernel, applied. Returns the differences.
    async fn compare(
        &mut self,
        reader: &LocalHostReader,
        instances: &Arc<EvpnInstanceTable>,
    ) -> Vec<LocalMacObservation> {
        let changes = reader
            .request(Arc::clone(instances), self.0.clone(), self.1.clone())
            .expect("reader is idle")
            .await
            .expect("reader replies")
            .expect("read succeeds");
        for change in &changes {
            self.apply(change);
        }
        changes
    }
}

/// Hosts the Linux bridge learned before the daemon connected have no
/// event. The reader must find them on VLAN-unaware and VLAN-aware bridges,
/// without port addresses and controller rows, and its exact lookups must
/// work on both kinds of bridge.
#[tokio::test]
async fn linux_dataplane_finds_hosts_learned_before_startup() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok("prelearned-hosts") {
        linux_dataplane_finds_hosts_learned_before_startup_inner().await;
        return;
    }

    let ns = NetnsFixture::create("prelearned-hosts");
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "linux_dataplane_finds_hosts_learned_before_startup",
        ])
        .env("RUSTBGPD_NETNS_INNER", "prelearned-hosts")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .unwrap();
    assert!(status.success(), "inner prelearned-hosts test failed");
}

async fn linux_dataplane_finds_hosts_learned_before_startup_inner() {
    let local_ip = "10.255.0.10";

    // VLAN-unaware bridge (VNI 100) + access veth0/host0.
    run("ip", &["link", "add", "br100", "type", "bridge"]);
    run(
        "ip",
        &["link", "set", "br100", "address", "02:aa:00:00:00:fe"],
    );
    run(
        "ip",
        &[
            "link",
            "add",
            "vxlan100",
            "type",
            "vxlan",
            "id",
            "100",
            "local",
            local_ip,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan100", "master", "br100"]);
    run(
        "ip",
        &[
            "link", "add", "veth0", "type", "veth", "peer", "name", "host0",
        ],
    );
    run(
        "ip",
        &["link", "set", "veth0", "address", "02:aa:00:00:00:01"],
    );
    run("ip", &["link", "set", "veth0", "master", "br100"]);
    run("ip", &["link", "set", "br100", "up"]);
    run("ip", &["link", "set", "vxlan100", "up"]);
    run("ip", &["link", "set", "veth0", "up"]);
    run("ip", &["link", "set", "host0", "addrgenmode", "none"]);
    run("ip", &["link", "set", "host0", "up"]);

    // VLAN-aware bridge (VNI 200, VLAN 10) + access veth1/host1.
    run(
        "ip",
        &[
            "link",
            "add",
            "brvlan",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    );
    run(
        "bridge",
        &["vlan", "add", "vid", "10", "dev", "brvlan", "self"],
    );
    run(
        "ip",
        &[
            "link",
            "add",
            "vxlan200",
            "type",
            "vxlan",
            "id",
            "200",
            "local",
            local_ip,
            "dstport",
            "4790",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan200", "master", "brvlan"]);
    run(
        "bridge",
        &[
            "vlan", "add", "vid", "10", "dev", "vxlan200", "pvid", "untagged",
        ],
    );
    run(
        "ip",
        &[
            "link", "add", "veth1", "type", "veth", "peer", "name", "host1",
        ],
    );
    run(
        "ip",
        &["link", "set", "veth1", "address", "02:bb:00:00:00:01"],
    );
    run("ip", &["link", "set", "veth1", "master", "brvlan"]);
    run(
        "bridge",
        &[
            "vlan", "add", "vid", "10", "dev", "veth1", "pvid", "untagged",
        ],
    );
    run("ip", &["link", "set", "brvlan", "up"]);
    run("ip", &["link", "set", "vxlan200", "up"]);
    run("ip", &["link", "set", "veth1", "up"]);
    run("ip", &["link", "set", "host1", "addrgenmode", "none"]);
    run("ip", &["link", "set", "host1", "up"]);

    // Learn both hosts and plant a foreign `extern_learn` entry BEFORE connecting.
    let prelearned_0 = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x01]);
    let prelearned_1 = MacAddress::new([0x02, 0xff, 0x00, 0x00, 0x00, 0x01]);
    send_ethernet_frame("host0", "02:ee:00:00:00:01");
    send_ethernet_frame("host1", "02:ff:00:00:00:01");
    run(
        "bridge",
        &[
            "fdb",
            "add",
            "02:ee:00:00:00:99",
            "dev",
            "veth0",
            "master",
            "extern_learn",
        ],
    );

    // A crash leaves remote MACs on the VXLAN port. The kernel gives each a
    // row per VLAN of the port, and this host moved here before the restart.
    let leftover = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x21]);
    run(
        "bridge",
        &[
            "fdb",
            "add",
            "02:ee:00:00:00:21",
            "dev",
            "vxlan100",
            "master",
            "extern_learn",
        ],
    );
    send_ethernet_frame("host0", "02:ee:00:00:00:21");

    // An operator's static entries on a second port. The first host also
    // forwards through veth0, whose row decides. The second host's entry
    // outlives its VLAN on the port, and has no other row. The third entry
    // has the MAC that the bridge then takes as its own address.
    let split = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x31]);
    let outlived = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x32]);
    let bridge_address = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x33]);
    for command in [
        "ip link add veth2 type veth peer name host2",
        "ip link set veth2 master br100",
        "ip link set veth2 up",
        "bridge vlan add vid 5 dev veth2",
        "bridge fdb add 02:ee:00:00:00:31 dev veth2 master static vlan 5",
        "bridge fdb add 02:ee:00:00:00:32 dev veth2 master static vlan 5",
        "bridge fdb add 02:ee:00:00:00:33 dev veth2 master static vlan 5",
        "bridge vlan del vid 5 dev veth2",
        "ip link set br100 address 02:ee:00:00:00:33",
    ] {
        let words: Vec<_> = command.split(' ').collect();
        run(words[0], &words[1..]);
    }
    send_ethernet_frame("host0", "02:ee:00:00:00:31");

    // Connect AFTER the hosts are already in the kernel FDB.
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("LinuxDataplane::connect");
    let reader = dp.take_local_host_reader().expect("local host reader");

    let mut table = EvpnInstanceTable::new();
    let vni100 = EvpnInstanceId::new(100).unwrap();
    table
        .insert(
            EvpnInstance::new(
                vni100,
                rd_for(vni100),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 100,
                }],
                local_ip.parse::<IpAddr>().unwrap(),
                Some("br100".to_string()),
                false,
            )
            .expect("EvpnInstance 100"),
        )
        .unwrap();
    let vni200 = EvpnInstanceId::new(200).unwrap();
    table
        .insert(
            EvpnInstance::new(
                vni200,
                rd_for(vni200),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 200,
                }],
                local_ip.parse::<IpAddr>().unwrap(),
                Some("brvlan".to_string()),
                false,
            )
            .expect("EvpnInstance 200")
            .with_bridge_vlan(Some(BridgeVlan::new(10).unwrap())),
        )
        .unwrap();

    let probes = dp.probe(&table).await.expect("initial probe");
    assert_eq!(
        probes.get(EvpnInstanceId::new(100).unwrap()),
        Some(&InstanceProbe::Ready)
    );
    assert_eq!(
        probes.get(EvpnInstanceId::new(200).unwrap()),
        Some(&InstanceProbe::Ready)
    );
    // This one moves here from a remote VTEP while the daemon runs.
    let migrated = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x22]);
    dp.apply(&DataplaneOp::AddRemoteFdb {
        vni: vni100,
        mac: migrated,
        vlan: None,
        dst: "10.255.0.2".parse().unwrap(),
    })
    .await
    .expect("program the remote MAC");
    send_ethernet_frame("host0", "02:ee:00:00:00:22");
    for mac in [leftover, migrated] {
        let rows = fdb_dump_for_dev("vxlan100");
        let rows = fdb_rows_for_mac(&rows, mac);
        assert!(rows.iter().any(|row| row_has_vlan(row, 1)), "{rows:?}");
    }

    let table = Arc::new(table);
    let port = |name: &str| {
        let path = format!("/sys/class/net/{name}/ifindex");
        let text = std::fs::read_to_string(path).unwrap();
        text.trim().parse::<u32>().unwrap()
    };
    let learned = |vni, mac, ifindex| LocalMacObservation::Learned { vni, mac, ifindex };

    let mut held = HeldHosts::default();
    let mut changes = held.compare(&reader, &table).await;
    changes.sort_by_key(|change| format!("{change:?}"));
    let on_100 = learned(vni100, prelearned_0, port("veth0"));
    let on_200 = learned(vni200, prelearned_1, port("veth1"));
    assert_eq!(
        changes,
        vec![
            on_100.clone(),
            learned(vni100, leftover, port("veth0")),
            learned(vni100, migrated, port("veth0")),
            learned(vni100, split, port("veth0")),
            learned(vni100, outlived, port("veth2")),
            on_200.clone(),
        ],
        "the learned hosts, without interface addresses and the controller row"
    );
    assert!(held.compare(&reader, &table).await.is_empty());

    // A host held on a port the dump does not confirm goes through an exact
    // lookup, and so does one the kernel does not have.
    let absent = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x77]);
    for (vni, mac) in [(vni100, prelearned_0), (vni200, prelearned_1)] {
        held.apply(&learned(vni, mac, 9_999));
        held.apply(&learned(vni, absent, 9_999));
    }
    // Both hosts with static entries are held on the wrong port, as after a
    // lost move. The dump does show the first one on that port.
    held.apply(&learned(vni100, split, port("veth2")));
    held.apply(&learned(vni100, outlived, port("veth0")));
    held.apply(&learned(vni100, bridge_address, port("veth2")));
    let changes = held.compare(&reader, &table).await;
    assert_eq!(changes.len(), 7, "{changes:?}");
    for expected in [
        on_100,
        on_200,
        learned(vni100, split, port("veth0")),
        learned(vni100, outlived, port("veth2")),
        LocalMacObservation::Aged {
            vni: vni100,
            mac: absent,
        },
        LocalMacObservation::Aged {
            vni: vni100,
            mac: bridge_address,
        },
        LocalMacObservation::Aged {
            vni: vni200,
            mac: absent,
        },
    ] {
        assert!(changes.contains(&expected), "{expected:?} in {changes:?}");
    }

    // On the VLAN-unaware bridge a static host can exist under a VLAN key
    // only. No live event ends it when a permanent entry takes that key.
    let vlan_host = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x55]);
    let set_vlan_host = |state| {
        run(
            "bridge",
            &[
                "fdb",
                "replace",
                "02:ee:00:00:00:55",
                "dev",
                "veth0",
                "master",
                state,
                "vlan",
                "1",
            ],
        );
    };
    set_vlan_host("static");
    assert_eq!(
        held.compare(&reader, &table).await,
        vec![learned(vni100, vlan_host, port("veth0"))]
    );
    set_vlan_host("permanent");
    assert_eq!(
        held.compare(&reader, &table).await,
        vec![LocalMacObservation::Aged {
            vni: vni100,
            mac: vlan_host,
        }]
    );
}

/// Flushing 3,000 hosts at once overflows the netlink receive buffer or the
/// observation channel. The loss must be counted and must ask for a
/// comparison, and the comparison must end every host whose event was lost.
///
/// The kernel flushes the port inside the `ip` call, which blocks this
/// single-threaded runtime, so nothing reads the socket during the burst
/// and the overflow does not depend on the machine's speed.
#[tokio::test]
async fn linux_dataplane_recovers_hosts_after_burst_overflow() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok("burst-overflow") {
        linux_dataplane_recovers_hosts_after_burst_overflow_inner().await;
        return;
    }

    let ns = NetnsFixture::create("burst-overflow");
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "linux_dataplane_recovers_hosts_after_burst_overflow",
        ])
        .env("RUSTBGPD_NETNS_INNER", "burst-overflow")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .unwrap();
    assert!(status.success(), "inner burst-overflow test failed");
}

async fn linux_dataplane_recovers_hosts_after_burst_overflow_inner() {
    use std::sync::Mutex;

    let local_ip = "10.255.0.10";
    run("ip", &["link", "add", "br100", "type", "bridge"]);
    run(
        "ip",
        &[
            "link",
            "add",
            "vxlan100",
            "type",
            "vxlan",
            "id",
            "100",
            "local",
            local_ip,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan100", "master", "br100"]);
    run(
        "ip",
        &[
            "link", "add", "veth0", "type", "veth", "peer", "name", "host0",
        ],
    );
    run("ip", &["link", "set", "veth0", "master", "br100"]);
    run("ip", &["link", "set", "br100", "up"]);
    run("ip", &["link", "set", "vxlan100", "up"]);
    run("ip", &["link", "set", "veth0", "up"]);
    run("ip", &["link", "set", "host0", "addrgenmode", "none"]);
    run("ip", &["link", "set", "host0", "up"]);

    let drops = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let drops_hook = Arc::clone(&drops);
    let mut dp = LinuxDataplane::connect_with_observation_drop_hook(move |reason| {
        drops_hook.lock().unwrap().push(reason);
    })
    .await
    .expect("LinuxDataplane::connect_with_observation_drop_hook");
    let mut rx = dp.take_local_mac_rx().expect("local_mac_rx");
    let reader = dp.take_local_host_reader().expect("local host reader");

    let mut table = EvpnInstanceTable::new();
    let vni100 = EvpnInstanceId::new(100).unwrap();
    table
        .insert(
            EvpnInstance::new(
                vni100,
                rd_for(vni100),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 100,
                }],
                local_ip.parse::<IpAddr>().unwrap(),
                Some("br100".to_string()),
                false,
            )
            .expect("EvpnInstance 100"),
        )
        .unwrap();
    let _ = dp.probe(&table).await.expect("probe");
    let table = Arc::new(table);

    // Learning may itself lose events, so start from a comparison.
    let total_hosts = 3_000;
    send_ethernet_frames_batch("host0", 0, total_hosts);
    let mut held = HeldHosts::default();
    held.drain(&mut rx).await;
    held.compare(&reader, &table).await;
    assert_eq!(held.0[&vni100].len(), total_hosts as usize);
    let _ = tokio::time::timeout(Duration::ZERO, reader.resync_needed()).await;
    drops.lock().unwrap().clear();

    run("ip", &["link", "set", "veth0", "down"]);
    held.drain(&mut rx).await;
    let lost = held.0[&vni100].len();
    let reasons = drops.lock().unwrap().clone();
    assert!(lost > 0, "the burst must lose events");
    assert!(!reasons.is_empty(), "{lost} lost events were not counted");
    tokio::time::timeout(Duration::from_secs(1), reader.resync_needed())
        .await
        .expect("a loss asks for a comparison");

    // Every wake asks for the same full pass, so a burst must not queue more
    // than a few. Each `ip` call blocks the runtime, so all come at once.
    for state in ["up", "down"].repeat(20) {
        run("ip", &["link", "set", "veth0", state]);
    }
    let mut wakes = 0;
    while let Ok(event) = tokio::time::timeout(Duration::from_millis(500), dp.next_event()).await {
        assert_eq!(event, Some(KernelEvent::KernelStateChanged));
        wakes += 1;
    }
    assert!((1..=4).contains(&wakes), "{wakes} passes for one burst");

    let changes = held.compare(&reader, &table).await;
    eprintln!("burst overflow: {lost} hosts recovered after {reasons:?}");
    assert_eq!(changes.len(), lost);
    assert!(held.0[&vni100].is_empty(), "{:?}", held.0);
}

/// Real-kernel Case 1 reproducer: IPv4 and IPv6 neighbor entries already
/// present on a VLAN-unaware bridge (`br100`) and a VLAN-aware bridge upper
/// (`brvlan.10`) before `LinuxDataplane::connect()` must be surfaced by the
/// local-host comparison alongside the pre-learned MACs.
#[tokio::test]
async fn linux_dataplane_finds_prelearned_host_ips_before_startup() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok("prelearned-host-ips") {
        linux_dataplane_finds_prelearned_host_ips_before_startup_inner().await;
        return;
    }

    let ns = NetnsFixture::create("prelearned-host-ips");
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "linux_dataplane_finds_prelearned_host_ips_before_startup",
        ])
        .env("RUSTBGPD_NETNS_INNER", "prelearned-host-ips")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .unwrap();
    assert!(status.success(), "inner prelearned-host-ips test failed");
}

async fn linux_dataplane_finds_prelearned_host_ips_before_startup_inner() {
    let local_ip = "10.255.0.10";

    // VLAN-unaware bridge (VNI 100) + access veth0/host0.
    run("ip", &["link", "add", "br100", "type", "bridge"]);
    run(
        "ip",
        &[
            "link",
            "add",
            "vxlan100",
            "type",
            "vxlan",
            "id",
            "100",
            "local",
            local_ip,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan100", "master", "br100"]);
    run(
        "ip",
        &[
            "link", "add", "veth0", "type", "veth", "peer", "name", "host0",
        ],
    );
    run("ip", &["link", "set", "veth0", "master", "br100"]);
    run("ip", &["link", "set", "br100", "up"]);
    run("ip", &["link", "set", "vxlan100", "up"]);
    run("ip", &["link", "set", "veth0", "up"]);
    run("ip", &["link", "set", "host0", "addrgenmode", "none"]);
    run("ip", &["link", "set", "host0", "up"]);

    // VLAN-aware bridge (VNI 200, VLAN 10) + VLAN upper brvlan.10 + access veth1/host1.
    run(
        "ip",
        &[
            "link",
            "add",
            "brvlan",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
        ],
    );
    run(
        "bridge",
        &["vlan", "add", "vid", "10", "dev", "brvlan", "self"],
    );
    run(
        "ip",
        &[
            "link",
            "add",
            "link",
            "brvlan",
            "name",
            "brvlan.10",
            "type",
            "vlan",
            "id",
            "10",
        ],
    );
    run(
        "ip",
        &[
            "link",
            "add",
            "vxlan200",
            "type",
            "vxlan",
            "id",
            "200",
            "local",
            local_ip,
            "dstport",
            "4790",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan200", "master", "brvlan"]);
    run(
        "bridge",
        &[
            "vlan", "add", "vid", "10", "dev", "vxlan200", "pvid", "untagged",
        ],
    );
    run(
        "ip",
        &[
            "link", "add", "veth1", "type", "veth", "peer", "name", "host1",
        ],
    );
    run("ip", &["link", "set", "veth1", "master", "brvlan"]);
    run(
        "bridge",
        &[
            "vlan", "add", "vid", "10", "dev", "veth1", "pvid", "untagged",
        ],
    );
    run("ip", &["link", "set", "brvlan", "up"]);
    run("ip", &["link", "set", "brvlan.10", "up"]);
    run("ip", &["link", "set", "vxlan200", "up"]);
    run("ip", &["link", "set", "veth1", "up"]);
    run("ip", &["link", "set", "host1", "addrgenmode", "none"]);
    run("ip", &["link", "set", "host1", "up"]);

    // Pre-populate MACs and IPv4/IPv6 neighbor entries BEFORE connecting.
    let mac0 = MacAddress::new([0x02, 0xee, 0x00, 0x00, 0x00, 0x01]);
    let mac1 = MacAddress::new([0x02, 0xff, 0x00, 0x00, 0x00, 0x01]);
    send_ethernet_frame("host0", "02:ee:00:00:00:01");
    send_ethernet_frame("host1", "02:ff:00:00:00:01");
    run(
        "ip",
        &[
            "neigh",
            "replace",
            "192.0.2.10",
            "lladdr",
            "02:ee:00:00:00:01",
            "nud",
            "reachable",
            "dev",
            "br100",
        ],
    );
    run(
        "ip",
        &[
            "-6",
            "neigh",
            "replace",
            "2001:db8::10",
            "lladdr",
            "02:ee:00:00:00:01",
            "nud",
            "reachable",
            "dev",
            "br100",
        ],
    );
    run(
        "ip",
        &[
            "neigh",
            "replace",
            "198.51.100.10",
            "lladdr",
            "02:ff:00:00:00:01",
            "nud",
            "reachable",
            "dev",
            "brvlan.10",
        ],
    );
    run(
        "ip",
        &[
            "-6",
            "neigh",
            "replace",
            "2001:db8:200::10",
            "lladdr",
            "02:ff:00:00:00:01",
            "nud",
            "reachable",
            "dev",
            "brvlan.10",
        ],
    );

    let mut dp = LinuxDataplane::connect()
        .await
        .expect("LinuxDataplane::connect");
    let mut rx = dp.take_local_mac_rx().expect("local mac rx");
    let reader = dp.take_local_host_reader().expect("local host reader");

    let mut table = EvpnInstanceTable::new();
    let vni100 = EvpnInstanceId::new(100).unwrap();
    table
        .insert(
            EvpnInstance::new(
                vni100,
                rd_for(vni100),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 100,
                }],
                local_ip.parse::<IpAddr>().unwrap(),
                Some("br100".to_string()),
                false,
            )
            .expect("EvpnInstance 100"),
        )
        .unwrap();
    let vni200 = EvpnInstanceId::new(200).unwrap();
    table
        .insert(
            EvpnInstance::new(
                vni200,
                rd_for(vni200),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: 200,
                }],
                local_ip.parse::<IpAddr>().unwrap(),
                Some("brvlan".to_string()),
                false,
            )
            .expect("EvpnInstance 200")
            .with_bridge_vlan(Some(BridgeVlan::new(10).unwrap())),
        )
        .unwrap();

    let probes = dp.probe(&table).await.expect("initial probe");
    assert_eq!(probes.get(vni100), Some(&InstanceProbe::Ready));
    assert_eq!(probes.get(vni200), Some(&InstanceProbe::Ready));

    let table = Arc::new(table);
    let mut held = HeldHosts::default();
    let changes = held.compare(&reader, &table).await;
    for expected in [
        LocalMacObservation::IpAdded {
            vni: vni100,
            mac: mac0,
            ip: "192.0.2.10".parse().unwrap(),
        },
        LocalMacObservation::IpAdded {
            vni: vni100,
            mac: mac0,
            ip: "2001:db8::10".parse().unwrap(),
        },
        LocalMacObservation::IpAdded {
            vni: vni200,
            mac: mac1,
            ip: "198.51.100.10".parse().unwrap(),
        },
        LocalMacObservation::IpAdded {
            vni: vni200,
            mac: mac1,
            ip: "2001:db8:200::10".parse().unwrap(),
        },
    ] {
        assert!(
            changes.contains(&expected),
            "pre-learned IP missing from startup comparison: expected {expected:?}, got {changes:?}"
        );
    }

    // Second comparison in steady state must be silent.
    let steady = held.compare(&reader, &table).await;
    assert!(steady.is_empty(), "steady-state read emitted {steady:?}");

    // Lost IP removals (without delivering live events to `held`): real-kernel
    // single-entry RTM_GETNEIGH returns ENOENT on both VLAN-unaware and VLAN-aware.
    run("ip", &["neigh", "del", "192.0.2.10", "dev", "br100"]);
    run("ip", &["neigh", "del", "198.51.100.10", "dev", "brvlan.10"]);
    let removed = held.compare(&reader, &table).await;
    assert_eq!(
        removed,
        vec![
            LocalMacObservation::IpRemoved {
                vni: vni100,
                mac: Some(mac0),
                ip: "192.0.2.10".parse().unwrap(),
            },
            LocalMacObservation::IpRemoved {
                vni: vni200,
                mac: Some(mac1),
                ip: "198.51.100.10".parse().unwrap(),
            },
        ]
    );

    // Moved IP: learn a second MAC on br100 and rebind 2001:db8::10 in place
    // without feeding live events. Comparison confirms via RTM_GETNEIGH and
    // emits IpRemoved(mac0) before IpAdded(mac2).
    let mac2 = MacAddress::new([0x02, 0xaa, 0x00, 0x00, 0x00, 0x02]);
    send_ethernet_frame("host0", "02:aa:00:00:00:02");
    run(
        "ip",
        &[
            "-6",
            "neigh",
            "replace",
            "2001:db8::10",
            "lladdr",
            "02:aa:00:00:00:02",
            "nud",
            "reachable",
            "dev",
            "br100",
        ],
    );
    let moved = held.compare(&reader, &table).await;
    let rm_pos = moved
        .iter()
        .position(|o| {
            *o == LocalMacObservation::IpRemoved {
                vni: vni100,
                mac: Some(mac0),
                ip: "2001:db8::10".parse().unwrap(),
            }
        })
        .unwrap_or_else(|| panic!("expected IpRemoved for old MAC, got {moved:?}"));
    let add_pos = moved
        .iter()
        .position(|o| {
            *o == LocalMacObservation::IpAdded {
                vni: vni100,
                mac: mac2,
                ip: "2001:db8::10".parse().unwrap(),
            }
        })
        .unwrap_or_else(|| panic!("expected IpAdded for new MAC, got {moved:?}"));
    assert!(
        rm_pos < add_pos,
        "IpRemoved must precede IpAdded on moved IP: {moved:?}"
    );

    // Real-kernel NUD_FAILED without NDA_LLADDR on a compared IP: drain prior
    // live events, flip 2001:db8::10 to `nud failed` (no lladdr), and verify
    // `notify_loop` immediately emits `IpRemoved { mac: None }`.
    while rx.try_recv().is_ok() {}
    run(
        "ip",
        &[
            "-6",
            "neigh",
            "replace",
            "2001:db8::10",
            "nud",
            "failed",
            "dev",
            "br100",
        ],
    );
    let failed_obs = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let obs = rx.recv().await.expect("local mac rx closed").observation;
            if matches!(
                obs,
                LocalMacObservation::IpRemoved {
                    vni,
                    mac: None,
                    ip,
                } if vni == vni100 && ip == "2001:db8::10".parse::<IpAddr>().unwrap()
            ) {
                return obs;
            }
        }
    })
    .await
    .expect("timed out waiting for IpRemoved { mac: None } on NUD_FAILED");
    assert_eq!(
        failed_obs,
        LocalMacObservation::IpRemoved {
            vni: vni100,
            mac: None,
            ip: "2001:db8::10".parse().unwrap(),
        }
    );
}

/// Run one `ip` or `bridge` process over many commands.
fn run_batch(tool: &str, commands: impl IntoIterator<Item = String>) {
    let mut child = Command::new(tool)
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn batch");
    let mut input = child.stdin.take().unwrap();
    for command in commands {
        writeln!(input, "{command}").expect("write batch command");
    }
    drop(input);
    assert!(
        child.wait().expect("batch").success(),
        "{tool} -batch failed"
    );
}

/// The kernel can leave a live port out of a list while a port listed
/// before it goes away. A pass may be held then, but it must never read
/// that port as gone or without VLANs.
#[tokio::test]
async fn linux_dataplane_keeps_live_ports_while_others_are_replaced() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok("port-churn") {
        tokio::time::timeout(Duration::from_secs(90), keeps_live_ports_inner())
            .await
            .expect("a kernel read never ended");
        return;
    }
    let ns = NetnsFixture::create("port-churn");
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().expect("self-exe"))
        .args(["--exact", "--nocapture"])
        .arg("linux_dataplane_keeps_live_ports_while_others_are_replaced")
        .env("RUSTBGPD_NETNS_INNER", "port-churn")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn keeps_live_ports_inner() {
    const ROUNDS: usize = 3;
    const GROUPS: u32 = 100;
    const GROUP_PORTS: u32 = 3;
    const VNIS: u32 = 100;
    // Separate VLANs on each VXLAN port. They make the VLAN list long, so
    // the kernel sends it in many parts and a deletion can fall in between.
    const EXTRA_VLANS: u32 = 100;
    // VNI 1000 + i on VLAN 2 + i.
    let vlan = |i: u32| u16::try_from(2 + i).unwrap();

    let mut table = EvpnInstanceTable::new();
    for i in 0..VNIS {
        let vni = EvpnInstanceId::new(1000 + i).unwrap();
        let instance = EvpnInstance::new(
            vni,
            rd_for(vni),
            vec![RouteTarget::TwoOctetAs {
                asn: 65001,
                value: 1000 + i,
            }],
            "10.255.0.10".parse().unwrap(),
            Some("brvlan".into()),
            false,
        )
        .unwrap()
        .with_bridge_vlan(Some(BridgeVlan::new(vlan(i).into()).unwrap()));
        table.insert(instance).unwrap();
    }

    // Device group 1 holds the VXLAN ports, the next ones the other ports.
    // Deleting a group is one step for the kernel, so a list that it
    // interrupts skips as many live ports as the group had.
    let add_group = |group: u32| {
        (0..GROUP_PORTS).flat_map(move |i| {
            [
                format!("link add p{group}x{i} type dummy"),
                format!("link set p{group}x{i} group {group} master brvlan"),
            ]
        })
    };
    run_batch(
        "ip",
        [
            "addr add 10.255.0.10/32 dev lo".to_owned(),
            "link add brvlan type bridge vlan_filtering 1 vlan_default_pvid 0".to_owned(),
            "link set brvlan up".to_owned(),
        ]
        .into_iter()
        .chain((2..2 + GROUPS).flat_map(add_group)),
    );
    run_batch(
        "bridge",
        (0..VNIS).map(|i| format!("vlan add vid {} dev brvlan self", vlan(i))),
    );

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let (mut probes, mut false_not_ready) = (0, 0);
    let (mut snapshots, mut missing_ports) = (0, 0);
    for _ in 0..ROUNDS {
        // A new link goes to the end of the kernel's list, so put the VXLAN
        // ports behind the ports this round replaces.
        run_batch(
            "ip",
            (0..VNIS).flat_map(|i| {
                [
                    format!(
                        "link add vx{i} type vxlan id {} local 10.255.0.10 dstport 4789 nolearning",
                        1000 + i
                    ),
                    format!("link set vx{i} group 1 master brvlan up"),
                ]
            }),
        );
        run_batch(
            "bridge",
            (0..VNIS).flat_map(|i| {
                std::iter::once(vlan(i).into())
                    .chain((0..EXTRA_VLANS).map(|extra| 1000 + 2 * extra))
                    .map(move |vid: u32| format!("vlan add vid {vid} dev vx{i}"))
            }),
        );
        let replace = tokio::task::spawn_blocking(move || {
            run_batch(
                "ip",
                (2..2 + GROUPS).flat_map(|group| {
                    std::iter::once(format!("link del group {group}")).chain(add_group(group))
                }),
            );
        });
        while !replace.is_finished() {
            if let Ok(verdicts) = dp.probe(&table).await {
                probes += 1;
                false_not_ready += (0..VNIS)
                    .filter(|i| {
                        let vni = EvpnInstanceId::new(1000 + i).unwrap();
                        !matches!(verdicts.get(vni), Some(InstanceProbe::Ready))
                    })
                    .count();
            }
            if let Ok(snapshot) = dp.dump_snapshot().await {
                snapshots += 1;
                let listed = &snapshot.links["brvlan"].port_vlan_inventory;
                missing_ports += (0..VNIS)
                    .filter(|&i| {
                        !listed
                            .iter()
                            .any(|port| port.vlans.iter().any(|row| row.vid == vlan(i)))
                    })
                    .count();
            }
        }
        replace.await.expect("replace ports");
        run_batch("ip", ["link del group 1".to_owned()]);
    }
    println!(
        "{probes} probes, {false_not_ready} false not ready; \
         {snapshots} snapshots, {missing_ports} missing live ports"
    );
    assert_eq!((false_not_ready, missing_ports), (0, 0));
    assert!(probes > 0 && snapshots > 0, "every pass was held");
}

/// Two bridges carry the same VNI. Only hosts on the configured one count,
/// also after a reload names the other.
#[tokio::test]
async fn linux_dataplane_ignores_foreign_bridge_hosts_with_the_same_vni() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok("foreign-bridge-hosts") {
        linux_dataplane_ignores_foreign_bridge_hosts_with_the_same_vni_inner().await;
        return;
    }
    let ns = NetnsFixture::create("foreign-bridge-hosts");
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "linux_dataplane_ignores_foreign_bridge_hosts_with_the_same_vni",
        ])
        .env("RUSTBGPD_NETNS_INNER", "foreign-bridge-hosts")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .unwrap();
    assert!(status.success(), "inner foreign-bridge-hosts test failed");
}

async fn linux_dataplane_ignores_foreign_bridge_hosts_with_the_same_vni_inner() {
    let local_ip = "10.255.0.10";
    for (bridge, vxlan, port, host, mac, dstport) in [
        (
            "br100",
            "vxlan100",
            "veth0",
            "host0",
            "02:aa:00:00:00:01",
            "4789",
        ),
        (
            "br100b",
            "vxlan100b",
            "veth3",
            "host3",
            "02:cc:00:00:00:01",
            "4791",
        ),
    ] {
        run("ip", &["link", "add", bridge, "type", "bridge"]);
        run(
            "ip",
            &[
                "link",
                "add",
                vxlan,
                "type",
                "vxlan",
                "id",
                "100",
                "local",
                local_ip,
                "dstport",
                dstport,
                "nolearning",
            ],
        );
        run("ip", &["link", "set", vxlan, "master", bridge]);
        run(
            "ip",
            &["link", "add", port, "type", "veth", "peer", "name", host],
        );
        run("ip", &["link", "set", port, "address", mac]);
        run("ip", &["link", "set", port, "master", bridge]);
        run("ip", &["link", "set", bridge, "up"]);
        run("ip", &["link", "set", vxlan, "up"]);
        run("ip", &["link", "set", port, "up"]);
        run("ip", &["link", "set", host, "addrgenmode", "none"]);
        run("ip", &["link", "set", host, "up"]);
    }
    for (host, own) in [
        ("host0", "02:aa:00:00:00:02"),
        ("host3", "02:cc:00:00:00:02"),
    ] {
        send_ethernet_frame(host, own);
        send_ethernet_frame(host, "02:dd:00:00:00:02");
    }
    let host = |first| MacAddress::new([0x02, first, 0x00, 0x00, 0x00, 0x02]);
    let (ours, foreign, both) = (host(0xaa), host(0xcc), host(0xdd));

    let mut dp = LinuxDataplane::connect()
        .await
        .expect("LinuxDataplane::connect");
    let reader = dp.take_local_host_reader().expect("local host reader");
    let id = EvpnInstanceId::new(100).unwrap();
    let on_bridge = |bridge: Option<&str>| {
        let route_target = RouteTarget::TwoOctetAs {
            asn: 65001,
            value: 100,
        };
        let instance = EvpnInstance::new(
            id,
            rd_for(id),
            vec![route_target],
            local_ip.parse::<IpAddr>().unwrap(),
            bridge.map(str::to_owned),
            false,
        );
        let mut table = EvpnInstanceTable::new();
        table.insert(instance.expect("EvpnInstance")).unwrap();
        Arc::new(table)
    };
    let mut held = HeldHosts::default();
    // Nothing has bound the config yet: a named bridge has to wait for the
    // probe, and without one the VNI alone counts.
    let early = reader
        .request(on_bridge(Some("br100")), held.0.clone(), held.1.clone())
        .expect("reader is idle")
        .await
        .expect("reader replies");
    assert!(
        early.is_err(),
        "unbound inventory supplied hosts: {early:?}"
    );
    held.compare(&reader, &on_bridge(None)).await;
    let macs: Vec<_> = held.0[&id].keys().copied().collect();
    assert_eq!(macs, [ours, foreign, both]);

    for (bridge, port, own) in [
        ("br100", "veth0", ours),
        ("br100b", "veth3", foreign),
        ("br100", "veth0", ours),
    ] {
        let table = on_bridge(Some(bridge));
        let probes = dp.probe(&table).await.expect("probe binds the config");
        assert!(probes.get(id).is_some(), "configured instance probes");
        held.compare(&reader, &table).await;
        let port = std::fs::read_to_string(format!("/sys/class/net/{port}/ifindex")).unwrap();
        let port: u32 = port.trim().parse().unwrap();
        assert_eq!(
            held.0[&id],
            BTreeMap::from([(own, port), (both, port)]),
            "only hosts on {bridge} count"
        );
    }
}
