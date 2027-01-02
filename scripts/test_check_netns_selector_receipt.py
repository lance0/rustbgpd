import json
import re
import tempfile
import unittest
from pathlib import Path

from scripts.check_netns_selector_receipt import BASE, VRF, finalize

ROOT = Path(__file__).resolve().parents[1]
HARNESS = "crates/evpn-linux/tests/docker/run-netns-tests.sh"
CANDIDATE = "tests/release/candidate.py"
GATE = re.compile(r"netns_gate\(\)|enter_\w*netns\(|\bin_netns\(|EVPN_LINUX_NETNS")


def gated_tests(root):
    """Full names of the daemon's unit tests that skip without the container."""
    found = set()
    for path in sorted((root / "src").rglob("*.rs")):
        text = path.read_text()
        if "netns" not in text.lower():
            continue
        parts = [*path.relative_to(root / "src").with_suffix("").parts]
        if parts[-1] in ("mod", "main"):
            parts.pop()
        # Formatted code: the indentation tells the enclosing inline modules.
        modules, test, name = [], False, None
        for line in text.splitlines():
            code = line.strip()
            depth = len(line) - len(line.lstrip())
            if match := re.match(r"(?:pub(?:\(\w+\))? )?mod (\w+) \{$", code):
                modules = [m for m in modules if m[0] < depth] + [(depth, match[1])]
            elif re.match(r"#\[(tokio::)?test\b", code):
                test = True
            elif code.startswith("#[ignore"):
                test = False  # The container test itself starts it.
            elif match := re.match(r"(?:pub(?:\(\w+\))? )?(?:async )?fn (\w+)", code):
                inside = [m[1] for m in modules if m[0] < depth]
                name = "::".join([*parts, *inside, match[1]]) if test else None
                test = False
                if name and "netns" in name:
                    found.add(name)  # The gate can be in a helper.
            elif name and not code.startswith("//") and GATE.search(code):
                found.add(name)
    return found


def unselected(root):
    """Tests and test binaries that neither hosted CI nor a release run starts."""
    release = set(re.findall(r'"(\w+)": \("', (root / CANDIDATE).read_text()))
    script = "\n".join(
        line for line in (root / HARNESS).read_text().splitlines()
        if (case := re.match(r"    (\w+)\)", line)) and case[1] in {*BASE, *VRF, *release})
    # The script runs a daemon test named in FILTER alone with --exact.
    exact = re.findall(r'\bFILTER="([^"$]*)"', script)
    parts = [word for value in re.findall(r'RUSTBGPD_TEST_FILTER="([^"$]*)"', script)
             for word in value.split()]
    missing = {name for name in gated_tests(root)
               if name not in exact and not any(part in name for part in parts)}
    binaries = set(re.findall(r'RUSTBGPD_TEST_BIN="(\w+)"', script))
    return missing | {path.stem for path in (root / "tests").glob("*.rs")
                      if GATE.search(path.read_text()) and path.stem not in binaries}


class DaemonTestsAreSelectedTest(unittest.TestCase):
    def test_every_daemon_test_that_needs_the_container_has_a_selector(self):
        self.assertGreater(len(gated_tests(ROOT)), 40)
        self.assertEqual(unselected(ROOT), set())

    def test_a_test_without_a_selector_is_named(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for name, text in {
                HARNESS: '    fib_runtime) RUSTBGPD_TEST_FILTER="fib::tests::netns_" ;;\n'
                         '    core_isolation) RUSTBGPD_TEST_BIN="known" ;;\n'
                         '    srv6) FILTER="srv6::tests::netns_c" ;;\n'
                         '    never_run) RUSTBGPD_TEST_FILTER="bfd::netns_" ;;\n',
                CANDIDATE: 'NETNS_TESTS = {"srv6": ("x",)}\n',
                "src/bfd.rs": "#[test]\nfn netns_gate_in_a_helper() {\n}\n",
                "src/srv6/tests.rs": "#[test]\nfn netns_c() {\n    in_netns(1);\n}\n"
                                     "#[test]\nfn netns_c_again() {\n    in_netns(1);\n}\n",
                "src/fib.rs": "mod tests {\n    #[test]\n    fn netns_a() {\n"
                              "        if !netns_gate() {\n        }\n    }\n"
                              "    #[test]\n    fn plain() {\n    }\n"
                              "    #[tokio::test]\n    async fn other() {\n"
                              "        // Not in_netns() here.\n"
                              "        enter_fib_netns(\"other\");\n    }\n}\n",
                "src/fib/tests/recursive.rs": "#[test]\nfn netns_b() {\n"
                                              '    in_netns("inner");\n}\n'
                                              '#[test]\n#[ignore = "inner"]\nfn inner() {\n'
                                              "    netns_gate();\n}\n",
                "tests/known.rs": "EVPN_LINUX_NETNS",
                "tests/new.rs": "EVPN_LINUX_NETNS",
            }.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text)
            self.assertEqual(
                unselected(root),
                {"bfd::netns_gate_in_a_helper", "fib::tests::other",
                 "fib::tests::recursive::netns_b", "new",
                 "srv6::tests::netns_c_again"},
            )


class ReceiptTest(unittest.TestCase):
    def run_case(self, selectors, vrf):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            receipt, output, summary = root / "seen", root / "out.json", root / "summary"
            receipt.write_text("".join(f"{item}\n" for item in selectors))
            errors = finalize(receipt, output, summary, vrf)
            return errors, json.loads(output.read_text()), summary.read_text()

    def test_selector_rosters_are_exact(self):
        self.assertEqual(
            BASE,
            (
                "fdb_nhg",
                "fib_runtime",
                "blackhole_discard",
                "bfd_runtime",
                "dataplane_vlan_fdb",
                "dataplane_port_churn",
                "peer_sync_local_fdb",
                "dataplane_remote_mac",
                "vlan_local_mac_attribution",
                "macip_vlan_attribution",
                "port_permanent_mac_filter",
                "local_hosts_startup",
                "foreign_bridge_local_hosts",
                "bridge_vlan_reload",
                "local_hosts_overflow",
                "local_hosts_ips_startup",
                "svd_fdb_vni",
                "flood_list",
                "svd_flood_list",
                "managed_bridge",
                "managed_vxlan",
                "managed_svd_vxlan",
                "managed_vlan_upper",
                "managed_ready",
                "link_carrier",
                "bond_lacp",
                "auto_lacp_daemon",
                "core_isolation",
                "core_isolation_daemon",
                "fast_external_failover",
                "ac_gate",
                "nexthop_raw",
                "foreign_state_l2",
                "foreign_state_l2_dst",
                "foreign_state_nhid",
                "ra_discovery",
                "interface_only_neighbors",
            ),
        )
        self.assertEqual(
            VRF,
            (
                "l3_multipath",
                "managed_ip_vrf_ready",
                "l3_all_active_writer",
                "foreign_state_l3",
                "l3_route_event",
                "l3_single_path_cycle",
                "l3_foreign_route_cycle",
                "l3_router_mac_fdb_drift",
                "route_dump_skip_decision",
                "first_install_exclusive",
            ),
        )

    def test_vrf_available_requires_all_selectors(self):
        errors, payload, summary = self.run_case(BASE + VRF, True)
        self.assertEqual(errors, [])
        self.assertEqual(payload["executed_selectors"], list(BASE + VRF))
        self.assertEqual(payload["omitted_selectors"], [])
        self.assertIn("PASS", summary)

    def test_vrf_unavailable_requires_base_and_publishes_seven_omissions(self):
        errors, payload, _ = self.run_case(BASE, False)
        self.assertEqual(errors, [])
        self.assertEqual(
            payload["omitted_selectors"],
            [{"selector": item, "reason": "vrf_unavailable"} for item in VRF],
        )

    def test_rejects_missing_duplicate_and_unexpected(self):
        errors, payload, summary = self.run_case(BASE[1:] + (BASE[1], "surprise"), False)
        self.assertIn(f"missing selector: {BASE[0]}", errors)
        self.assertIn(f"duplicate selector: {BASE[1]}", errors)
        self.assertIn("unexpected selector: surprise", errors)
        self.assertEqual(errors, sorted(errors))
        self.assertEqual(payload["errors"], errors)
        self.assertIn("FAIL", summary)


if __name__ == "__main__":
    unittest.main()
