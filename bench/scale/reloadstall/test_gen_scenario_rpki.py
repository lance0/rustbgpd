#!/usr/bin/env python3
"""Pure generator checks for the optional RPKI and EVPN route-reflector scenarios."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest


GENERATOR = Path(__file__).with_name("gen-scenario.py")


class RpkiScenarioTests(unittest.TestCase):
    def generate(self, directory: Path, *, cache: str | None, dualstack: bool = False,
                 changed_peers: int | None = None, extra_env: dict[str, str] | None = None):
        env = {key: value for key, value in os.environ.items() if not key.startswith("GEN_")}
        if cache is not None:
            env["GEN_RPKI_CACHE"] = cache
        if dualstack:
            env["GEN_DUALSTACK"] = "1"
        env.update(extra_env or {})
        args = [sys.executable, str(GENERATOR), "8", str(directory), "1790"]
        if changed_peers is not None:
            args.append(str(changed_peers))
        return subprocess.run(args, env=env, capture_output=True, text=True, check=False)

    def test_absent_knob_preserves_existing_policy_and_config(self):
        with tempfile.TemporaryDirectory(prefix="rpki-gen-", dir="/tmp") as tmp:
            out = Path(tmp) / "scenario"
            result = self.generate(out, cache=None)
            self.assertEqual(result.returncode, 0, result.stderr)
            config = tomllib.loads((out / "config.toml").read_text())
            self.assertNotIn("rpki", config)
            self.assertEqual(config["config_epoch"], 1)
            self.assertFalse(config["global"]["ebgp_requires_policy"])
            self.assertEqual(config["policy"]["import_chain"], ["member-in"])
            self.assertEqual(len(config["neighbors"]), 8)
            for name in ("gen-a.rpol", "gen-b.rpol"):
                policy = (out / name).read_text()
                self.assertNotIn("route.rpki", policy)
                self.assertIn("    term default { accept }", policy)

    def test_cache_guards_every_member_in_both_families_and_generations(self):
        for address in ("127.0.0.1:1", "127.0.0.1:3323", "[::1]:65535"):
            with self.subTest(address=address), tempfile.TemporaryDirectory(
                prefix="rpki-gen-", dir="/tmp"
            ) as tmp:
                out = Path(tmp) / "scenario"
                result = self.generate(out, cache=address, dualstack=True, changed_peers=6)
                self.assertEqual(result.returncode, 0, result.stderr)
                config = tomllib.loads((out / "config.toml").read_text())
                self.assertEqual(config["rpki"]["cache_servers"], [{"address": address}])
                self.assertEqual(config["config_epoch"], 2)
                self.assertTrue(config["global"]["ebgp_requires_policy"])
                self.assertEqual(config["policy"]["import_chain"], ["member-in"])
                self.assertEqual(len(config["neighbors"]), 8)
                for neighbor in config["neighbors"]:
                    self.assertNotIn("import_policy_chain", neighbor)
                    self.assertEqual(neighbor["families"], ["ipv4_unicast", "ipv6_unicast"])
                for name in ("gen-a.rpol", "gen-b.rpol", "member.rpol"):
                    policy = (out / name).read_text()
                    self.assertEqual(policy.count("route.rpki == invalid { reject }"), 1)
                    self.assertLess(policy.index("term drop-blocked"),
                                    policy.index("term reject-rpki-invalid"))
                    self.assertLess(policy.index("term reject-rpki-invalid"),
                                    policy.index("term default"))
                imports = [
                    (out / name).read_text().split("policy member-in {")[1]
                    .split("policy member-out {")[0]
                    for name in ("gen-a.rpol", "gen-b.rpol")
                ]
                self.assertEqual(*imports)

    def test_mrt_knob_adds_only_the_mrt_section(self):
        with tempfile.TemporaryDirectory(prefix="mrt-gen-", dir="/tmp") as tmp:
            plain, with_mrt = Path(tmp) / "plain", Path(tmp) / "mrt"
            for out, env in ((plain, {"GEN_MRT": "0"}), (with_mrt, {"GEN_MRT": "1"})):
                result = self.generate(out, cache=None, extra_env=env)
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("mrt", tomllib.loads((plain / "config.toml").read_text()))
            config = tomllib.loads((with_mrt / "config.toml").read_text())
            self.assertEqual(
                config.pop("mrt"),
                {"output_dir": f"{with_mrt.resolve()}/mrt", "dump_interval": 86400},
            )
            expected = (plain / "config.toml").read_text().replace(
                str(plain.resolve()), str(with_mrt.resolve())
            )
            self.assertEqual(config, tomllib.loads(expected))
            self.assertNotEqual(
                self.generate(Path(tmp) / "bad", cache=None, extra_env={"GEN_MRT": "yes"}).returncode,
                0,
            )

    def test_invalid_addresses_fail_before_writing_files(self):
        bad = ("", "localhost:3323", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536",
               "127.0.0.1:-1", "127.0.0.1:abc", "127.0.0.999:3323", "::1:3323",
               "[::1]", "[::1]:0", "[::1]:65536", "[not-ipv6]:3323",
               "[fe80::1%eth0]:3323",
               '127.0.0.1:3323"\n[evil]')
        with tempfile.TemporaryDirectory(prefix="rpki-gen-", dir="/tmp") as tmp:
            for index, address in enumerate(bad):
                with self.subTest(address=address):
                    out = Path(tmp) / str(index)
                    result = self.generate(out, cache=address)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("GEN_RPKI_CACHE must be", result.stderr)
                    self.assertFalse(out.exists())

    def test_rpki_cache_rejected_in_policy_free_reflector_mode(self):
        with tempfile.TemporaryDirectory(prefix="rpki-gen-", dir="/tmp") as tmp:
            out = Path(tmp) / "scenario"
            result = self.generate(out, cache="127.0.0.1:3323",
                                   extra_env={"GEN_IBGP_RR_ASN": "64512"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("incompatible", result.stderr)
            self.assertFalse(out.exists())

    def test_converged_rejoin_adds_only_explicit_helper_settings(self):
        with tempfile.TemporaryDirectory(prefix="gr-gen-", dir="/tmp") as tmp:
            out = Path(tmp) / "scenario"
            baseline = self.generate(out, cache=None)
            self.assertEqual(baseline.returncode, 0, baseline.stderr)
            original = (out / "config.toml").read_text()
            policies = [(out / name).read_bytes() for name in ("gen-a.rpol", "gen-b.rpol")]
            enabled = self.generate(out, cache=None, extra_env={"GEN_CONVERGED_REJOIN": "1"})
            self.assertEqual(enabled.returncode, 0, enabled.stderr)
            generated = (out / "config.toml").read_text()
            for neighbor in tomllib.loads(generated)["neighbors"]:
                self.assertTrue(neighbor["graceful_restart"])
                self.assertEqual(neighbor["gr_peer_restart_time_max"], 180)
                self.assertEqual(neighbor["gr_stale_routes_time"], 360)
            settings = "graceful_restart = true\ngr_peer_restart_time_max = 180\ngr_stale_routes_time = 360\n"
            self.assertEqual(generated.replace(settings, ""), original)
            self.assertEqual([(out / name).read_bytes() for name in ("gen-a.rpol", "gen-b.rpol")], policies)

    def test_converged_rejoin_rejects_invalid_and_incompatible_shapes(self):
        cases = [({"GEN_CONVERGED_REJOIN": value}, None) for value in ("", "true", "2", "-1")]
        cases += [({"GEN_CONVERGED_REJOIN": "1", **extra}, changed)
                  for extra, changed in (({"GEN_DUALSTACK": "1"}, None),
                                         ({"GEN_RPKI_CACHE": "127.0.0.1:3323"}, None),
                                         ({"GEN_RPKI_CACHE": "[::1]:3323"}, None),
                                         ({"GEN_FILTER_COUNT": "1"}, None),
                                         ({"GEN_IBGP_RR_ASN": "64512"}, None),
                                         ({"GEN_TRIP_MAX_PREFIXES": "1", "GEN_TRIP_RESTART_SECONDS": "1"}, None),
                                         ({}, 6))]
        with tempfile.TemporaryDirectory(prefix="gr-gen-", dir="/tmp") as tmp:
            for index, (env, changed) in enumerate(cases):
                with self.subTest(env=env, changed=changed):
                    out = Path(tmp) / str(index)
                    result = self.generate(out, cache=None, changed_peers=changed, extra_env=env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("GEN_CONVERGED_REJOIN", result.stderr)
                    self.assertFalse(out.exists())


# Default output digests (output directory normalized to <OUT>) taken from the
# generator before the GEN_EVPN extension. An optional knob must leave them
# byte-identical.
DEFAULT_DIGESTS = {
    "route-server": "359b92e3a66f87272c6fe46032196dceb9c0823abff6acce5a6b31f419fa6f29",
    "route-reflector": "978c07ba1d7d0222403c76a5e6dc0c90908433666b1e29e362625e4eca9ab0a7",
}
DEFAULT_FILES = ("config.toml", "member.rpol", "gen-a.rpol", "gen-b.rpol")


class EvpnScenarioTests(unittest.TestCase):
    def generate(self, directory: Path, env: dict[str, str]):
        clean = {key: value for key, value in os.environ.items() if not key.startswith("GEN_")}
        return subprocess.run(
            [sys.executable, str(GENERATOR), "8", str(directory), "1790"],
            env={**clean, **env}, capture_output=True, text=True, check=False,
        )

    def test_default_outputs_stay_byte_identical(self):
        for mode, env in (("route-server", {}), ("route-reflector", {"GEN_IBGP_RR_ASN": "64512"}),
                          ("route-reflector", {"GEN_IBGP_RR_ASN": "64512", "GEN_EVPN": "0"})):
            with self.subTest(mode=mode, env=env), tempfile.TemporaryDirectory(
                prefix="evpn-gen-", dir="/tmp"
            ) as tmp:
                out = Path(tmp) / "scenario"
                result = self.generate(out, env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(DEFAULT_FILES))
                digest = hashlib.sha256()
                for name in DEFAULT_FILES:
                    digest.update(name.encode() + b"\0")
                    digest.update((out / name).read_text()
                                  .replace(str(out.resolve()), "<OUT>").encode())
                self.assertEqual(digest.hexdigest(), DEFAULT_DIGESTS[mode])

    def test_evpn_generations_are_valid_and_differ_only_by_description(self):
        with tempfile.TemporaryDirectory(prefix="evpn-gen-", dir="/tmp") as tmp:
            out = Path(tmp) / "scenario"
            result = self.generate(out, {"GEN_IBGP_RR_ASN": "64512", "GEN_EVPN": "1"})
            self.assertEqual(result.returncode, 0, result.stderr)
            live = (out / "config.toml").read_text()
            gen_a = (out / "config-gen-a.toml").read_text()
            gen_b = (out / "config-gen-b.toml").read_text()
            self.assertEqual(live, gen_a, "the daemon starts on generation A")
            for suffix, text in (("gen-a", gen_a), ("gen-b", gen_b)):
                config = tomllib.loads(text)
                self.assertEqual(config["global"]["asn"], 64512)
                self.assertEqual(config["global"]["cluster_id"], "10.0.0.1")
                self.assertNotIn("policy", config)
                self.assertEqual(len(config["neighbors"]), 8)
                for index, neighbor in enumerate(config["neighbors"]):
                    self.assertEqual(neighbor, {
                        "address": f"127.1.0.{index + 1}",
                        "remote_asn": 64512,
                        "route_reflector_client": True,
                        "families": ["l2vpn_evpn"],
                        "hold_time": 180,
                        "description": f"evpn-rr-client-{index} {suffix}",
                    })
            changed = [(a, b) for a, b in zip(gen_a.splitlines(), gen_b.splitlines()) if a != b]
            self.assertEqual(len(gen_a.splitlines()), len(gen_b.splitlines()))
            self.assertEqual(len(changed), 8)
            for line_a, line_b in changed:
                self.assertTrue(line_a.startswith("description = ") and line_a.endswith(' gen-a"'))
                self.assertEqual(line_b, line_a[: -len(' gen-a"')] + ' gen-b"')

    def test_evpn_rejects_unsupported_combinations(self):
        cases = [
            {"GEN_EVPN": "1"},
            {"GEN_EVPN": "2", "GEN_IBGP_RR_ASN": "64512"},
            {"GEN_EVPN": "1", "GEN_IBGP_RR_ASN": "64512", "GEN_DUALSTACK": "1"},
            {"GEN_EVPN": "1", "GEN_IBGP_RR_ASN": "64512", "GEN_FILTER_COUNT": "1"},
        ]
        with tempfile.TemporaryDirectory(prefix="evpn-gen-", dir="/tmp") as tmp:
            for index, env in enumerate(cases):
                with self.subTest(env=env):
                    out = Path(tmp) / str(index)
                    result = self.generate(out, env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("GEN_EVPN", result.stderr)
                    self.assertFalse(out.exists())


class ExportPairsScenarioTests(unittest.TestCase):
    def generate(self, directory: Path, changed: int | None, pairs: str | None,
                 extra_env: dict[str, str] | None = None):
        env = {key: value for key, value in os.environ.items() if not key.startswith("GEN_")}
        if pairs is not None:
            env["GEN_EXPORT_PAIRS"] = pairs
        env.update(extra_env or {})
        args = [sys.executable, str(GENERATOR), "8", str(directory), "1790"]
        if changed is not None:
            args.append(str(changed))
        return subprocess.run(args, env=env, capture_output=True, text=True, check=False)

    def test_one_pair_is_byte_identical_to_absent(self):
        with tempfile.TemporaryDirectory(prefix="pairs-gen-", dir="/tmp") as tmp:
            outputs = []
            out = Path(tmp) / "scenario"
            for pairs in [None, "1"]:
                result = self.generate(out, 7, pairs)
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append({path.name: path.read_bytes() for path in out.iterdir()})
            self.assertEqual(outputs[0], outputs[1])

    def test_pairs_split_changed_peers_into_distinct_contiguous_chains(self):
        with tempfile.TemporaryDirectory(prefix="pairs-gen-", dir="/tmp") as tmp:
            out = Path(tmp) / "scenario"
            result = self.generate(out, 7, "3")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("export_pairs=3(cohort=3, remainder=4)", result.stdout)
            neighbors = tomllib.loads((out / "config.toml").read_text())["neighbors"]
            chains = [neighbor.get("export_policy_chain") for neighbor in neighbors]
            self.assertEqual(chains, [None, None, None, ["member-out-1"], ["member-out-1"],
                                      ["member-out-2"], ["member-out-2"], ["stable-out"]])
            for generation, community in [("gen-a.rpol", "65400:1000"), ("gen-b.rpol", "65400:2000")]:
                policy = (out / generation).read_text()
                for pair in (1, 2):
                    self.assertIn(f"policy member-out-{pair} {{\n    term tag {{ add community "
                                  f"{community}; add community 65401:{pair}; accept }}", policy)
                self.assertNotIn("member-out-3", policy)

    def test_filtering_generation_rejects_the_named_set_in_every_pair(self):
        with tempfile.TemporaryDirectory(prefix="pairs-gen-", dir="/tmp") as tmp:
            out = Path(tmp) / "scenario"
            result = self.generate(out, 7, "3", {"GEN_FILTER_COUNT": "1"})
            self.assertEqual(result.returncode, 0, result.stderr)
            drop = "    term drop-filtered { if route.prefix in filtered { reject } }\n"
            gen_b = (out / "gen-b.rpol").read_text()
            for chain, tag in [("member-out", "add community 65400:2000; accept"),
                               ("member-out-1", "add community 65400:2000; add community 65401:1"),
                               ("member-out-2", "add community 65400:2000; add community 65401:2")]:
                self.assertIn(f"policy {chain} {{\n{drop}    term tag {{ {tag}", gen_b)
            self.assertEqual(gen_b.count(drop), 3)
            self.assertNotIn("drop-filtered", (out / "gen-a.rpol").read_text())

    def test_peer_context_gates_every_changed_chain_in_both_generations(self):
        with tempfile.TemporaryDirectory(prefix="pairs-gen-", dir="/tmp") as tmp:
            outputs = []
            out = Path(tmp) / "plain"
            for knob in [None, "0"]:
                extra = {} if knob is None else {"GEN_EXPORT_PEER_CONTEXT": knob}
                result = self.generate(out, 7, "3", extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append({path.name: path.read_bytes() for path in out.iterdir()})
            self.assertEqual(outputs[0], outputs[1])
            out = Path(tmp) / "gated"
            result = self.generate(out, 7, "3", {"GEN_EXPORT_PEER_CONTEXT": "1",
                                                 "GEN_FILTER_COUNT": "1"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("export_peer_context(changed chains ungrouped)", result.stdout)
            gate = "    term peer-gate { if peer.asn == 64496 { reject } }\n"
            drop = "    term drop-filtered { if route.prefix in filtered { reject } }\n"
            for generation in ["gen-a.rpol", "gen-b.rpol"]:
                policy = (out / generation).read_text()
                filtering = drop if generation == "gen-b.rpol" else ""
                for chain in ["member-out", "member-out-1", "member-out-2"]:
                    self.assertIn(f"policy {chain} {{\n{gate}{filtering}    term tag", policy)
                self.assertEqual(policy.count(gate), 3)
                self.assertIn("policy stable-out {\n    term tag", policy)
            # No stub uses the gated ASN.
            neighbors = tomllib.loads((out / "config.toml").read_text())["neighbors"]
            self.assertNotIn(64496, [neighbor["remote_asn"] for neighbor in neighbors])

    def test_peer_context_rejects_invalid_and_non_mixed_shapes(self):
        with tempfile.TemporaryDirectory(prefix="pairs-gen-", dir="/tmp") as tmp:
            for index, (changed, extra) in enumerate([
                (None, {"GEN_EXPORT_PEER_CONTEXT": "1"}),
                (7, {"GEN_EXPORT_PEER_CONTEXT": "yes"}),
                (7, {"GEN_EXPORT_PEER_CONTEXT": "1", "GEN_IBGP_RR_ASN": "65000"}),
            ]):
                with self.subTest(changed=changed, extra=extra):
                    out = Path(tmp) / str(index)
                    result = self.generate(out, changed, None, extra)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("GEN_EXPORT_PEER_CONTEXT", result.stderr)
                    self.assertFalse(out.exists())

    def test_pairs_reject_invalid_and_non_mixed_shapes(self):
        with tempfile.TemporaryDirectory(prefix="pairs-gen-", dir="/tmp") as tmp:
            for index, (changed, pairs) in enumerate([(None, "2"), (7, "0"), (7, "8")]):
                with self.subTest(changed=changed, pairs=pairs):
                    out = Path(tmp) / str(index)
                    result = self.generate(out, changed, pairs)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("GEN_EXPORT_PAIRS", result.stderr)
                    self.assertFalse(out.exists())


class NeighborChurnScenarioTests(unittest.TestCase):
    def test_off_is_byte_identical_and_on_reserves_only_the_next_address(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GEN_", "RELOADSTALL_"))}
        env.update(GEN_TRIP_MAX_PREFIXES="100", GEN_TRIP_RESTART_SECONDS="20")
        with tempfile.TemporaryDirectory(prefix="churn-gen-", dir="/tmp") as tmp:
            out = Path(tmp)
            args = [sys.executable, str(GENERATOR), "200", tmp, "1790", "200"]

            def generate(**options):
                subprocess.run(args, env={**env, **options}, capture_output=True, check=True)
                return {p.name: p.read_bytes() for p in out.iterdir()}

            plain = generate()
            self.assertEqual(plain, generate(RELOADSTALL_NEIGHBOR_CHURN="0"))
            baseline = tomllib.loads(plain["config.toml"].decode())
            self.assertNotIn("dynamic_neighbors", baseline)
            enabled = generate(RELOADSTALL_NEIGHBOR_CHURN="1")
            config = tomllib.loads(enabled["config.toml"].decode())
            self.assertEqual(config["neighbors"], baseline["neighbors"])
            self.assertEqual(config["dynamic_neighbors"], [
                {"prefix": "127.1.1.1/32", "remote_asn": 64712, "peer_group": "churn"},
            ])
            self.assertTrue(config["peer_groups"]["churn"]["graceful_restart"])
            for name in ("gen-a.rpol", "gen-b.rpol", "member.rpol"):
                self.assertIn(b"policy probe-none", enabled[name])


class QuietProbeScenarioTests(unittest.TestCase):
    def generate(self, directory: Path, env: dict[str, str] | None = None,
                 changed_peers: int | None = None):
        clean = {key: value for key, value in os.environ.items()
                 if not key.startswith(("GEN_", "RELOADSTALL_"))}
        args = [sys.executable, str(GENERATOR), "8", str(directory), "1790"]
        if changed_peers is not None:
            args.append(str(changed_peers))
        return subprocess.run(args, env={**clean, **(env or {})},
                              capture_output=True, text=True, check=False)

    def test_quiet_probe_adds_an_isolated_third_session(self):
        with tempfile.TemporaryDirectory(prefix="quiet-gen-", dir="/tmp") as tmp:
            off, on = Path(tmp) / "off", Path(tmp) / "on"
            for out, env in ((off, {"GEN_UPDATE_WAIT": "0"}),
                             (on, {"GEN_UPDATE_WAIT": "1", "GEN_QUIET_PROBE": "1"})):
                result = self.generate(out, env)
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(tomllib.loads((off / "config.toml").read_text())["neighbors"]), 8)
            neighbors = tomllib.loads((on / "config.toml").read_text())["neighbors"]
            self.assertEqual([n["address"] for n in neighbors[8:]],
                             ["127.1.0.9", "127.1.0.10", "127.1.0.11"])
            self.assertEqual([(n.get("import_policy_chain"), n.get("export_policy_chain"))
                              for n in neighbors[8:]],
                             [(["probe-only"], ["probe-none"]),
                              (["probe-none"], ["probe-forward"]),
                              (["quiet-only"], ["probe-none"])])
            baseline = (off / "gen-a.rpol").read_text()
            policy = (on / "gen-a.rpol").read_text()
            self.assertTrue(policy.startswith(baseline))
            probe = policy[len(baseline):]
            self.assertIn("policy quiet-only", probe)
            self.assertIn("term quiet { if route.prefix == 198.18.1.0/24 { accept } }", probe)
            self.assertIn("policy probe-forward", probe)
            self.assertNotIn("add community", probe)
            self.assertNotIn("prefix-set", probe)
            self.assertIn("quiet_probe(source=127.1.0.11, witness=127.1.0.10)", result.stdout)

    def test_quiet_probe_defaults_from_the_runtime_knob_and_gen_wins(self):
        with tempfile.TemporaryDirectory(prefix="quiet-gen-", dir="/tmp") as tmp:
            out = Path(tmp) / "default"
            result = self.generate(out, {"RELOADSTALL_QUIET_PROBE": "1",
                                         "RELOADSTALL_UPDATE_WAIT": "1"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(tomllib.loads(
                (out / "config.toml").read_text())["neighbors"]), 11)
            explicit = Path(tmp) / "explicit"
            result = self.generate(explicit, {"RELOADSTALL_QUIET_PROBE": "1",
                                              "RELOADSTALL_UPDATE_WAIT": "1",
                                              "GEN_QUIET_PROBE": "0"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(tomllib.loads(
                (explicit / "config.toml").read_text())["neighbors"]), 10)

    def test_quiet_probe_absent_or_zero_is_byte_identical(self):
        with tempfile.TemporaryDirectory(prefix="quiet-gen-", dir="/tmp") as tmp:
            for index, (left, right) in enumerate([
                ({}, {"GEN_QUIET_PROBE": "0"}),
                ({"GEN_UPDATE_WAIT": "1"},
                 {"GEN_UPDATE_WAIT": "1", "GEN_QUIET_PROBE": "0"}),
            ]):
                outputs = []
                out = Path(tmp) / str(index)
                for env in (left, right):
                    result = self.generate(out, env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    outputs.append({path.name: path.read_bytes() for path in out.iterdir()})
                self.assertEqual(outputs[0], outputs[1])

    def test_quiet_probe_rejects_invalid_and_policy_free_shapes(self):
        cases = [{"GEN_QUIET_PROBE": "yes"}, {"GEN_QUIET_PROBE": "2"},
                 {"GEN_QUIET_PROBE": "1", "GEN_UPDATE_WAIT": "0"},
                 {"GEN_QUIET_PROBE": "1", "GEN_UPDATE_WAIT": "1",
                  "GEN_IBGP_RR_ASN": "64512"}]
        with tempfile.TemporaryDirectory(prefix="quiet-gen-", dir="/tmp") as tmp:
            for index, env in enumerate(cases):
                with self.subTest(env=env):
                    out = Path(tmp) / str(index)
                    result = self.generate(out, env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("GEN_QUIET_PROBE", result.stderr)
                    self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
