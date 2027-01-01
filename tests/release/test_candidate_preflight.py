"""Run with python3 -m unittest discover -s tests/release."""

import hashlib
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest import mock

import candidate_preflight as preflight


class PreflightTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "Cargo.toml").write_text('[profile.ci]\ninherits = "release"\n')
        self.tools = mock.Mock(side_effect=lambda name: f"/usr/bin/{name}")
        self.runs = mock.Mock(return_value=(0, ""))
        self.modules = mock.Mock(return_value=True)
        self.disk = mock.Mock(return_value=100.0)
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PYTHONOPTIMIZE", None)
        os.environ.pop("TLA2TOOLS_JAR", None)
        for patcher in (
            mock.patch.object(preflight, "ROOT", self.root),
            mock.patch.object(preflight, "which", self.tools),
            mock.patch.object(preflight, "_run", self.runs),
            mock.patch.object(preflight, "module_available", self.modules),
            mock.patch.object(preflight, "disk_free_gb", self.disk),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tools_except(self, *missing):
        self.tools.side_effect = lambda name: None if name in missing else f"/usr/bin/{name}"

    def recipe(self, name, relative, content, command="bash"):
        path = self.root / "formal" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        with (self.root / "justfile").open("a") as out:
            out.write(f"{name}:\n    {command} formal/{relative}\n")

    def problems(self, selected, images=()):
        return preflight.problems(set(selected), set(images))

    def test_port_collision_names_only_selected_consumers(self):
        with mock.patch.object(preflight.socket, "socket") as create:
            def bind(endpoint):
                if endpoint[1] in (11019, 11020):
                    raise OSError("address in use")

            create.return_value.__enter__.return_value.bind.side_effect = bind
            rows = {"everything-on", "observer-histories"}
            issues = list(preflight.port_problems(rows))
            self.assertEqual([line.split(" on ")[0] for line in issues], [
                "everything-on needs TCP 11019", "observer-histories needs TCP 11019",
                "observer-histories needs TCP 11020"])
            self.assertEqual(list(preflight.port_problems({"everything-on"})), issues[:1])

    def test_rtr_metrics_override_is_probed_on_loopback(self):
        with socket.create_server(("127.0.0.1", 0)) as busy:
            port = busy.getsockname()[1]
            with mock.patch.dict(os.environ, METRICS_PORT=str(port)):
                issues = list(preflight.port_problems({"rtr-md5"}))
                self.assertTrue(any(f"rtr-md5 needs TCP {port} on 127.0.0.1" in s for s in issues))

    def test_ready_selection_has_no_problems(self):
        self.assertEqual(self.problems({"build"}), [])

    def test_missing_images_are_reported_without_pulling(self):
        def run(argv, seconds=10):
            if argv[1] == "network":
                return 0, "bridge" if argv[2] == "ls" else "[]"
            return 1, "sha256:abc\nError: No such image: ubuntu:24.04"

        self.runs.side_effect = run
        lines = self.problems({"build", "clear-f"}, {"python:3.12-slim", "ubuntu:24.04"})
        self.assertEqual(lines, ["image inspection failed: Error: No such image: ubuntu:24.04"])
        commands = [call.args[0] for call in self.runs.call_args_list]
        self.assertTrue(all("pull" not in command for command in commands))

    def test_usid_reports_missing_packet_decoder_and_host_ping(self):
        self.tools_except("ping")
        self.runs.side_effect = [(0, "abc"), (0, "[]"), (0, "sha256:abc"), (1, "missing tshark")]
        lines = self.problems({"build", "srv6-usid-frr"}, {preflight.SRV6_RUNTIME})
        self.assertIn("missing tool: ping", lines)
        self.assertIn(f"SRv6 runtime {preflight.SRV6_RUNTIME}: missing tshark", lines)

    def test_missing_docker_is_reported_once_and_skips_docker_queries(self):
        self.tools_except("docker")
        self.runs.side_effect = AssertionError("no docker command expected")
        lines = self.problems({"build", "session-options"}, {"python:3.12-slim"})
        self.assertEqual(lines, ["missing tool: docker"])

    def test_containerlab_leftovers_are_reported(self):
        self.runs.side_effect = [(0, "abc"), (0, '''[
            {"Name":"clab", "Containers":{}, "IPAM":{}},
            {"Name":"custom", "Containers":{"id":{"Name":"clab-m0-frr"}}, "IPAM":{}},
            {"Name":"other", "IPAM":{"Config":[{"Subnet":"10.234.0.0/16"}]}}
        ]'''), (0, "sha256:abc")]
        lines = self.problems({"build", "tables-rr"}, {"ubuntu:24.04"})
        self.assertEqual(lines, [
            "containerlab network in use: custom",
            "Docker network other occupies 10.234.0.0/16",
        ])

    def test_unreachable_docker_daemon_skips_image_checks(self):
        self.runs.return_value = (1, "Cannot connect to the Docker daemon")
        lines = self.problems({"build", "clear-f"}, {"ubuntu:24.04"})
        self.assertEqual(lines, ["docker daemon not reachable"])
        self.assertEqual(self.runs.call_count, 1)

    def test_disk_headroom_is_checked(self):
        self.disk.return_value = 2.0
        lines = self.problems({"build"})
        self.assertTrue(any(line.startswith("low disk space:") and "need 10 GB" in line
                            for line in lines))
        self.disk.return_value = 100.0
        self.assertEqual(self.problems({"build"}), [])
        self.disk.side_effect = OSError("not mounted")
        lines = self.problems({"build"})
        self.assertTrue(any(line.startswith("cannot check disk space") for line in lines))

    def test_disk_headroom_is_checked_at_the_temp_directory(self):
        if not Path("/dev/shm").is_dir() or Path("/dev/shm").stat().st_dev == self.root.stat().st_dev:
            self.skipTest("no separate temporary filesystem")
        with tempfile.TemporaryDirectory(dir="/dev/shm") as temp:
            with mock.patch.object(preflight.tempfile, "gettempdir", return_value=temp):
                self.disk.side_effect = lambda path: 2.0 if Path(path) == Path(temp) else 100.0
                lines = self.problems({"build"})
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("low disk space: 2.0 GB free at "))
        self.assertTrue(lines[0].endswith(f"{temp}, need 10 GB"))

    def test_missing_temp_directory_is_reported(self):
        self.disk.return_value = 100.0
        with mock.patch.object(preflight.tempfile, "gettempdir", side_effect=FileNotFoundError("no temp")):
            self.assertEqual(self.problems({"build"}), ["cannot check disk space: no temp"])

    def test_unwritable_uv_target_does_not_skip_disk_checks(self):
        self.disk.return_value = 2.0
        with mock.patch.object(preflight.tempfile, "TemporaryDirectory", side_effect=PermissionError("read only")):
            issues = self.problems({"build", "everything-on"})
        self.assertIn("cannot check uv offline cache: read only", issues)
        self.assertTrue(any(issue.startswith("low disk space:") for issue in issues))
        self.runs.assert_not_called()

    def test_ci_profile_is_checked_only_for_rows_that_use_it(self):
        (self.root / "Cargo.toml").write_text("[workspace]\n")
        self.assertIn("Cargo profile ci must inherit release in Cargo.toml",
                      self.problems({"build", "documented-limits"}))
        self.assertEqual(self.problems({"soak-evpn-rr"}), [])

    def test_python_environment_checks(self):
        with mock.patch.dict(os.environ, {"PYTHONOPTIMIZE": "1"}):
            self.assertIn("PYTHONOPTIMIZE is set; lab assertions require normal Python",
                          self.problems({"build"}))
        self.modules.side_effect = lambda module: module != "yaml"
        self.assertEqual(self.problems({"build", "monitoring"}),
                         ["missing Python module: yaml"])
        self.modules.side_effect = lambda module: False
        self.assertEqual(self.problems({"build"}), [])

    def test_formal_check_recipe_needs_cargo_without_build(self):
        self.recipe("check-aspa", "aspa/check.sh", "#!/bin/sh\ncargo test --locked\n")
        self.tools_except("cargo")
        self.assertEqual(self.problems({"check-aspa"}), ["missing tool: cargo"])

    def test_tool_requirements_follow_selected_rows(self):
        self.runs.side_effect = lambda argv: (0, "bridge" if "ls" in argv else "[]")
        for selected, missing in [
            ({"build"}, {"cargo"}),
            ({"package-install"}, {"gh"}),
            ({"build", "histories"}, {"grpcurl"}),
            ({"build", "rtr-md5"}, {"curl"}),
            ({"build", "host-and-network-trouble"}, {"protoc", "grpc_python_plugin"}),
            ({"build", "check-model-functions"}, {"just"}),
        ]:
            with self.subTest(selected=sorted(selected)):
                self.tools_except(*missing)
                with mock.patch.object(preflight, "port_problems", return_value=[]):
                    lines = self.problems(selected)
                self.assertEqual(lines,
                                 [f"missing tool: {tool}" for tool in sorted(missing)])

    def test_receipt_only_soak_row_needs_no_tools_or_docker(self):
        self.tools_except("docker", "cargo", "uv")
        self.modules.side_effect = lambda module: False
        self.assertEqual(self.problems({"soak-evpn-rr"}), [])

    def test_lean_recipes_need_their_lean_tool(self):
        self.recipe("check-aspa", "aspa/check.sh", "#!/bin/sh\nlake build --wfail\n")
        self.recipe("check-wire", "wire/check.sh", "#!/bin/sh\nrun_lean --version\n")
        with mock.patch.object(Path, "home", return_value=self.root):
            self.tools_except("lake", "lean")
            self.assertEqual(self.problems({"build", "check-aspa"}),
                             ["missing Lean tool: lake (install elan)"])
            self.assertEqual(self.problems({"build", "check-wire"}),
                             ["missing Lean tool: lean (install elan)"])

    def test_tlc_checks_java_and_pinned_jar_offline(self):
        sha = hashlib.sha256(b"jar").hexdigest()
        (self.root / "formal").mkdir(exist_ok=True)
        (self.root / "formal/tlc.sh").write_text(f"version=1.8.0\nsha={sha}\n")
        self.recipe("check-bfd", "bfd/check.sh", "source formal/tlc.sh\n")
        jar = self.root / "tla2tools-1.8.0.jar"
        self.runs.side_effect = AssertionError("preflight must not run a download")
        with mock.patch.dict(os.environ, {"TLA2TOOLS_JAR": str(jar)}):
            self.tools_except("java")
            lines = self.problems({"build", "check-bfd"})
            self.assertIn("missing tool: java (needed by TLC)", lines)
            self.assertTrue(any(line.startswith("missing TLC jar:")
                                and "TLA2TOOLS_JAR" in line for line in lines))
            jar.write_bytes(b"wrong")
            self.tools_except()
            self.assertEqual(self.problems({"build", "check-bfd"}),
                             [f"TLC jar SHA-256 mismatch: {jar}"])
            jar.write_bytes(b"jar")
            self.assertEqual(self.problems({"build", "check-bfd"}), [])
        self.runs.assert_not_called()

    def test_kani_recipe_requires_the_pinned_version(self):
        self.recipe("check-kani", "kani/check.py",
                    'VERSION = "0.69.0"\ncargo kani\n', "python3")
        self.tools.side_effect = lambda name: str(self.root / "bin" / name)
        receipt = self.root / ".crates.toml"
        driver = self.root / ".kani/kani-0.69.0/bin/kani-driver"
        driver.parent.mkdir(parents=True)
        driver.touch()
        with mock.patch.object(Path, "home", return_value=self.root):
            receipt.write_text('[v1]\n"kani-verifier 0.68.0 (registry)" = ["cargo-kani"]')
            self.assertEqual(self.problems({"check-kani"}),
                             ["missing cargo-kani 0.69.0 installation on PATH"])
            receipt.write_text('[v1]\n"kani-verifier 0.69.0 (registry)" = ["cargo-kani"]')
            self.assertEqual(self.problems({"check-kani"}), [])
        self.runs.assert_not_called()

    def test_uv_rows_check_python312_and_offline_cache(self):
        self.tools_except("uv", "python3.12")
        self.runs.side_effect = AssertionError("no uv command without uv and python3.12")
        self.assertEqual(self.problems({"build", "everything-on"}),
                         ["missing tool: python3.12", "missing tool: uv"])
        self.tools_except()
        calls = []

        def offline_failure(argv, seconds=10):
            calls.append((argv, seconds))
            return 1, "Failed to resolve packages: not found in cache\nmore text"

        self.runs.side_effect = offline_failure
        lines = self.problems({"build", "everything-on"})
        self.assertEqual(lines, [
            "uv offline cache is incomplete for Python 3.12: "
            "Failed to resolve packages: not found in cache",
        ])
        argv, seconds = calls[0]
        self.assertEqual(argv[:4], ["uv", "pip", "install", "--offline"])
        self.assertIn("--dry-run", argv)
        self.assertIn("--python", argv)
        self.assertIn("3.12", argv)
        self.assertIn("grpcio-tools==1.86.1", argv)
        self.assertNotIn("tomli-w==1.2.0", argv)
        self.assertNotIn("googleapis-common-protos==1.76.0", argv)
        self.assertLessEqual(seconds, 60)
        for name, required, absent in (
                ("documented-limits", "googleapis-common-protos==1.76.0", "tomli-w==1.2.0"),
                ("reload-matrix", "tomli-w==1.2.0", "googleapis-common-protos==1.76.0")):
            calls.clear()
            self.problems({"build", name})
            argv = calls[0][0]
            self.assertIn(required, argv)
            self.assertNotIn(absent, argv)
        self.runs.side_effect = lambda argv, seconds=10: (0, "Resolved 6 packages")
        self.assertEqual(self.problems({"build", "everything-on"}), [])
