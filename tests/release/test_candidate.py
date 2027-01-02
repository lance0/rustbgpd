"""Run with python3 -m unittest discover -s tests/release."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import candidate

SHA = "a" * 40
CAPACITY = ("capacity cases: owner global\ncapacity passed: owner\ncapacity passed: global\n"
            "PREFLIGHT streams=free\n")


class CandidateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "check.log"

    def main(self, *args, **parts):
        """Run the command with parts of it replaced; return its exit status and checks."""
        parts = {"clean": mock.Mock(), "HERE": candidate.HERE} | parts
        with mock.patch.multiple(candidate, **parts), mock.patch("builtins.print"), \
                mock.patch.object(sys, "argv", ["candidate.py", "--commit", SHA, "--out", str(self.root), *args]):
            status = candidate.main()
        return status, self.checks()

    def checks(self):
        return json.loads((self.root / "summary.json").read_text())["checks"]

    def fake_test_binary(self, available, results, stdout):
        path = self.root / "fake-test"
        config = json.dumps(dict(available=available, results=results, stdout=stdout))
        path.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"config = json.loads({config!r})\n"
            "args = sys.argv[1:]\n"
            "if '--list' in args:\n"
            "    print('\\n'.join(f'{name}: test' for name in config['available']))\n"
            "    sys.exit(0)\n"
            "if '--logfile' in args:\n"
            "    Path(args[args.index('--logfile') + 1]).write_text(config['results'])\n"
            "sys.stdout.write(config['stdout'])\n"
        )
        path.chmod(0o700)
        return path

    def check_contract(self, names, available, results, stdout):
        binary = self.fake_test_binary(available, results, stdout)
        tests = {"fake:bin:fake": set(names)}
        binaries = {"fake:bin:fake": (binary, self.root)}
        with mock.patch.object(candidate, "contract_review", return_value=[]):
            return candidate.contract(self.root, tests, len(names), binaries)

    def soak(self, name, *, profile="release", failed=False, **changes):
        run = self.root / name
        run.mkdir(exist_ok=True)
        meta = {"git_head": SHA, "soak_seconds": 86400, **candidate.SOAKS[name], **changes}
        if name.endswith("-flagship"):
            meta.setdefault("live_rounds", 48)
        if name == "soak-rs-flagship":
            meta.setdefault("planned_reloads", 48)
            meta.setdefault("planned_trips", 6)
        if name == "soak-rr-flagship":
            meta.setdefault("churn_cycle_floor", 2764800)
        logs = [f"{'a' * 64}  /build/target/{profile}/{binary}\n" for binary in ("rustbgpd", "rbgp")]
        if name.endswith("-flagship"):
            logs.append(f"{'b' * 64}  /build/target/scale/reloadstall\n")
        if name == "soak-evpn-rr":
            logs.append(f"{'b' * 64}  /build/target/release/evpn-rr-soak\n")
        (run / "binaries.sha256").write_text("".join(logs))
        verdict = {"verdict": "pass", "gates": {"rss": {"pass": True}}}
        if failed:
            verdict = {"verdict": "fail", "gates": {"unrelated_client": {"pass": False, "value": 4.2504, "limit": 1.0}}}
        (run / "run.json").write_text(json.dumps(meta))
        (run / "verdict.json").write_text(json.dumps(verdict))
        (run / "cleanup.complete").write_text("status=failed\nexit_status=1\n" if failed else "status=normal\nexit_status=0\n")
        analyzer = subprocess.CompletedProcess([], int(failed), json.dumps(verdict), "")
        with mock.patch.object(candidate.subprocess, "run", return_value=analyzer):
            return candidate.manual_result(name, SHA, self.root)

    def test_partial_run_does_not_qualify_the_candidate(self):
        reviewed = mock.Mock(return_value="1 models: no listed function changed")
        status, checks = self.main("--only", "check-model-functions", run=reviewed)
        self.assertEqual(status, 0)
        self.assertEqual(checks.pop("check-model-functions")["result"], "PASS")
        self.assertGreater(len(checks), 40)
        self.assertEqual({row["result"] for row in checks.values()}, {"NOT RUN"})

    def test_failed_attempt_survives_a_successful_repeat(self):
        name = "check-model-functions"
        _, checks = self.main("--only", name, run=mock.Mock(side_effect=ValueError("changed model")))
        receipt = self.root / checks[name]["logs"] / "summary.json"
        _, repeated = self.main("--only", "failed", run=mock.Mock(return_value="1 models: no listed function changed"))
        self.assertEqual(repeated[name]["result"], "PASS")
        failed = json.loads(receipt.read_text())["checks"][name]
        self.assertEqual(failed["result"], "FAIL")
        self.assertIn("changed model", failed["reason"])

    def test_old_summary_cannot_hide_a_newer_failure(self):
        name = "check-model-functions"
        self.main("--only", name, run=mock.Mock(return_value="1 models: no listed function changed"))
        summary = self.root / "summary.json"
        passed = summary.read_bytes()
        self.main("--only", name, run=mock.Mock(side_effect=ValueError("changed model")))
        summary.unlink()
        summary.write_bytes(passed)
        with self.assertRaises(SystemExit) as error, mock.patch("sys.stderr") as err:
            self.main("--resume", "--only", name)
        self.assertEqual(error.exception.code, 2)
        self.assertIn("inconsistent attempt", str(err.write.call_args_list))

    def test_resume_rediscovers_lab_artifacts_without_replacing_passed_build(self):
        def build(root, tests, binaries):
            binaries["rustbgpd"] = (root / "rustbgpd", root)
            return "built"

        _, before = self.main("--only", "build", build=build)
        lab = mock.Mock(return_value="complete")
        status, after = self.main("--resume", "--only", "histories", build=build, histories=lab)
        self.assertEqual(status, 0)
        self.assertEqual(after["build"], before["build"])
        self.assertEqual(lab.call_args.args[1], self.root / after["histories"]["logs"])

    def test_resume_retries_failed_build_for_a_passed_lab(self):
        def build(root, tests, binaries):
            binaries["rustbgpd"] = (root / "rustbgpd", root)
            return "built"

        status, _ = self.main("--only", "histories", build=build,
                              histories=mock.Mock(return_value="complete"))
        self.assertEqual(status, 0)
        status, _ = self.main("--only", "build",
                              build=mock.Mock(side_effect=ValueError("build broke")))
        self.assertEqual(status, 1)
        retry = mock.Mock(side_effect=ValueError("build still broke"))
        histories = mock.Mock(return_value="complete")
        status, checks = self.main("--resume", "--only", "histories", build=retry, histories=histories)
        self.assertEqual(status, 1)
        retry.assert_called_once()
        histories.assert_not_called()
        self.assertEqual(checks["build"]["result"], "FAIL")

    def test_long_receipt_path_preserves_failed_session_evidence(self):
        import socket

        root = self.root / ("long-output-" * 12)
        root.mkdir()
        for name, nested in (("sessions-rr", ""), ("clear-f", "comparison")):
            with self.assertRaisesRegex(ValueError, "failed session"):
                with candidate.comparison_work(root, name) as work:
                    lane = work / nested / "0"
                    lane.mkdir(parents=True)
                    with socket.socket(socket.AF_UNIX) as control:
                        control.bind(str(lane / "control"))
                        (lane / "tables.jsonl").write_text("evidence")
                        raise ValueError("failed session")
            saved = root / name / nested / "0"
            self.assertEqual((saved / "tables.jsonl").read_text(), "evidence")
            self.assertFalse((saved / "control").exists())

    def test_lab_receipts_identify_the_driver_images(self):
        interop = candidate.HERE.parent / "interop"
        monitoring = runpy.run_path(str(interop / "monitoring/images.py"))
        session = {runpy.run_path(str(interop / "session-options" / adapter))["IMAGE"]
                   for adapter in ("gopeer.py", "bird.py", "frr.py")}
        for lab, expected in [
            ("session-options", session),
            ("monitoring", set(monitoring["IMAGES"])),
            ("exchange-filters", {"python:3-slim", monitoring["BIRD"]}),
            ("reflector-features", {"python:3-slim", monitoring["BIRD"]}),
        ]:
            images = {}
            with self.subTest(lab=lab), mock.patch.object(
                candidate, "output", side_effect=lambda *args: json.dumps([{"Id": args[-1]}])
            ), mock.patch.object(candidate, "run", side_effect=ValueError("driver started")):
                with self.assertRaisesRegex(ValueError, "driver started"):
                    candidate.lab(self.root, lab, self.root, images)
                self.assertEqual(set(images), expected)

    def test_outer_netns_success_cannot_hide_a_skipped_inner_test(self):
        ends = {"srv6": ["srv6_inner", "forwarded_inner"], "vrf_routes": ["vrf_routes_inner"],
                "replaced_vrf": ["srv6_edge::tests::netns_replaced_vrf_inner"],
                "locator_change": ["srv6_edge::imports::tests::netns_locator_change_inner"]}
        good = {inner: f"test {inner} ... ok\n" for inners in ends.values() for inner in inners}

        def lab(rows):
            def receipt(log, command, **kwargs):
                return "".join(rows[inner] for inner in ends[command[-1]]) + "test outer ... ok\n"
            with mock.patch.object(candidate, "image"), \
                    mock.patch.object(candidate, "run", side_effect=receipt):
                return candidate.lab(self.root, "srv6-netns", self.root, {})

        self.assertEqual(lab(good), "completed")
        for inner in good:
            for row in ("", f"test {inner}_renamed ... ok\n", f"test {inner} ... ignored\n"):
                with self.subTest(inner=inner, row=row), self.assertRaisesRegex(ValueError, f"no completed {inner}$"):
                    lab(good | {inner: row})

    def test_feature_row_rejects_renamed_or_ignored_test(self):
        key = "rustbgpd:bin:rustbgpd"
        for listing, result, reason in [(["other"], "ok other", "0 matches"),
                                        (["wanted"], "ignored wanted", "no pass")]:
            with self.subTest(listing=listing):
                binary = self.fake_test_binary(listing, result + "\n", "test wanted ... ok\n")
                with self.assertRaisesRegex(ValueError, reason):
                    candidate.named_tests(self.root, {key: {"wanted"}}, {key: (binary, self.root)}, [])

    def test_fib_netns_needs_each_child_not_just_the_parent_summary(self):
        binaries = {"rustbgpd:bin:rustbgpd": (self.root / "tests", self.root)}
        event = "fib_runtime::tests::recursive::netns_tracking_route_and_link_wakes"
        lines = "".join(f"test {test} ... ok\n" for test in candidate.FIB_TESTS if test != event)
        with mock.patch.object(candidate, "image"), mock.patch.object(
                candidate, "run", return_value=lines + "test result: ok. 12 passed; 0 failed\n"):
            with self.assertRaisesRegex(ValueError, event):
                candidate.fib_netns(self.root, binaries, {})

    def test_lab_summary_cannot_replace_a_lost_or_duplicate_check(self):
        for name, count, suffix in (("vrf-neighbors", 25, ""), ("networks-frr", 8, "; artifacts in lab")):
            passes = "".join(f"PASS: probe {i}\n" for i in range(count - 1))
            for last in ("", "PASS: probe 0\n"):
                text = f"{passes}{last}{count} checks passed{suffix}\n"
                with self.subTest(name=name, last=last), mock.patch.object(candidate, "image"), \
                        mock.patch.object(candidate, "run", return_value=text):
                    with self.assertRaisesRegex(ValueError, f"incomplete {name}"):
                        candidate.lab(self.root, name, self.root, {})

    def test_recursive_lab_rejects_the_old_gateway_after_ospf_moves(self):
        name = "fib-recursive-next-hops"
        folder = self.root / name
        folder.mkdir()
        old = {"total_count": 10000, "routes": [{"state": "installed", "next_hops": ["10.99.1.2"]}]}
        for stage in ("initial", "moved"):
            (folder / f"{stage}.json").write_text(json.dumps(old))
        text = ("initial: 10000 routes via 10.99.1.2, 52 ms since observing OSPF route\n"
                "moved: 10000 routes via 10.99.2.2, 38 ms since observing OSPF route\n")
        with mock.patch.object(candidate, "image"), mock.patch.object(candidate, "run", return_value=text):
            with self.assertRaisesRegex(ValueError, "wrong moved FIB view"):
                candidate.lab(self.root, name, self.root, {})

    def test_srv6_requires_final_summary_even_after_passing_probes(self):
        for name in candidate.SRV6_LABS:
            with self.subTest(name=name), mock.patch.object(candidate, "image"), \
                    mock.patch.object(candidate, "run", return_value="PASS: preflight\nPASS: pings\n"):
                with self.assertRaisesRegex(ValueError, name):
                    candidate.lab(self.root, name, self.root, {})

    def test_partial_boundary_run_cannot_pass_on_successful_exit(self):
        with mock.patch.object(candidate, "run", return_value="partial.py case_one\n"), \
                mock.patch.object(candidate, "image"):
            with self.assertRaisesRegex(ValueError, "incomplete documented limits"):
                candidate.lab(self.root, "documented-limits", self.root, {})

    def test_write_recovery_requires_each_declared_case_once(self):
        cases = [f"case_{i}" for i in range(20)] + ["mixed_new_neighbor"]
        inventory = "recovery cases: " + " ".join(cases) + "\n"
        rows = [f"{name} points 1 trials 5 failures 0\n" for name in cases]
        with mock.patch.object(candidate, "image"), mock.patch.object(candidate, "run") as run:
            run.return_value = inventory + "".join(rows)
            self.assertEqual(candidate.lab(self.root, "write-recovery", self.root, {}), "completed")
            for receipt in (rows[:-1], rows[:-1] + [rows[0]], rows + [rows[0]]):
                run.return_value = inventory + "".join(receipt)
                with self.assertRaisesRegex(ValueError, "incomplete write recovery"):
                    candidate.lab(self.root, "write-recovery", self.root, {})

    def test_matrix_rows_require_each_declared_success_once(self):
        for name, inventory, successes, summary in (
            ("session-options", "session cases: ao bfd\n",
             ["passed profile: ao\n", "passed profile: bfd\n"], "2 histories 15 steps 1s\n"),
            ("host-and-network-trouble", "fault cases: 0:clock 1:clock\n",
             ["end 0 clock 1s\n", "end 1 clock 2s\n"], "PASS 2\n"),
            ("exchange-features", "exchange cases: 0:paths 1:paths\n",
             ["PASS 0 paths initial\n", "PASS 1 paths initial\n"], "2 of 2 exchanges passed; failed seeds: []\n"),
            ("library-crates", "feature cases: none codec\n",
             [f"Testing: {case}\ntest result: ok. 1 passed;\n" for case in ("none", "codec")], ""),
        ):
            with self.subTest(name=name), mock.patch.object(candidate, "image"), \
                    mock.patch.object(candidate, "run") as run:
                run.return_value = inventory + "".join(successes) + summary
                self.assertEqual(candidate.lab(self.root, name, self.root, {}), "completed")
                for broken in (successes[:1], successes[:1] * 2, successes + successes[:1]):
                    run.return_value = inventory + "".join(broken) + summary
                    with self.assertRaisesRegex(ValueError, "incomplete"):
                        candidate.lab(self.root, name, self.root, {})

    def test_reload_matrix_requires_each_selected_case_once(self):
        cases = ["neighbors.hold_time", "neighbors.hold_time+neighbors.log_level", "invalid.hold_tiem"]
        head = f"MATRIX 1 settings\nreload cases: {' '.join(cases)}\n"
        rows = [f"PASS {case} {mode}\n" for case, mode in zip(cases, ("tx api hup", "mix", "invalid"))]
        with mock.patch.object(candidate, "image"), mock.patch.object(candidate, "run") as run:
            run.return_value = head + "".join(rows)
            self.assertEqual(candidate.lab(self.root, "reload-matrix", self.root, {}), "completed")
            for i, case in enumerate(cases):
                others = rows[:i] + rows[i + 1:]
                for broken in (others, [*others, f"PASS {case}_renamed hup\n"], [*others, f"SKIP {case}\n"],
                               [*others, f"PASS {case} \n"], [*rows, rows[i]]):
                    with self.subTest(case=case, broken=broken):
                        run.return_value = head + "".join(broken)
                        with self.assertRaisesRegex(ValueError, "incomplete reload-matrix"):
                            candidate.lab(self.root, "reload-matrix", self.root, {})
            run.return_value = "MATRIX 1 settings\n" + "".join(rows)
            with self.assertRaisesRegex(ValueError, "incomplete reload-matrix"):
                candidate.lab(self.root, "reload-matrix", self.root, {})

    def test_flowspec_histories_without_capacity_probe_do_not_qualify(self):
        partial = "PREFLIGHT invalid=111 token=ok\nPASS histories=3 elapsed=30.0s\n"
        with mock.patch.object(candidate, "run", return_value=partial):
            with self.assertRaisesRegex(ValueError, "FlowSpec capacity checks"):
                candidate.lab(self.root, "flowspec-histories", self.root, {})

    def test_flowspec_histories_without_invalid_probe_do_not_qualify(self):
        partial = CAPACITY + "PASS histories=3 elapsed=30.0s\n"
        with mock.patch.object(candidate, "run", return_value=partial):
            with self.assertRaisesRegex(ValueError, "FlowSpec input checks"):
                candidate.lab(self.root, "flowspec-histories", self.root, {})

    def test_flowspec_histories_below_the_invalid_floor_does_not_qualify(self):
        for invalid in (0, 1, 110):
            partial = f"PREFLIGHT invalid={invalid} token=ok\n" + CAPACITY + "PASS histories=3 elapsed=30.0s\n"
            with mock.patch.object(candidate, "run", return_value=partial):
                with self.assertRaisesRegex(ValueError, "FlowSpec input checks"):
                    candidate.lab(self.root, "flowspec-histories", self.root, {})

    def test_flowspec_histories_accepts_more_than_the_invalid_floor(self):
        text = "PREFLIGHT invalid=112 token=ok\n" + CAPACITY + "PASS histories=3 elapsed=30.0s\n"
        with mock.patch.object(candidate, "run", return_value=text):
            self.assertEqual(candidate.lab(self.root, "flowspec-histories", self.root, {}), "completed")

    def test_duplicate_capacity_success_cannot_replace_a_missing_case(self):
        partial = ("PREFLIGHT invalid=111 token=ok\n" + CAPACITY.replace("passed: owner", "passed: global")
                   + "PASS histories=3 elapsed=30.0s\n")
        with mock.patch.object(candidate, "run", return_value=partial):
            with self.assertRaisesRegex(ValueError, "FlowSpec capacity checks"):
                candidate.lab(self.root, "flowspec-histories", self.root, {})

    def test_flowspec_histories_requires_the_three_short_histories(self):
        partial = "PREFLIGHT invalid=111 token=ok\n" + CAPACITY + "PASS histories=2 elapsed=30.0s\n"
        with mock.patch.object(candidate, "run", return_value=partial):
            with self.assertRaisesRegex(ValueError, "flowspec-histories"):
                candidate.lab(self.root, "flowspec-histories", self.root, {})

    def test_observer_histories_requires_the_seed_quiet_floor(self):
        for points in (0, 1, 228):
            text = f"PASS observer histories=4 quiet_points={points} lag=1\n"
            with mock.patch.object(candidate, "run", return_value=text):
                with self.assertRaisesRegex(ValueError, "observer-histories: .* below 229"):
                    candidate.lab(self.root, "observer-histories", self.root, {})
        for points in (229, 400):
            text = f"PASS observer histories=4 quiet_points={points} lag=1\n"
            with mock.patch.object(candidate, "run", return_value=text):
                self.assertEqual(candidate.lab(self.root, "observer-histories", self.root, {}), "completed")

    def test_observer_histories_requires_four_histories_and_lag_probe(self):
        for line in ("PASS observer histories=3 quiet_points=400 lag=1\n",
                     "PASS observer histories=4 quiet_points=400 lag=0\n"):
            with mock.patch.object(candidate, "run", return_value=line):
                with self.assertRaisesRegex(ValueError, "observer-histories"):
                    candidate.lab(self.root, "observer-histories", self.root, {})

    def test_everything_on_requires_seed_one_and_full_steps(self):
        for payload in ({"seed": 2, "steps": 100, "elapsed": 1.0},
                        {"seed": 1, "steps": 99, "elapsed": 1.0}):
            with mock.patch.object(candidate, "run", return_value=json.dumps(payload) + "\n"):
                with self.assertRaisesRegex(ValueError, "everything-on"):
                    candidate.lab(self.root, "everything-on", self.root, {})

    def test_flowspec_controller_requires_seed_9_and_steps(self):
        for line in ("PASS seed=8 steps=17 elapsed=1.0s\n",
                     "PASS seed=9 steps=0 elapsed=1.0s\n"):
            with mock.patch.object(candidate, "run", return_value=line):
                with self.assertRaisesRegex(ValueError, "flowspec-controller"):
                    candidate.lab(self.root, "flowspec-controller", self.root, {})

    def test_labs_use_the_candidate_binaries(self):
        folder = self.root / "artifacts" / "debug"
        for name, flag, marker in (
            ("flowspec-controller", "--bin-dir", "PASS seed=9 steps=17 elapsed=1.0s"),
            ("operators-at-once", "--bin-dir", "PASS histories=32 elapsed=1.0s"),
            ("monitoring", "--bin-dir", "Replayed 2 alerts with original holds and series expiry"),
            ("policy-reference", "--bin", "BMP, MRT, rejected routes, events, counters and explanations agree"),
        ):
            with self.subTest(name=name), mock.patch.object(candidate, "image"), \
                    mock.patch.object(candidate, "run", return_value=marker) as run:
                candidate.lab(self.root, name, folder, {})
                self.assertEqual(run.call_args.args[1][-2:], [flag, str(folder)])

    def test_reload_matrix_mounts_the_selected_binaries(self):
        folder = self.root / "artifacts" / "debug"
        folder.mkdir(parents=True)
        for name, body in (("uv", "exit 0"), ("docker", 'printf "%s\\n" "$@"')):
            stub = self.root / name
            stub.write_text(f"#!/bin/sh\n{body}\n")
            stub.chmod(0o755)
        env = dict(os.environ, BIN=str(folder), PATH=f"{self.root}:{os.environ['PATH']}")
        argv = subprocess.check_output(["bash", "tests/interop/reload-matrix/run.sh"], env=env, text=True)
        self.assertIn(f"{folder}:/bin-under-test:ro", argv.splitlines())

    def test_flowspec_histories_uses_the_candidate_binaries(self):
        folder = self.root / "artifacts" / "debug"
        seen = []

        def fake_run(log, command, **kwargs):
            seen.append([str(arg) for arg in command])
            return "PREFLIGHT invalid=111 token=ok\n" + CAPACITY + "PASS histories=3 elapsed=1.00s\n"

        with mock.patch.object(candidate, "run", side_effect=fake_run), \
                mock.patch.object(candidate, "image"):
            candidate.lab(self.root, "flowspec-histories", folder, {})
        self.assertEqual(seen[0][-2:], ["--bin-dir", str(folder)])

    def test_interrupted_repeat_does_not_leave_the_old_result(self):
        reviewed = mock.Mock(return_value="1 models: no listed function changed")
        self.main("--only", "check-model-functions", run=reviewed)
        with self.assertRaises(KeyboardInterrupt):
            self.main("--only", "check-model-functions", run=mock.Mock(side_effect=KeyboardInterrupt))
        self.assertEqual(self.checks()["check-model-functions"]["result"], "NOT RUN")

    def test_interrupted_run_keeps_the_failures_it_found(self):
        name = "package-install"
        results = mock.Mock(side_effect=[("FAIL", "missing checks"), KeyboardInterrupt])
        with self.assertRaises(KeyboardInterrupt):
            self.main("--only", "manual", manual_result=results)
        row = self.checks()[name]
        self.assertEqual((row["result"], row["reason"]), ("FAIL", "missing checks"))
        attempt = json.loads((self.root / row["logs"] / "summary.json").read_text())
        self.assertEqual(attempt["checks"][name], row)
        repeat = mock.Mock(return_value=("PASS", "complete"))
        self.main("--only", "failed", manual_result=repeat)
        repeat.assert_called_once_with(name, SHA, self.root)

    def test_unexpected_error_is_a_failed_check(self):
        status, checks = self.main("--only", "check-model-functions", run=mock.Mock(side_effect=IndexError))
        self.assertEqual((status, checks["check-model-functions"]["result"]), (1, "FAIL"))

    def test_resume_retries_a_pass_from_a_dirty_interrupted_run(self):
        name = "check-model-functions"
        clean = mock.Mock()

        def review(*args):
            clean.side_effect = ValueError("dirty candidate: M x")
            return "1 models: no listed function changed"

        with self.assertRaises(KeyboardInterrupt):
            self.main("--only", name, "package-install", clean=clean, run=review,
                      manual_result=mock.Mock(side_effect=KeyboardInterrupt))
        retry = mock.Mock(side_effect=ValueError("model changed"))
        status, checks = self.main("--resume", "--only", name, run=retry)
        self.assertEqual(status, 1)
        self.assertIn("dirty candidate", checks[name]["previous"][0]["reason"])

    def test_checkout_changed_during_the_run_fails_its_checks(self):
        reviewed = mock.Mock(return_value="1 models: no listed function changed")
        dirty = mock.Mock(side_effect=[None, None, ValueError("dirty candidate: M x")])
        _, checks = self.main("--only", "check-model-functions", run=reviewed, clean=dirty)
        self.assertEqual(checks["check-model-functions"]["result"], "FAIL")

    def test_newest_release_must_be_in_the_upgrades(self):
        with self.assertRaises(SystemExit), mock.patch("sys.stderr") as stderr:
            self.main("--only", "manual", OLD=("0.80.0",))
        self.assertIn("to OLD", str(stderr.write.call_args_list))

    def test_runner_of_another_checkout_is_refused(self):
        commit = candidate.output("git", "rev-parse", "HEAD")
        with mock.patch.object(candidate, "HERE", self.root / "tests/release"):
            with self.assertRaisesRegex(ValueError, "own tests/release"):
                candidate.clean(commit)

    def test_contract_edit_needs_a_new_review_of_the_promises(self):
        with mock.patch.object(candidate, "output", return_value="b" * 40):
            with self.assertRaisesRegex(ValueError, "review promises.md"):
                candidate.contract(self.root, {}, 0, {})
        self.assertEqual(candidate.contract(self.root, {}, 0, {}), "0 promises, 0 named tests")

    def test_contract_ignores_test_output_inside_result_line(self):
        self.assertEqual(
            self.check_contract(["mixed"], ["mixed"], "ok mixed\n",
                                "test mixed ... RAW-OUTPUT\nok\n"),
            "1 promises, 1 named tests")

    def test_contract_missing_test_is_red(self):
        with self.assertRaisesRegex(ValueError, "no pass for missing"):
            self.check_contract(["missing"], ["missing"], "ok other\n",
                                "test missing ... ok\n")

    def test_contract_ignored_test_is_red(self):
        with self.assertRaisesRegex(ValueError, "no pass for ignored"):
            self.check_contract(["ignored"], ["ignored"], "ignored ignored\n",
                                "test ignored ... ok\n")

    def test_python_contract_ignores_output_inside_result_line(self):
        work = self.root / "python"
        (work / "scripts").mkdir(parents=True)
        (work / "scripts" / "__init__.py").write_text("")
        (work / "scripts" / "test_mixed.py").write_text(
            "import os, unittest\n\n"
            "class Mixed(unittest.TestCase):\n"
            "    def test_good(self):\n"
            "        os.write(1, b'RAW-OUTPUT')\n"
            "    @unittest.skip('not now')\n"
            "    def test_skipped(self):\n"
            "        pass\n"
        )
        log = self.root / "python.log"
        passed = candidate.python_contract(
            log, "scripts.test_mixed", ["test_good", "test_skipped"], cwd=work)
        self.assertEqual(passed, {"Mixed.test_good"})

    def test_create_timeout_recovers_only_the_labeled_container(self):
        containers = {"unrelated": "another-attempt"}
        def output(*args):
            if args[0] == "git":
                return SHA
            if args[1] == "create":
                containers["orphan"] = args[args.index("--label") + 1]
                raise subprocess.TimeoutExpired(args, 30)
            if args[1] == "ps":
                label = args[args.index("--filter") + 1].removeprefix("label=")
                return " ".join(key for key, value in containers.items() if value == label)
            if args[1] == "rm":
                for key in args[3:]:
                    del containers[key]
        item = {"Id": "id", "Config": {"Labels": {"org.opencontainers.image.revision": SHA}}}
        with mock.patch.multiple(candidate, output=output, image=mock.Mock(return_value=item)):
            with self.assertRaises(subprocess.TimeoutExpired):
                candidate.upgrade(self.root, self.root, "0.90.4", {})
        self.assertEqual(containers, {"unrelated": "another-attempt"})

    def test_release_image_with_another_version_is_refused(self):
        def output(*args):
            if args[-1] == "--version":
                return "rustbgpd 1.0.0"
            return SHA
        item = {"Id": "id", "Config": {"Labels": {"org.opencontainers.image.revision": SHA}}}
        with mock.patch.multiple(candidate, output=output, image=mock.Mock(return_value=item)):
            with self.assertRaisesRegex(ValueError, "contains rustbgpd 1.0.0"):
                candidate.upgrade(self.root, self.root, "0.90.4", {})

    def test_lighter_or_shorter_soak_does_not_qualify(self):
        for name, scenario in candidate.SOAKS.items():
            self.assertEqual(self.soak(name)[0], "PASS")
            self.assertEqual(self.soak(name, soak_seconds=3600)[0], "FAIL")
            for key in scenario:
                status, reason = self.soak(name, **{key: "other"})
                self.assertEqual(status, "FAIL")
                self.assertIn(key, reason)

    def test_soak_requires_release_binaries_and_full_live_plan(self):
        for name in candidate.SOAKS:
            status, reason = self.soak(name, profile="debug")
            self.assertEqual(status, "FAIL")
            self.assertIn("release", reason)
        for name, field in (("soak-rs-flagship", "planned_reloads"), ("soak-rs-flagship", "planned_trips"),
                            ("soak-rr-flagship", "churn_cycle_floor"), ("soak-rr-flagship", "live_rounds")):
            status, reason = self.soak(name, **{field: 1})
            self.assertEqual(status, "FAIL")
            self.assertIn(field, reason)

    def test_soak_reports_the_gate_that_failed_before_cleanup(self):
        status, reason = self.soak("soak-hot-reload", failed=True)
        self.assertEqual(status, "FAIL")
        self.assertIn("unrelated_client", reason)
        self.assertIn("4.2504", reason)

    def test_soak_reports_the_analyzer_error_when_no_verdict_was_saved(self):
        self.soak("soak-hot-reload")
        run = self.root / "soak-hot-reload"
        (run / "verdict.json").unlink()
        (run / "cleanup.complete").unlink()
        analyzer = subprocess.CompletedProcess([], 2, "", "samples.csv is empty")
        with mock.patch.object(candidate.subprocess, "run", return_value=analyzer):
            status, detail = candidate.manual_result("soak-hot-reload", SHA, self.root)
        self.assertEqual(status, "FAIL")
        self.assertIn("samples.csv is empty", detail)

    def test_soak_of_a_modified_checkout_does_not_qualify(self):
        repo = self.root / "repo"
        for args in (["init", "-q", repo], ["-C", repo, "add", "."],
                     ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "t"]):
            if "add" in args:
                (repo / "file").write_text("one")
            subprocess.run(["git", *args], check=True)
        head = candidate.output("git", "-C", str(repo), "rev-parse", "HEAD")

        def recorded(run_dir=self.root / "run", start="."):
            return candidate.output("bash", "-c", 'source tests/soak/flagship-lifecycle.sh; REPO_ROOT="$1"; '
                                    'RUN_DIR="$2"; cd "$1/$3"; soak_source_commit', "bash", str(repo),
                                    str(run_dir), start)
        self.assertEqual(recorded(), head)
        # The run's own directory may be in the checkout; any other new file counts.
        own = repo / "out" / "run"
        own.mkdir(parents=True)
        (own / "soak.log").touch()
        self.assertEqual(recorded(own), head)
        for run_dir, start in (("out/run", "."), ("./out/run/", "."), ("run", "out"), ("../run", "out/run")):
            self.assertEqual(recorded(run_dir, start), head, (run_dir, start))
        for run_dir, start in (("run", "."), (".", "."), ("../run", "."), ("", "out")):
            self.assertEqual(recorded(run_dir, start), head + "-untracked", (run_dir, start))
        self.assertEqual(recorded(), head + "-untracked")
        (repo / "build.rs").touch()
        self.assertEqual(recorded(own), head + "-untracked")
        (repo / "build.rs").unlink()
        (repo / ".git" / "info" / "exclude").write_text("out/\n")
        self.assertEqual(recorded(), head)
        (repo / "file").write_text("two")
        self.assertEqual(recorded(), head + "-dirty")

    def test_package_run_of_a_pull_request_does_not_qualify(self):
        runs = json.dumps([{"databaseId": 1, "status": "completed", "event": "pull_request"}])
        with mock.patch.object(candidate, "output", return_value=runs) as output:
            self.assertEqual(candidate.package_result(SHA)[0], "NOT RUN")
        output.assert_called_once()

    def test_wrong_commit_refused_before_any_work(self):
        result = subprocess.run([sys.executable, candidate.HERE / "candidate.py", "--commit", "0" * 40,
                                 "--out", self.root], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("full SHA", result.stderr)
        self.assertFalse(list(self.root.iterdir()))

    def test_failure_keeps_diagnostic(self):
        with self.assertRaisesRegex(ValueError, "exit 7: check.log: unsuccessful"):
            candidate.run(self.log, ["sh", "-c", "echo unsuccessful >&2; exit 7"])
        self.assertEqual(self.log.read_text().splitlines()[-1], "unsuccessful")

    def test_lab_cannot_run_with_assertions_disabled(self):
        with mock.patch.dict(os.environ, PYTHONOPTIMIZE="1"), mock.patch("sys.stderr") as err:
            with self.assertRaises(SystemExit):
                self.main("--only", "reload-matrix")
        self.assertIn("assertions", str(err.write.call_args_list))

    def test_lab_timeout_allows_cleanup_before_forced_exit(self):
        marker = self.root / "cleanup"
        with self.assertRaisesRegex(ValueError, "timeout"):
            candidate.run(self.log, ["bash", "-c", 'trap "touch $1" EXIT; sleep 60', "lab", marker],
                          prefix=[], seconds=0.5)
        self.assertTrue(marker.exists())

    def test_hung_child_cannot_finish_later(self):
        with self.assertRaisesRegex(ValueError, "timeout"):
            candidate.run(self.log, ["sh", "-c", "sleep 60 & wait"], seconds=0.2)

    def test_empty_test_selection_cannot_support_a_promise(self):
        with self.assertRaisesRegex(ValueError, "py:test_check_v1_stable_surface"):
            candidate.contract(self.root, {"py:test_check_v1_stable_surface": {"missing_test"}}, 1, {})
        self.assertIn("Ran 0 tests", (self.root / "py-test_check_v1_stable_surface.log").read_text())

    def test_foreign_soak_does_not_qualify(self):
        run = self.root / "soak-hot-reload"
        run.mkdir()
        (run / "run.json").write_text(json.dumps({"git_head": "a" * 40, "soak_seconds": 86400}))
        (run / "verdict.json").write_text('{"verdict":"pass"}')
        status, reason = candidate.manual_result(run.name, "b" * 40, self.root)
        self.assertEqual(status, "FAIL")
        self.assertIn("commit", reason)

    def test_count_zero_refused_by_history_driver(self):
        result = subprocess.run([sys.executable, "tests/support/config_histories.py", "--count", "0",
                                 "--bin", self.root, "--work", self.root], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--count", result.stderr)
