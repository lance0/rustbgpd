#!/usr/bin/env python3
"""Seeded false-green controls for the actual-daemon EVPN memory consumer."""

import argparse
import copy
import fcntl
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("evpn_qualification", HERE / "qualify.py")
Q = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(Q)


def held(lock):
    """Environment of a runner that holds `lock`, as run.sh exports it."""
    fcntl.flock(lock, fcntl.LOCK_EX)
    return {"RUSTBGPD_HOST_LOCK": lock.name, "RUSTBGPD_HOST_LOCK_FD": str(lock.fileno())}


def metrics_text(allocated=100_000_000):
    return f"jemalloc_allocated_bytes {allocated}\n" + "".join(
        f'bgp_evpn_recovery_provenance_exhausted_total{{cause="{cause}"}} 0\n' for cause in Q.CAUSES)


def witness(arm, clients=3, routes=10):
    candidate = arm == "candidate"
    return {"elapsed_us": 0, "sample_slot": 0, "members": clients,
            "owned_groups": int(candidate), "owned_members": clients if candidate else 0,
            "owned_routes": clients * routes if candidate else 0,
            "private_routes": 0 if candidate else clients * (clients - 1) * routes,
            "dirty": 0, "dirty_high_water": 0, "owing": 0, "recovery_pending": 0, "retained": clients * 64 if candidate else 0,
            "peak": clients * 128 if candidate else 0, "peer_budget": Q.REPORTED_PEER_BUDGET,
            "daemon_budget": 256 * 1024 ** 2, "pending_resets": 0, "completion_receipts": 0,
            "marker_debt": 0, "retained_recovery": 0,
            "refresh_pending": 0, "eor_pending": 0, "protocol_obligations": 0,
            "peers": [[Q.COMMON.peer(index), 1 if candidate else None, False,
                       64 if candidate else 0, 128 if candidate else 0, 0, False, False, False, False, False]
                      for index in range(clients)]}


def set_provenance_peak(row, target, peak):
    if target == "daemon":
        row["peak"] = peak
    else:
        row["peers"][0][4] = peak
        row["peak"] = max(row["peak"], peak + row["retained"])


def driver_text(clients, routes):
    expected = (clients - 1) * routes
    return (f"converged (initial) clients={clients} expected={expected} ms=42\n"
            f"evpn_receipt clients={clients} expected={expected} epochs=0 converged_epochs=0 "
            f"flaps=0 reloads=0 receivers={clients} min_live={expected} max_live={expected} "
            "invalid=0 parse_errors=0 self_reflected=0\n"
            f"evpn_final_receipt receivers={clients} min_live={expected} max_live={expected} "
            "invalid=0 parse_errors=0 self_reflected=0\n")


class TestQualification(unittest.TestCase):
    def test_mid_cell_compiler_invalidates_memory_result(self):
        for compiler in (None, "cargo", "rustc", "rustdoc", "clippy-driver", "gcc", "c++", "ld.lld"):
            with self.subTest(compiler=compiler), tempfile.TemporaryDirectory() as temporary:
                self.check_compiler_cell(Path(temporary), compiler)

    def check_compiler_cell(self, root, compiler):
        (root / "bin").mkdir()
        for binary in ("rustbgpd-candidate", "evpn-rr-soak"):
            (root / "bin" / binary).touch()
        Q.write_json(root / "binaries.json", {p.name: Q.digest(p) for p in (root / "bin").iterdir()})
        manifest = {"daemon_cpus": "0", "harness_cpus": "1", "settle_seconds": 0}
        sampled = threading.Event()
        expected_reason = None
        process = Mock(pid=42)
        process.poll.return_value = None
        leg = root / "memory-00-candidate-3x10"

        def run(command, **kwargs):
            if command[0] == "pgrep":
                # Scope the real matcher to our children and their synthetic argv[0].
                # Their host-visible comm stays "cat", even beside a real campaign.
                result = subprocess.run(["pgrep", "-P", str(os.getpid()), "-af", *command[1:]], **kwargs)
                if result.returncode == 0:
                    sampled.set()
                return result
            if command[1].endswith("gen-scenario.py"):
                fixture = Path(command[3])
                (fixture / "config.toml").touch()
                (fixture / "finish").mkdir()
                (fixture / "finish/ready").touch()
            return subprocess.CompletedProcess(command, 0)

        def finish(*_):
            nonlocal expected_reason
            if compiler:
                with subprocess.Popen([compiler], executable="/bin/cat", stdin=subprocess.PIPE) as fake:
                    expected_reason = f"compiler observed during timed cell: {fake.pid} {compiler}"
                    sampled.wait(5)
                    fake.communicate()  # gone before the cell returns
                if compiler == "cargo":
                    raise Q.AcceptanceFailure("synthetic bar failure")

        def spawn(command, **kwargs):
            if command[0] == "systemd-run":
                print("evpn_qualification " + json.dumps(witness("candidate")), file=kwargs["stderr"], flush=True)
            return process

        with patch.object(Q, "cell_gate"), patch.object(Q, "require_timing_window"), \
             patch.object(Q, "subprocess", wraps=subprocess) as commands, \
             patch.object(Q.COMMON, "own_child", side_effect=lambda child: child), \
             patch.object(Q.COMMON, "daemon_pid", return_value=42), \
             patch.object(Q.COMMON, "process_identity", return_value={"pid": 42}), \
             patch.object(Q.COMMON, "stop_owned"), patch.object(Q.COMMON, "snapshot_cgroup", return_value={}), \
             patch.object(Q, "fetch", return_value=(200, metrics_text())), \
             patch.object(Q, "finish_cell", side_effect=finish):
            commands.run.side_effect = run
            commands.Popen.side_effect = spawn
            raised = None
            try:
                Q.run_cell(root, manifest, "candidate", 3, 10, 0, False)
            except ValueError as error:
                raised = str(error)
        result = json.loads((leg / "result.json").read_text())
        self.assertEqual(result["status"], "INVALID" if compiler else "PASS")
        self.assertEqual(result.get("error"), expected_reason)
        self.assertEqual(raised, expected_reason)

    def test_clean_compiler_roster_does_not_trip_timed_cell(self):
        with patch.object(
            Q.subprocess, "run", return_value=Mock(returncode=1, stdout="", stderr="")
        ) as sample:
            with Q.watch_compilers(False):
                pass
        sample.assert_called_once()
        self.assertIn("gcc", Q.COMPILER_NAMES)
        self.assertIn("ld.lld", Q.COMPILER_NAMES)

    def test_unavailable_compiler_roster_invalidates_only_timed_cells(self):
        with patch.object(Q.subprocess, "run", return_value=Mock(returncode=2)) as sample:
            with Q.watch_compilers(True):
                pass
            sample.assert_not_called()
            with self.assertRaisesRegex(ValueError, "compiler roster unavailable"), Q.watch_compilers(False):
                self.fail("timed cell ran without a compiler roster")

    def test_readiness_retains_http_error_code_separately(self):
        error = Q.urllib.error.HTTPError("http://readyz", 503, "busy", {}, None)
        with patch.object(Q, "fetch", side_effect=error):
            self.assertEqual(Q.probe_readiness(), {"status": 503, "http_error_code": 503})
        with patch.object(Q, "fetch", side_effect=TimeoutError("timeout")):
            self.assertEqual(Q.probe_readiness(), {"status": 0, "http_error_code": None})
        with patch.object(Q, "fetch", return_value=(200, "ready")):
            self.assertEqual(Q.probe_readiness(), {"status": 200, "http_error_code": None})

    def test_private_bar_misses_do_not_abort_later_memory_cells(self):
        with tempfile.TemporaryDirectory() as temporary, tempfile.NamedTemporaryFile() as lock:
            args = argparse.Namespace(output=temporary, correctness_only=False)
            manifest = {"schedule": Q.SCHEDULE}
            def cell(*args):
                if args[2] == "private":
                    raise Q.AcceptanceFailure("baseline bar miss")
            with patch.object(Q, "manifest_for", return_value=manifest), \
                 patch.object(Q, "verify_export"), \
                 patch.dict(Q.os.environ, held(lock)), \
                 patch.object(Q, "run_cell", side_effect=cell) as run, \
                 patch.object(Q, "analyze") as analyze:
                Q.run(args)
            self.assertEqual([call.args[2] for call in run.call_args_list], list(Q.SCHEDULE) * len(Q.SHAPES))
            self.assertEqual([call.args[5] for call in run.call_args_list], list(range(24)))
            analyze.assert_called_once_with(args)

    def test_candidate_bar_and_private_invalid_still_abort_memory_cells(self):
        for arm, error in (("candidate", Q.AcceptanceFailure("candidate bar miss")),
                           ("private", ValueError("technical failure"))):
            with self.subTest(arm=arm), tempfile.TemporaryDirectory() as temporary, tempfile.NamedTemporaryFile() as lock:
                args = argparse.Namespace(output=temporary, correctness_only=False)
                def cell(*args, arm=arm, error=error):
                    if args[2] == arm:
                        raise error
                with patch.object(Q, "manifest_for", return_value={"schedule": Q.SCHEDULE}), \
                     patch.object(Q, "verify_export"), \
                     patch.dict(Q.os.environ, held(lock)), \
                     patch.object(Q, "run_cell", side_effect=cell) as run, \
                     patch.object(Q, "analyze") as analyze:
                    with self.assertRaises(type(error)):
                        Q.run(args)
                self.assertEqual(run.call_count, 1 if arm == "candidate" else 2)
                analyze.assert_not_called()

    def test_cleanup_error_during_bar_failure_remains_technical(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture, leg = root / "fixture-input", root / "leg"
            fixture.mkdir()
            leg.mkdir()
            (fixture / "config.toml").write_text("fixture")
            record = {"status": "FAIL", "error": "baseline bar miss"}
            with patch.object(Q.COMMON, "stop_owned", side_effect=ValueError("still running")):
                with self.assertRaisesRegex(ValueError, "owned-resource cleanup") as caught:
                    try:
                        raise Q.AcceptanceFailure("baseline bar miss")
                    finally:
                        Q.cleanup_cell(record, leg, fixture, "driver", "daemon")
            self.assertIsInstance(caught.exception.__context__, Q.AcceptanceFailure)
            retained = json.loads((leg / "result.json").read_text())
            self.assertEqual(retained["status"], "INVALID")
            self.assertEqual(retained["error"], "baseline bar miss")

    def test_control_bar_failure_summary_is_fail_not_invalid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.make_campaign(root)
            path = next(root.glob("memory-*-private-*/result.json"))
            row = json.loads(path.read_text())
            row.update(status="FAIL", error="readiness HTTP 503")
            Q.write_json(path, row)
            with self.assertRaises(Q.AcceptanceFailure):
                Q.analyze(args)
            summary = json.loads((root / "summary.json").read_text())
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["failed_cells"][0]["arm"], "private")
            self.assertEqual(summary["failed_cells"][0]["error"], "readiness HTTP 503")

    def test_corrupt_complete_cell_outranks_a_recorded_control_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.make_campaign(root)
            path = next(root.glob("memory-*-private-*/result.json"))
            row = json.loads(path.read_text())
            row.update(status="FAIL", error="readiness HTTP 503")
            Q.write_json(path, row)
            next(root.glob("memory-*-candidate-*/metrics.txt")).write_text("")
            with self.assertRaises(Exception) as caught:
                Q.analyze(args)
            self.assertNotIsInstance(caught.exception, Q.AcceptanceFailure)
            self.assertEqual(json.loads((root / "summary.json").read_text())["status"], "INVALID")

    def test_host_lock_must_be_the_lock_file_and_held(self):
        with tempfile.NamedTemporaryFile() as lock, tempfile.NamedTemporaryFile() as other:
            unheld = {"RUSTBGPD_HOST_LOCK": lock.name, "RUSTBGPD_HOST_LOCK_FD": str(lock.fileno())}
            for descriptor in ("", "1", str(other.fileno()), "999999", str(lock.fileno())):
                with self.subTest(descriptor=descriptor), \
                     patch.dict(Q.os.environ, {**unheld, "RUSTBGPD_HOST_LOCK_FD": descriptor}), \
                     self.assertRaisesRegex(ValueError, "host lock"):
                    Q.require_host_lock()
            # Another holder: the inherited descriptor is open on the lock
            # file, but a different open file description holds the lock.
            with open(lock.name) as holder:
                fcntl.flock(holder, fcntl.LOCK_EX)
                with patch.dict(Q.os.environ, unheld), self.assertRaisesRegex(ValueError, "host lock"):
                    Q.require_host_lock()
            with patch.dict(Q.os.environ, held(lock)):
                Q.require_host_lock()

    def test_cleanup_failure_still_attempts_both_children_and_retains_original_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture, leg = root / "fixture-input", root / "leg"
            fixture.mkdir()
            leg.mkdir()
            (fixture / "config.toml").write_text("fixture")
            record = {"status": "FAIL", "error": "original acceptance failure"}
            controller = Mock()
            controller.close.side_effect = ValueError("sampler did not stop")
            with patch.object(Q.COMMON, "stop_owned", side_effect=[ValueError("driver cleanup"), None]) as stop:
                with self.assertRaisesRegex(ValueError, "owned-resource cleanup"):
                    Q.cleanup_cell(record, leg, fixture, "driver", "daemon", controller)
                self.assertEqual([call.args[0] for call in stop.call_args_list], ["driver", "daemon"])
            retained = json.loads((leg / "result.json").read_text())
            self.assertEqual(retained["status"], "INVALID")
            self.assertEqual(retained["error"], "original acceptance failure")
            self.assertEqual(len(retained["cleanup_errors"]), 2)
            self.assertTrue((leg / "fixture/config.toml").exists())

    def test_each_executed_reset_cause_fails_even_with_exact_receivers(self):
        self.assertEqual(Q.metrics(metrics_text())["jemalloc_allocated_bytes"], 100_000_000)
        for cause in Q.CAUSES:
            with self.subTest(cause=cause):
                text = metrics_text().replace(f'cause="{cause}"}} 0', f'cause="{cause}"}} 1')
                with self.assertRaisesRegex(Q.AcceptanceFailure, "executed EVPN"):
                    Q.metrics(text)

    def test_missing_reset_and_non_jemalloc_builds_are_invalid(self):
        for text in ("\n".join(metrics_text().splitlines()[:-1]),
                     metrics_text().replace("jemalloc_allocated_bytes", "process_resident_memory_bytes"),
                     metrics_text().replace("100000000", "NaN")):
            with self.assertRaises(ValueError):
                Q.metrics(text)

    def test_unrelated_prometheus_labels_can_contain_spaces(self):
        text = metrics_text() + 'bgp_peer_state{description="evpn client gen-a",peer="127.1.0.1"} 6\n'
        self.assertEqual(Q.metrics(text)["jemalloc_allocated_bytes"], 100_000_000)

    def test_two_private_arms_cannot_pass_as_owned_candidate(self):
        Q.ownership(witness("candidate"), "candidate", 3, 10)
        Q.ownership(witness("private"), "private", 3, 10)
        with self.assertRaisesRegex(ValueError, "candidate did not actually own"):
            Q.ownership(witness("private"), "candidate", 3, 10)

    def test_aggregate_claim_cannot_hide_private_or_missing_peer(self):
        for mutate in (lambda row: row["peers"][0].__setitem__(1, None),
                       lambda row: row["peers"].__setitem__(1, row["peers"][0]),
                       lambda row: row["peers"][0].__setitem__(0, "127.254.0.1"),
                       lambda row: row.__setitem__("private_routes", 1),
                       lambda row: row["peers"][0].__setitem__(5, 1),
                       lambda row: row["peers"][0].__setitem__(6, True),
                       lambda row: row.__setitem__("retained", -1),
                       lambda row: row.__setitem__("retained", row["peak"] + 1),
                       lambda row: row["peers"][0].__setitem__(3, row["peers"][0][4] + 1),
                       lambda row: row.__setitem__("peer_budget", row["peer_budget"] + 1),
                       lambda row: row.__setitem__("peak", row["daemon_budget"] + 1)):
            row = witness("candidate")
            set_provenance_peak(row, "daemon", int(row["daemon_budget"] * .9))
            mutate(row)
            with self.assertRaises(ValueError) as caught:
                Q.ownership(row, "candidate", 3, 10)
            self.assertNotIsInstance(caught.exception, Q.AcceptanceFailure)

    def test_memory_provenance_headroom_is_an_acceptance_bar_in_both_arms(self):
        for arm in ("candidate", "private"):
            for target in ("peer", "daemon"):
                # The per-peer bar stays 0.8 x 16 MiB, whatever cap the daemon reports.
                budget = Q.PEER_BAR_BUDGET if target == "peer" else witness(arm)["daemon_budget"]
                for peak in (int(budget * .8), int(budget * .8) + 1, int(budget * .9)):
                    with self.subTest(arm=arm, target=target, peak=peak):
                        row = witness(arm)
                        set_provenance_peak(row, target, peak)
                        if peak <= int(budget * .8):
                            self.assertIs(Q.ownership(row, arm, 3, 10), row)
                        else:
                            with self.assertRaisesRegex(Q.AcceptanceFailure, "headroom"):
                                Q.ownership(row, arm, 3, 10)

    def test_exact_receiver_count_is_not_enough(self):
        text = driver_text(3, 10)
        Q.receipt(text, 3, 10)
        first, final = text.splitlines(keepends=True)[1:]
        for bad in (text.replace(first, first.replace("invalid=0", "invalid=1")),
                    text.replace(first, first.replace("max_live=20", "max_live=21")),
                    # State that moved during settling, after the first receipt.
                    text.replace(final, final.replace("invalid=0", "invalid=1")),
                    text.replace(final, final.replace("min_live=20", "min_live=19")),
                    text.replace(final, final.replace("parse_errors=0", "parse_errors=2")),
                    text.replace(final, ""),
                    text + final,
                    text + "evpn_session_lost client=1\n",
                    text + "FAIL: receiver state changed before finish acknowledgement\n",
                    text + text):
            with self.assertRaises(ValueError):
                Q.receipt(bad, 3, 10)

    def test_cell_reads_the_receipts_after_the_driver_is_acknowledged(self):
        # A real child in the driver's order: the final receipt is written
        # only once the acknowledgement exists.
        text = driver_text(3, 10)
        final = text.splitlines(keepends=True)[-1]
        for correctness in (True, False):
            with self.subTest(correctness=correctness), tempfile.TemporaryDirectory() as temporary:
                leg, scenario = Path(temporary) / "leg", Path(temporary) / "scenario"
                leg.mkdir()
                (scenario / "finish").mkdir(parents=True)
                (leg / "driver.log").write_text(text.removesuffix(final))
                with self.assertRaisesRegex(ValueError, "final receiver receipt"):
                    Q.receipt((leg / "driver.log").read_text(), 3, 10)
                with (leg / "driver.log").open("a") as log:
                    driver = subprocess.Popen(
                        ["sh", "-c", 'while [ ! -e "$1" ]; do sleep 0.05; done; printf %s "$2"',
                         "driver", str(scenario / "finish/ack"), final], stdout=log)
                record = {}
                Q.finish_cell(record, leg, scenario, driver, 3, 10, correctness)
                self.assertEqual(record, {"driver_exit": 0, "exact_receiver_keys": True,
                                          "initial_convergence_ms": None if correctness else 42})

    def test_private_derivation_changes_only_candidate_constructor(self):
        main = "RibManager::new().with_readiness_queries(rib_readiness_rx);\n"
        rib = "impl RibManager {\n    fn sample_outbound_dirty_gauges(&self) {\n    }\n}\n"
        observer = "        self.bench_evpn_group_receipt();\n"
        candidate = Q.derived_texts(main, rib, observer, "candidate")
        private = Q.derived_texts(main, rib, observer, "private")
        self.assertEqual(candidate[1], private[1])
        self.assertEqual(private[0], main)
        self.assertIn(".with_bench_evpn_group_ownership()", candidate[0])
        for broken in (main + main, main.replace("rib_readiness_rx", "moved_rx"), candidate[0]):
            with self.assertRaises(ValueError):
                Q.derived_texts(broken, rib, observer, "private")

    def make_campaign(self, root, slope=5):
        (root / "source.tar").write_bytes(b"source identity fixture")
        manifest = {"schema": "rustbgpd.evpn-memory.v1", "head": "f" * 40,
                    "source_sha256": Q.digest(root / "source.tar"), "shapes": Q.SHAPES,
                    "schedule": Q.SCHEDULE, "settle_seconds": 45, "daemon_bytes": Q.DAEMON_BYTES,
                    "max_slope_bytes_per_delivery": Q.MAX_SLOPE_BYTES}
        Q.write_json(root / "campaign.json", manifest)
        index = 0
        for clients, routes in Q.SHAPES:
            deliveries = clients * (clients - 1) * routes
            for arm in Q.SCHEDULE:
                leg = root / f"memory-{index:02}-{arm}-{clients}x{routes}"
                leg.mkdir()
                index += 1
                allocated = 100_000_000 + deliveries * (slope if arm == "candidate" else 300)
                cg = {"memory.current": allocated + 1024, "memory.peak": allocated + 2048,
                      "memory.max": Q.DAEMON_BYTES, "memory.swap.max": 0,
                      "memory.swap.current": 0, "memory.swap.peak": 0}
                owned = witness(arm, clients, routes)
                row = {"status": "PASS", "correctness_only": False, "arm": arm, "clients": clients,
                       "routes_per_client": routes, "ownership": owned,
                       "executed_resets": dict.fromkeys(Q.CAUSES, 0), "driver_exit": 0,
                       "readiness": [{"status": 200, "elapsed_seconds": .001}],
                       "memory": {**cg, "jemalloc_allocated_bytes": allocated}}
                Q.write_json(leg / "result.json", row)
                Q.write_json(leg / "cgroup.json", cg)
                (leg / "metrics.txt").write_text(metrics_text(allocated))
                (leg / "observer.log").write_text("evpn_qualification " + json.dumps(owned) + "\n")
                (leg / "daemon.log").write_text('evpn_qualification {interleaved stdout fragment}\n')
                (leg / "driver.log").write_text(driver_text(clients, routes))
        return argparse.Namespace(output=str(root))

    def test_raw_slopes_are_separate_and_bar_catches_regression(self):
        for slope, status in ((5, "PASS"), (10, "PASS"), (11, "FAIL")):
            with self.subTest(slope=slope), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                args = self.make_campaign(root, slope)
                if status == "FAIL":
                    with self.assertRaisesRegex(Q.AcceptanceFailure, "slope exceeds"):
                        Q.analyze(args)
                else:
                    Q.analyze(args)
                summary = json.loads((root / "summary.json").read_text())
                self.assertEqual(summary["status"], status)
                self.assertEqual(len(summary["slopes"]), 4)
                self.assertFalse(summary["production_activation_qualified"])
                for row in summary["slopes"]:
                    self.assertEqual(row["bytes_per_delivery"]["jemalloc_allocated_bytes"],
                                     slope if row["arm"] == "candidate" else 300)

    def test_wrong_arm_evidence_outranks_a_headroom_miss(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.make_campaign(root)
            path = next(root.glob("memory-*-private-*/result.json"))
            row = json.loads(path.read_text())
            row["ownership"]["owned_groups"] = 1
            set_provenance_peak(row["ownership"], "peer", int(Q.PEER_BAR_BUDGET * .9))
            Q.write_json(path, row)
            (path.parent / "observer.log").write_text("evpn_qualification " + json.dumps(row["ownership"]) + "\n")
            with self.assertRaises(ValueError) as caught:
                Q.analyze(args)
            self.assertNotIsInstance(caught.exception, Q.AcceptanceFailure)
            self.assertEqual(json.loads((root / "summary.json").read_text())["status"], "INVALID")

    def test_memory_analysis_ends_the_observer_log_at_a_cut_off_final_line_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.make_campaign(root)
            path = next(root.glob("memory-*-private-*/observer.log"))
            complete = path.read_text()
            torn = 'evpn_qualification {"live_provenance_slots":0,"members":0,"recovery_pending":'
            path.write_text(complete + torn)
            Q.analyze(args)
            summary = json.loads((root / "summary.json").read_text())
            self.assertEqual((summary["status"], summary["observer_torn_tails"]), ("PASS", [path.parent.name]))
            path.write_text(torn + "\n" + complete)
            with self.assertRaises(json.JSONDecodeError):
                Q.analyze(args)
            self.assertEqual(json.loads((root / "summary.json").read_text())["status"], "INVALID")
            # A headroom miss in another cell still reports the cut-off tail.
            path.write_text(complete + torn)
            result = next(root.glob("memory-*-candidate-*/result.json"))
            row = json.loads(result.read_text())
            set_provenance_peak(row["ownership"], "peer", int(Q.PEER_BAR_BUDGET * .9))
            Q.write_json(result, row)
            (result.parent / "observer.log").write_text("evpn_qualification " + json.dumps(row["ownership"]) + "\n")
            with self.assertRaisesRegex(Q.AcceptanceFailure, "headroom"):
                Q.analyze(args)
            summary = json.loads((root / "summary.json").read_text())
            self.assertEqual((summary["status"], summary.get("observer_torn_tails")), ("FAIL", [path.parent.name]))

    def test_raw_memory_consumer_enforces_peer_and_daemon_headroom(self):
        for arm in ("candidate", "private"):
            for target in ("peer", "daemon"):
                # The per-peer bar stays 0.8 x 16 MiB, whatever cap the daemon reports.
                budget = Q.PEER_BAR_BUDGET if target == "peer" else witness(arm)["daemon_budget"]
                for peak in (int(budget * .8), int(budget * .8) + 1, int(budget * .9)):
                    with self.subTest(arm=arm, target=target, peak=peak), tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        args = self.make_campaign(root)
                        path = next(root.glob(f"memory-*-{arm}-*/result.json"))
                        row = json.loads(path.read_text())
                        set_provenance_peak(row["ownership"], target, peak)
                        Q.write_json(path, row)
                        (path.parent / "observer.log").write_text(
                            "evpn_qualification " + json.dumps(row["ownership"]) + "\n")
                        if peak <= int(budget * .8):
                            Q.analyze(args)
                        else:
                            with self.assertRaisesRegex(Q.AcceptanceFailure, "headroom"):
                                Q.analyze(args)
                        summary = json.loads((root / "summary.json").read_text())
                        self.assertEqual(summary["status"], "PASS" if peak <= int(budget * .8) else "FAIL")

    def test_memory_raw_middle_cannot_hide_peak_or_malformed_provenance(self):
        for arm in ("candidate", "private"):
            for defect in ("peer", "daemon", "budget", "negative", "roster"):
                with self.subTest(arm=arm, defect=defect), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    args = self.make_campaign(root)
                    path = next(root.glob(f"memory-*-{arm}-*/result.json"))
                    low = json.loads(path.read_text())["ownership"]
                    middle = copy.deepcopy(low)
                    if defect in ("peer", "daemon"):
                        set_provenance_peak(middle, defect, int(middle[f"{defect}_budget"] * .9))
                    elif defect == "budget":
                        middle["peer_budget"] += 1
                    elif defect == "negative":
                        middle["retained"] = -1
                    else:
                        middle["peers"][0][0] = "127.254.0.1"
                    (path.parent / "observer.log").write_text(
                        "".join("evpn_qualification " + json.dumps(row) + "\n" for row in (low, middle, low)))
                    expected = Q.AcceptanceFailure if defect in ("peer", "daemon") else ValueError
                    with self.assertRaises(expected) as caught:
                        Q.analyze(args)
                    if expected is ValueError:
                        self.assertNotIsInstance(caught.exception, Q.AcceptanceFailure)
                    summary = json.loads((root / "summary.json").read_text())
                    self.assertEqual(summary["status"], "FAIL" if expected is Q.AcceptanceFailure else "INVALID")

    def test_memory_raw_provenance_allows_partial_dirty_rosters(self):
        for arm in ("candidate", "private"):
            with self.subTest(arm=arm), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                args = self.make_campaign(root)
                path = next(root.glob(f"memory-*-{arm}-*/observer.log"))
                partial = witness(arm, 1, 10)
                partial["dirty"] = 1
                partial["peers"][0][2] = True
                path.write_text("evpn_qualification " + json.dumps(partial) + "\n" + path.read_text())
                Q.analyze(args)
                self.assertEqual(json.loads((root / "summary.json").read_text())["status"], "PASS")

    def test_missing_sample_cannot_change_the_median_roster(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.make_campaign(root)
            next(root.glob("memory-*/result.json")).unlink()
            with self.assertRaisesRegex(ValueError, "matrix"):
                Q.analyze(args)

    def test_raw_reset_failure_cannot_be_hidden_by_a_pass_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.make_campaign(root)
            raw = next(root.glob("memory-*/metrics.txt"))
            raw.write_text(raw.read_text().replace('cause="admission_invariant"} 0',
                                                   'cause="admission_invariant"} 1'))
            with self.assertRaisesRegex(Q.AcceptanceFailure, "executed EVPN"):
                Q.analyze(args)

    def test_changed_bar_cannot_reclassify_a_failed_campaign(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = self.make_campaign(root, 11)
            path = root / "campaign.json"
            row = json.loads(path.read_text())
            row["max_slope_bytes_per_delivery"] = 12
            Q.write_json(path, row)
            with self.assertRaisesRegex(ValueError, "bars changed"):
                Q.analyze(args)

    def test_export_verifier_rejects_runtime_drift_and_extra_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = {"src/main.rs": "RibManager::new().with_readiness_queries(rib_readiness_rx);",
                     "crates/rib/src/manager/mod.rs": "use helpers::{DIRTY_RESYNC_INTERVAL, LlgrPeerConfig, gauge_val, prefix_family};\n"
                         "    fn sample_outbound_dirty_gauges(&self) {\n}\n                    self.handle_end_of_rib(peer, afi, safi);\n"
                         "            self.dirty_peers.extend(withheld);\n",
                     "crates/rib/src/manager/update_groups.rs": "        if self.dirty_peers.insert(peer) {\n        }\n",
                     "bench/scale/evpn-qualification/observer.rs": "        self.bench_evpn_group_receipt();\n",
                     "bench/scale/evpn-qualification/input_observer.rs": "// input applied observer\n",
                     "crates/wire/src/lib.rs": "// actual runtime input\n"}
            with tarfile.open(root / "source.tar", "w") as archive:
                for name, text in files.items():
                    member = tarfile.TarInfo(name)
                    data = text.encode()
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
                member = tarfile.TarInfo("crates/wire/README-link")
                member.type = tarfile.SYMTYPE
                member.linkname = "src/lib.rs"
                archive.addfile(member)
            source = root / "sources/candidate"
            for name, text in files.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            (source / "crates/wire/README-link").symlink_to("src/lib.rs")
            Q.derive(source, "candidate")
            Q.verify_export(root, "candidate")
            path = source / "crates/wire/src/lib.rs"
            path.write_text("// changed behavior\n")
            with self.assertRaisesRegex(ValueError, "source drift"):
                Q.verify_export(root, "candidate")
            path.write_text(files["crates/wire/src/lib.rs"])
            (source / "build.rs").write_text("fn main() {}")
            with self.assertRaisesRegex(ValueError, "untracked build inputs"):
                Q.verify_export(root, "candidate")


if __name__ == "__main__":
    unittest.main()
