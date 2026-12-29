#!/usr/bin/env python3
"""Destructive contracts for the flagship management-plane load driver."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import management_plane_load as load  # noqa: E402


class FakeResponse(io.BytesIO):
    def __init__(self, status, payload):
        super().__init__(payload)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


class ManagementPlaneLoadContracts(unittest.TestCase):
    def test_runner_derives_stable_stub_one_prefix_with_rust_mapping(self):
        runner = HERE / "run-soak-rs-flagship.sh"
        cases = {
            "50": "20.0.50.0/24",
            "255": "20.0.255.0/24",
            "256": "20.1.0.0/24",
            "400": "20.1.144.0/24",
            "65535": "20.255.255.0/24",
            "65536": "21.0.0.0/24",
            "15466495": "255.255.255.0/24",
        }
        for routes_per_peer, expected in cases.items():
            with self.subTest(routes_per_peer=routes_per_peer):
                result = subprocess.run(
                    [
                        "bash", "-c",
                        'source "$1"; management_route_prefix "$2"',
                        "runner-prefix-test", str(runner), routes_per_peer,
                    ],
                    text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)

    def test_runner_fails_closed_on_invalid_management_prefix_shape(self):
        runner = HERE / "run-soak-rs-flagship.sh"
        for routes_per_peer in (
            "0", "-1", "01", "15466496", "999999999999999999",
        ):
            with self.subTest(routes_per_peer=routes_per_peer):
                env = os.environ.copy()
                env["SOAK_ROUTES_PER_PEER"] = routes_per_peer
                result = subprocess.run(
                    ["bash", str(runner)], env=env,
                    text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("SOAK_ROUTES_PER_PEER", result.stderr)

    def test_runner_canonicalizes_python_float_syntax_in_run_json(self):
        runner = HERE / "run-soak-rs-flagship.sh"
        for raw, expected in (("05", 5.0), ("1.", 1.0), ("+1", 1.0), (".5", 0.5)):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as tmp:
                env = os.environ.copy()
                env.update(
                    {
                        "RUN_DIR_OVERRIDE": tmp,
                        "MANAGEMENT_METRICS_INTERVAL_SEC": raw,
                        "MANAGEMENT_CLI_INTERVAL_SEC": raw,
                        "MANAGEMENT_TIMEOUT_SEC": raw,
                    }
                )
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        'source "$1"; mkdir -p "$RUN_DIR"; write_run_json',
                        "runner-json-test",
                        str(runner),
                    ],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                run = json.loads((Path(tmp) / "run.json").read_text())
                self.assertEqual(run["management_metrics_interval_sec"], expected)
                self.assertEqual(run["management_cli_interval_sec"], expected)
                self.assertEqual(run["management_timeout_sec"], expected)

    def test_metrics_requires_http_200_and_nonempty_body(self):
        self.assertEqual(load.validate_metrics(503, b"busy", 4), "http_status")
        self.assertEqual(load.validate_metrics(200, b"", 0), "empty")
        self.assertEqual(load.validate_metrics(200, b"metric 1\n", 9), "ok")

    def test_metrics_probe_records_digest_without_payload(self):
        opener = lambda *_args, **_kwargs: FakeResponse(200, b"metric 1\n")
        result = load.probe_metrics("http://invalid.test/metrics", 1, opener)
        self.assertEqual(result.exit_code, 200)
        self.assertEqual(result.result, "ok")
        self.assertEqual(result.byte_count, 9)
        self.assertEqual(len(result.sha256), 64)

    def test_payload_fingerprint_accepts_exact_cap_and_rejects_one_more_byte(self):
        payload = b"x" * load.MAX_PAYLOAD_BYTES
        retained, byte_count, digest = load._payload_fingerprint(io.BytesIO(payload))
        self.assertEqual(retained, payload)
        self.assertEqual(byte_count, load.MAX_PAYLOAD_BYTES)
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())

        retained, byte_count, digest = load._payload_fingerprint(
            io.BytesIO(payload + b"y")
        )
        self.assertIsNone(retained)
        self.assertEqual(byte_count, load.MAX_PAYLOAD_BYTES + 1)
        self.assertEqual(digest, hashlib.sha256(payload + b"y").hexdigest())

    def test_metrics_timeout_is_classified_without_retry(self):
        def opener(*_args, **_kwargs):
            raise urllib.error.URLError(TimeoutError("timed out"))

        result = load.probe_metrics("http://invalid.test/metrics", 0.05, opener)
        self.assertIsNone(result.exit_code)
        self.assertEqual(result.result, "timeout")

    def test_neighbor_requires_array_and_exact_peer_cardinality(self):
        valid = json.dumps([{}, {}, {}]).encode()
        self.assertEqual(load.validate_cli_json("neighbor", valid, 3, "p"), "ok")
        self.assertEqual(load.validate_cli_json("neighbor", valid, 2, "p"), "cardinality")
        self.assertEqual(load.validate_cli_json("neighbor", b"{}", 3, "p"), "schema")

    def test_churn_neighbor_cannot_replace_a_static_member(self):
        roster = frozenset(("127.1.0.1", "127.1.0.2"))
        first, second = ({"address": address, "is_dynamic": False} for address in sorted(roster))
        extra = {"address": "127.1.0.3", "is_dynamic": True}

        def check(*rows):
            return load.validate_cli_json("neighbor", json.dumps(rows).encode(), 2, "p", roster)

        self.assertEqual(check(second, first), "ok")
        self.assertEqual(check(first, extra, second), "ok")
        retained = dict(extra, is_dynamic=False, retention_only=True)
        self.assertEqual(check(first, second, retained), "ok")
        self.assertEqual(check(first, retained), "cardinality")
        for bad in ((first,), (first, extra), (first, first, extra), (first, second, second),
                    (first, second, extra, extra), (first, second, dict(extra, is_dynamic=False)),
                    (first, second, dict(extra, address="127.1.0.4"))):
            with self.subTest(rows=bad):
                self.assertEqual(check(*bad), "cardinality")

    def test_runner_excludes_only_the_extra_peers_counters(self):
        runner = HERE / "run-soak-rs-flagship.sh"
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".metrics.prom").write_text(
                'bgp_session_flaps_total{peer="127.1.0.1"} 2\n'
                'bgp_session_flaps_total{peer="127.1.0.17"} 7\n'
                'bgp_session_flaps_total{peer="127.1.0.18"} 1\n'
            )
            for mode, total in (("0", "10"), ("1", "3")):
                result = subprocess.check_output(
                    ["bash", "-c", 'source "$1"; prom_sum bgp_session_flaps_total "$CHURN_ADDR"',
                     "runner-flaps-test", str(runner)],
                    env={**os.environ, "SOAK_NEIGHBOR_CHURN": mode, "SOAK_PEERS": "16",
                         "RUN_DIR_OVERRIDE": tmp}, text=True,
                )
                self.assertEqual(result, total)

    def test_policy_requires_object_with_chains_array(self):
        self.assertEqual(
            load.validate_cli_json("policy_stats", b'{"chains":[]}', 1, "p"),
            "ok",
        )
        for payload in (b"[]", b"{}", b'{"chains":{}}'):
            self.assertEqual(
                load.validate_cli_json("policy_stats", payload, 1, "p"),
                "schema",
            )

    def test_route_requires_one_exact_requested_prefix(self):
        prefix = "20.0.0.0/24"
        self.assertEqual(
            load.validate_cli_json(
                "rib_prefix", b'[{"prefix":"20.0.0.0/24"}]', 1, prefix
            ),
            "ok",
        )
        for payload in (
            b"[]",
            b'[{"prefix":"20.0.1.0/24"}]',
            b'[{"prefix":"20.0.0.0/24"},{"prefix":"20.0.0.0/24"}]',
        ):
            self.assertEqual(
                load.validate_cli_json("rib_prefix", payload, 1, prefix),
                "route",
            )

    def test_evpn_views_require_the_requested_type_and_source(self):
        peer, other = "127.1.0.1", "127.1.0.2"

        def check(view, route_type, rows, **overrides):
            page = {
                "view": view, "neighbor": peer, "routes": rows,
                "total_count": len(rows), "next_page_token": "", "page_version": None,
            }
            page.update(overrides)
            return load.validate_cli_json(
                "evpn_" + view, json.dumps(page).encode(), 2, peer, route_type=route_type,
            )

        for view in ("received", "advertised", "best"):
            source, wrong_source = (other, peer) if view == "advertised" else (peer, other)
            for route_type in range(1, 6):
                with self.subTest(view=view, route_type=route_type):
                    row = {"route_type": route_type, "peer_address": source}
                    self.assertEqual(check(view, route_type, [row]), "ok")
                    self.assertEqual(check(view, route_type, [row], total_count=0), "route")
                    self.assertEqual(check(view, route_type, [row], neighbor=other), "schema")
                    for address in (wrong_source, None, ""):
                        bad = dict(row, peer_address=address)
                        self.assertEqual(check(view, route_type, [bad]), "route")
                    for bad_type in (route_type % 5 + 1, 6, True, float(route_type), "1"):
                        bad = dict(row, route_type=bad_type)
                        self.assertEqual(check(view, route_type, [row, bad]), "route")
                    expected = "route" if route_type in (2, 5) else "ok"
                    self.assertEqual(check(view, route_type, []), expected)
                    self.assertEqual(check(view, route_type, [], total_count=1), "route")
                    self.assertEqual(check(view, route_type, [], next_page_token="more"), "route")
            for invalid in (None, 0, 6, True):
                row = {"route_type": invalid, "peer_address": source}
                self.assertEqual(check(view, invalid, [row]), "route")
        self.assertEqual(load.validate_cli_json("evpn_advertised", b"[]", 2, peer, route_type=1),
                         "schema")
        wrong = json.dumps({"view": "advertised", "neighbor": peer, "routes": [],
                            "total_count": 0, "next_page_token": ""}).encode()
        self.assertEqual(load.validate_cli_json("evpn_received", wrong, 2, peer, route_type=1),
                         "schema")

    def test_evpn_mode_rotates_bounded_pages_and_gates_best_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            rbgp = Path(tmp) / "rbgp"
            # Return the wrong type on the best page only. The received
            # page's digest must survive, but its operation must fail.
            rbgp.write_text(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "_, _, _, fmt, family, view, *args = sys.argv\n"
                "assert fmt == '--json' and family == 'evpn'\n"
                "if view == 'best': assert args.pop(0) == '--neighbor'\n"
                "peer, flag, number = args\n"
                "assert peer == '127.1.0.1' and flag == '--route-type'\n"
                "kind = int(number)\n"
                "if view == 'best' and kind == 3: kind = 4\n"
                "source = '127.1.0.2' if view == 'advertised' else peer\n"
                "print(json.dumps(dict(view=view, neighbor=peer, total_count=1, "
                "routes=[dict(route_type=kind, peer_address=source)])))\n"
            )
            rbgp.chmod(0o755)
            engine = load.ManagementPlaneLoad(
                output=str(Path(tmp) / "load.jsonl"), metrics_url="http://x/metrics",
                rbgp=str(rbgp), uds="unix:///tmp/grpc.sock", peer_count=3,
                route_prefix="20.0.0.0/24", doctor_bundle="/run/b.tar.gz",
                metrics_interval_seconds=1.0, cli_interval_seconds=5.0,
                doctor_interval_seconds=60.0, timeout_seconds=5.0,
                evpn_peer="127.1.0.1",
            )
            try:
                for operation in ("evpn_received", "evpn_advertised"):
                    for attempt, kind in enumerate((1, 2, 3, 4, 5, 1)):
                        with self.subTest(operation=operation, kind=kind):
                            record = engine._evpn_record(operation, attempt)
                            self.assertEqual(record["route_type"], kind)
                            if operation == "evpn_received":
                                best = record["best"]
                                self.assertEqual(best["route_type"], kind)
                                self.assertNotEqual(record["sha256"], best["sha256"])
                                if kind == 3:
                                    self.assertEqual(best["result"], "route")
                                    self.assertEqual(record["result"], "best_route")
                                    continue
                                self.assertEqual(best["result"], "ok")
                            else:
                                self.assertNotIn("best", record)
                            self.assertEqual(record["result"], "ok")
            finally:
                engine.sink.close()
        self.assertEqual(engine.operations, load.EVPN_OPERATIONS)
        self.assertEqual(set(engine.intervals), set(load.EVPN_OPERATIONS))
        self.assertEqual(set(engine.phase_offsets), set(load.EVPN_OPERATIONS))
        self.assertEqual(engine.identity, {"evpn_peer": "127.1.0.1"})

    def test_malformed_json_and_wrong_root_are_rejected(self):
        self.assertEqual(load.validate_cli_json("neighbor", b"{", 1, "p"), "json")
        self.assertEqual(load.validate_cli_json("rib_prefix", b"{}", 1, "p"), "schema")

    def test_cli_nonzero_exit_is_recorded_without_retry(self):
        result = load.run_cli_command(
            [sys.executable, "-c", "raise SystemExit(7)"],
            "neighbor",
            1,
            1,
            "20.0.0.0/24",
        )
        self.assertEqual(result.exit_code, 7)
        self.assertEqual(result.result, "cli_exit")

    def test_cli_failure_keeps_bounded_stderr_excerpt(self):
        # Negative control: a CLI that fails before the daemon sees the call
        # must still leave its own error text in the evidence.
        result = load.run_cli_command(
            [sys.executable, "-c",
             "import sys; sys.stderr.write('error: transport error: connection refused');"
             " raise SystemExit(1)"],
            "neighbor", 5, 1, "20.0.0.0/24",
        )
        self.assertEqual(result.result, "cli_exit")
        self.assertEqual(
            result.stderr_excerpt, "error: transport error: connection refused"
        )

    def test_cli_stderr_excerpt_is_truncated_and_lossy(self):
        result = load.run_cli_command(
            [sys.executable, "-c",
             "import sys; sys.stderr.buffer.write(b'\\xff' * 4096); raise SystemExit(1)"],
            "neighbor", 5, 1, "20.0.0.0/24",
        )
        self.assertEqual(result.stderr_excerpt, "\ufffd" * load.STDERR_EXCERPT_BYTES)

    def test_cli_ok_result_drops_stderr(self):
        result = load.run_cli_command(
            [sys.executable, "-c",
             "import sys; sys.stderr.write('warning'); print('[{}]')"],
            "neighbor", 5, 1, "20.0.0.0/24",
        )
        self.assertEqual(result.result, "ok")
        self.assertIsNone(result.stderr_excerpt)

    def test_cli_invalid_success_keeps_stderr_excerpt(self):
        result = load.run_cli_command(
            [sys.executable, "-c", "import sys; sys.stderr.write('partial'); print('{')"],
            "neighbor", 5, 1, "20.0.0.0/24",
        )
        self.assertEqual(result.result, "json")
        self.assertEqual(result.stderr_excerpt, "partial")

    def test_cli_timeout_keeps_stderr_written_before_the_deadline(self):
        result = load.run_cli_command(
            [sys.executable, "-c",
             "import sys, time; sys.stderr.write('connecting'); sys.stderr.flush();"
             " time.sleep(2)"],
            "neighbor", 0.5, 1, "20.0.0.0/24",
        )
        self.assertEqual(result.result, "timeout")
        self.assertEqual(result.stderr_excerpt, "connecting")

    def test_worst_case_stderr_excerpt_fits_the_record_bound(self):
        # Every excerpt character JSON-escapes to six bytes at worst.
        excerpt = "\x01" * load.STDERR_EXCERPT_BYTES
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "load.jsonl")
            engine = load.ManagementPlaneLoad(
                output=path,
                metrics_url="http://127.0.0.1:1/metrics",
                rbgp="/missing/rbgp",
                uds="unix:///tmp/grpc.sock",
                peer_count=1,
                route_prefix="20.0.0.0/24",
                doctor_bundle=str(Path(tmp) / "doctor-bundle.tar.gz"),
                metrics_interval_seconds=1,
                cli_interval_seconds=60,
                doctor_interval_seconds=60,
                timeout_seconds=0.05,
            )
            probed = set()
            probed_lock = threading.Lock()

            def probe(operation):
                # Stop only once every worker has probed: each then writes
                # its record, so no operation can be missing from the file.
                with probed_lock:
                    probed.add(operation)
                    if probed == set(load.OPERATIONS):
                        engine.request_stop()
                if operation == "metrics":
                    return load.ProbeResult(200, "ok", 2, "a" * 64)
                if operation == "doctor":
                    # Sanitized check names never need JSON escaping.
                    return load.ProbeResult(
                        -2**31, "doctor_check_failed", 2**53, "a" * 64, excerpt,
                        b"{}", ("x" * load.DOCTOR_CHECK_NAME_CHARS,)
                        * load.DOCTOR_FAILED_CHECKS_MAX,
                    )
                return load.ProbeResult(
                    -2**31, "payload_too_large", 2**53, "a" * 64, excerpt
                )

            engine._probe = probe
            self.assertEqual(engine.run(), 0)
            lines = Path(path).read_bytes().splitlines()
        records = [json.loads(line) for line in lines]
        operations = [r for r in records if r["record"] == "operation"]
        self.assertEqual({r["operation"] for r in operations}, set(load.OPERATIONS))
        # Headroom for monotonic timestamps far larger than this test's.
        self.assertLess(max(len(line) for line in lines), load.MAX_RECORD_BYTES - 256)
        for record in operations:
            if record["operation"] == "metrics":
                self.assertNotIn("stderr_excerpt", record)
            else:
                self.assertEqual(record["stderr_excerpt"], excerpt)

    def test_cli_timeout_is_recorded_and_process_reaped(self):
        started = time.monotonic()
        result = load.run_cli_command(
            [sys.executable, "-c", "import time; time.sleep(2)"],
            "neighbor",
            0.05,
            1,
            "20.0.0.0/24",
        )
        self.assertEqual(result.result, "timeout")
        self.assertIsNone(result.exit_code)
        self.assertLess(time.monotonic() - started, 1.0)

    def test_cli_timeout_kills_the_child_and_keeps_stderr(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "survived"
            result = load.run_cli_command(
                [sys.executable, "-c",
                 "import sys, time; sys.stderr.write('connecting'); sys.stderr.flush();"
                 f" time.sleep(0.6); open({str(marker)!r}, 'w').close()"],
                "neighbor", 0.2, 1, "20.0.0.0/24",
            )
            self.assertEqual(result.result, "timeout")
            self.assertIsNone(result.exit_code)
            self.assertEqual(result.stderr_excerpt, "connecting")
            spawned, exited = result.child_monotonic
            self.assertGreaterEqual(exited - spawned, 0.2)
            self.assertLess(exited - spawned, 0.6)
            time.sleep(0.8)
            self.assertFalse(marker.exists(), "timed-out child kept running")

    def _engine(self, tmp, rbgp, *, metrics_interval, cli_interval):
        return load.ManagementPlaneLoad(
            output=str(Path(tmp) / "load.jsonl"),
            metrics_url="http://127.0.0.1:1/metrics",
            rbgp=rbgp,
            uds="unix:///tmp/grpc.sock",
            peer_count=1,
            route_prefix="20.0.0.0/24",
            doctor_bundle=str(Path(tmp) / "doctor-bundle.tar.gz"),
            metrics_interval_seconds=metrics_interval,
            cli_interval_seconds=cli_interval,
            doctor_interval_seconds=60,
            timeout_seconds=5,
        )

    def test_cli_duration_is_the_child_wall_time_not_a_poll_point(self):
        # A timed waitpid poll (subprocess.run(timeout=)) sleeps in steps
        # doubling to 50 ms, so this ~20 ms child used to be recorded at the
        # ~31 ms poll point. The recorded duration must be spawn to exit.
        with tempfile.TemporaryDirectory() as tmp:
            rbgp = Path(tmp) / "rbgp"
            rbgp.write_text("#!/bin/sh\nsleep 0.02\nprintf '[{}]'\n")
            rbgp.chmod(0o755)
            engine = self._engine(tmp, str(rbgp), metrics_interval=0.2, cli_interval=0.1)
            real_probe = engine._probe
            reads = []

            def probe(operation):
                if operation != "neighbor":
                    return load.ProbeResult(0, "ok", 2, "a" * 64)
                result = real_probe(operation)
                reads.append(result)
                if len(reads) == 7:
                    engine.request_stop()
                return result

            engine._probe = probe
            self.assertEqual(engine.run(), 0)
            records = [
                json.loads(line)
                for line in (Path(tmp) / "load.jsonl").read_bytes().splitlines()
            ]
        neighbor = [r for r in records if r.get("operation") == "neighbor"]
        self.assertEqual(len(neighbor), 7)
        self.assertTrue(all(r["result"] == "ok" for r in neighbor))
        for record in neighbor:
            self.assertAlmostEqual(
                record["duration_ms"],
                (record["completed_monotonic"] - record["started_monotonic"]) * 1000,
                delta=0.01,
            )
        median = sorted(r["duration_ms"] for r in neighbor)[len(neighbor) // 2]
        self.assertGreaterEqual(median, 19.0)
        self.assertLess(median, 30.0)

    def test_cli_schedules_are_offset_from_the_metrics_tick(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = self._engine(tmp, "/missing/rbgp", metrics_interval=0.2, cli_interval=1)
            seen = set()
            seen_lock = threading.Lock()

            def probe(operation):
                with seen_lock:
                    seen.add(operation)
                    if seen == set(load.OPERATIONS):
                        engine.request_stop()
                return load.ProbeResult(0, "ok", 2, "a" * 64)

            engine._probe = probe
            self.assertEqual(engine.run(), 0)
            records = [
                json.loads(line)
                for line in (Path(tmp) / "load.jsonl").read_bytes().splitlines()
            ]
        start = records[0]
        self.assertEqual(start["phase_offset_seconds"], engine.phase_offsets)
        first = {}
        for record in records:
            if record["record"] == "operation":
                first.setdefault(record["operation"], record["scheduled_monotonic"])
        self.assertEqual(set(first), set(load.OPERATIONS))
        for operation, scheduled in first.items():
            self.assertAlmostEqual(
                scheduled - start["started_monotonic"],
                engine.phase_offsets[operation],
                delta=1e-5,
            )
        self.assertEqual(engine.phase_offsets["metrics"], 0)
        cli = [engine.phase_offsets[op] for op in load.OPERATIONS if op != "metrics"]
        self.assertEqual(len(set(cli)), len(cli), "CLI reads share a phase")
        for offset in cli:
            # Off the metrics grid by at least a quarter interval either side.
            phase = (offset / 0.2) % 1.0
            self.assertTrue(0.25 <= phase <= 0.8, offset)

    def test_phase_offsets_stay_inside_short_intervals(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = self._engine(tmp, "/missing/rbgp", metrics_interval=1, cli_interval=0.5)
            for operation, offset in engine.phase_offsets.items():
                self.assertGreaterEqual(offset, 0)
                self.assertLess(offset, engine.intervals[operation], operation)
            engine.sink.close()

    def test_doctor_green_report_is_ok(self):
        report = json.dumps({
            "bundle": "/run/bundle.tar.gz",
            "ok": True,
            "checks": [
                {"name": "daemon.rlimit.nofile.7", "status": "ok", "detail": "d"},
                {"name": "rpki.invalid_route_policy", "status": "warn", "detail": "d"},
            ],
        }).encode()
        self.assertEqual(load.validate_cli_json("doctor", report, 1, "p"), "ok")

    def test_doctor_red_configuration_check_fails_the_soak(self):
        # The exact defect: the daemon inherited a 1024 soft nofile limit and
        # its metrics listener was returning EMFILE while every client-side
        # gate stayed green.
        report = json.dumps({
            "bundle": "/run/bundle.tar.gz",
            "ok": False,
            "checks": [
                {
                    "name": "daemon.rlimit.nofile.7",
                    "status": "fail",
                    "detail": "daemon pid 7 rlimit nofile soft 1024 hard 1024: low",
                },
            ],
        }).encode()
        self.assertEqual(
            load.validate_cli_json("doctor", report, 1, "p"), "doctor_check_failed"
        )

    def test_doctor_ignores_peer_reds_the_soak_gates_itself(self):
        # The scenario trips the designated member on purpose; the run's own
        # session, flap, and trip-evidence gates measure peer health exactly.
        report = json.dumps({
            "bundle": "/run/bundle.tar.gz",
            "ok": False,
            "checks": [
                {"name": "peer.127.1.0.1.flaps", "status": "fail", "detail": "d"},
                {"name": "peer.127.1.0.1.session", "status": "fail", "detail": "d"},
                {"name": "daemon.healthy", "status": "ok", "detail": "d"},
            ],
        }).encode()
        self.assertEqual(load.validate_cli_json("doctor", report, 1, "p"), "ok")

    def test_doctor_ok_must_match_its_check_statuses(self):
        for report in (
            {"bundle": "/b", "ok": False,
             "checks": [{"name": "daemon.healthy", "status": "ok", "detail": "d"}]},
            {"bundle": "/b", "ok": False,
             "checks": [{"name": "rpki.x", "status": "warn", "detail": "d"}]},
            {"bundle": "/b", "ok": True,
             "checks": [{"name": "peer.127.1.0.1.session", "status": "fail",
                         "detail": "d"}]},
        ):
            with self.subTest(report=report):
                self.assertEqual(
                    load.validate_cli_json("doctor", json.dumps(report).encode(), 1, "p"),
                    "schema",
                )

    def test_doctor_report_exit_two_is_validated_not_a_cli_failure(self):
        red = json.dumps({
            "bundle": "/run/bundle.tar.gz", "ok": False,
            "checks": [{"name": "state_dir.disk", "status": "fail", "detail": "d"}],
        })
        result = load.run_cli_command(
            [sys.executable, "-c",
             f"import sys; sys.stdout.write({red!r}); raise SystemExit(2)"],
            "doctor", 5, 1, "20.0.0.0/24",
        )
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.result, "doctor_check_failed")

    def test_doctor_nonzero_exit_keeps_capped_report_and_red_names(self):
        report = json.dumps({
            "bundle": "/run/bundle.tar.gz", "ok": False,
            "checks": [
                {"name": "daemon.healthy", "status": "fail",
                 "detail": "health RPC failed: status: Internal"},
                {"name": "peer.127.1.0.1.session", "status": "fail", "detail": "d"},
                {"name": "state_dir.disk", "status": "ok", "detail": "d"},
                {"name": "bad\x01\u00e9\"\\name", "status": "fail", "detail": "d"},
            ],
        })
        argv = [sys.executable, "-c",
                f"import sys; sys.stdout.write({report!r}); raise SystemExit(2)"]
        result = load.run_cli_command(argv, "doctor", 5, 1, "20.0.0.0/24")
        self.assertEqual(result.result, "doctor_check_failed")
        self.assertEqual(result.doctor_output, report.encode())
        # Peer reds do not decide the verdict, so they are not named.
        self.assertEqual(result.failed_checks, ("daemon.healthy", "bad????name"))
        with mock.patch.object(load, "DOCTOR_OUTPUT_BYTES", 10):
            capped = load.run_cli_command(argv, "doctor", 5, 1, "20.0.0.0/24")
        self.assertEqual(capped.doctor_output, report.encode()[:10])
        self.assertEqual(capped.failed_checks, result.failed_checks)

    def test_doctor_zero_exit_and_other_operations_keep_no_report(self):
        green = json.dumps({
            "bundle": "/b", "ok": True,
            "checks": [{"name": "daemon.healthy", "status": "ok", "detail": "d"}],
        })
        for operation, code in (("doctor", 0), ("neighbor", 2)):
            with self.subTest(operation=operation):
                result = load.run_cli_command(
                    [sys.executable, "-c",
                     f"import sys; sys.stdout.write({green!r}); raise SystemExit({code})"],
                    operation, 5, 1, "20.0.0.0/24",
                )
                self.assertIsNone(result.doctor_output)
                self.assertEqual(result.failed_checks, ())

    def test_failing_doctor_report_is_saved_beside_the_evidence(self):
        # End to end through a fake `rbgp`: removing the retention leaves no
        # report file and no record fields, and this fails.
        report = json.dumps({
            "bundle": "/run/bundle.tar.gz", "ok": False,
            "checks": [{"name": "daemon.healthy", "status": "fail",
                        "detail": "health RPC failed: status: Internal"}],
        })
        with tempfile.TemporaryDirectory() as tmp:
            rbgp = Path(tmp) / "rbgp"
            rbgp.write_text(
                f"#!{sys.executable}\nimport sys\n"
                f"sys.stdout.write({report!r})\nraise SystemExit(2)\n"
            )
            rbgp.chmod(0o755)
            path = str(Path(tmp) / "load.jsonl")
            engine = load.ManagementPlaneLoad(
                output=path,
                metrics_url="http://127.0.0.1:1/metrics",
                rbgp=str(rbgp),
                uds="unix:///tmp/grpc.sock",
                peer_count=1,
                route_prefix="20.0.0.0/24",
                doctor_bundle=str(Path(tmp) / "doctor-bundle.tar.gz"),
                metrics_interval_seconds=1,
                cli_interval_seconds=60,
                doctor_interval_seconds=60,
                timeout_seconds=5,
            )
            real_probe = engine._probe
            probed = set()
            probed_lock = threading.Lock()

            def probe(operation):
                result = (
                    real_probe(operation) if operation == "doctor"
                    else load.ProbeResult(0, "ok", 2, "a" * 64)
                )
                with probed_lock:
                    probed.add(operation)
                    if probed == set(load.OPERATIONS):
                        engine.request_stop()
                return result

            engine._probe = probe
            self.assertEqual(engine.run(), 0)
            records = [
                json.loads(line) for line in Path(path).read_bytes().splitlines()
            ]
            doctor = [r for r in records if r.get("operation") == "doctor"]
            self.assertEqual(len(doctor), 1)
            self.assertEqual(doctor[0]["result"], "doctor_check_failed")
            self.assertEqual(doctor[0]["doctor_output"], "doctor-report-0001.json")
            self.assertEqual(doctor[0]["failed_checks"], ["daemon.healthy"])
            saved = Path(tmp) / doctor[0]["doctor_output"]
            self.assertEqual(saved.read_text(), report)
            self.assertEqual(doctor[0]["sha256"], hashlib.sha256(report.encode()).hexdigest())

    def test_doctor_hard_error_exit_stays_a_cli_failure(self):
        # Exit 1 means doctor could not produce a bundle at all.
        result = load.run_cli_command(
            [sys.executable, "-c", "raise SystemExit(1)"],
            "doctor", 5, 1, "20.0.0.0/24",
        )
        self.assertEqual(result.result, "cli_exit")

    def test_doctor_malformed_report_is_rejected(self):
        for bad in (
            {"ok": True, "checks": [{"name": "a", "status": "ok"}]},
            {"bundle": "/b", "ok": True, "checks": []},
            {"bundle": "/b", "ok": True, "checks": [{"name": "a", "status": "??"}]},
            {"bundle": "/b", "checks": [{"name": "a", "status": "ok"}]},
            {"bundle": "/b", "ok": True, "checks": {"a": "ok"}},
        ):
            with self.subTest(bad=bad):
                self.assertEqual(
                    load.validate_cli_json("doctor", json.dumps(bad).encode(), 1, "p"),
                    "schema",
                )

    def test_doctor_runs_far_slower_than_the_cli_cadence(self):
        runner = (HERE / "run-soak-rs-flagship.sh").read_text()
        self.assertIn(
            'MANAGEMENT_DOCTOR_INTERVAL_SEC="${MANAGEMENT_DOCTOR_INTERVAL_SEC:-600}"',
            runner,
        )
        self.assertIn('--doctor-interval "$MANAGEMENT_DOCTOR_INTERVAL_SEC"', runner)
        self.assertIn('--doctor-bundle "$DOCTOR_BUNDLE"', runner)
        self.assertIn('DOCTOR_BUNDLE="$RUN_DIR/doctor-bundle.tar.gz"', runner)
        self.assertIn('"management_doctor_interval_sec": %s', runner)

    def test_commands_are_the_shipped_json_uds_surfaces(self):
        commands = load.cli_commands(
            "/bin/rbgp", "unix:///tmp/grpc.sock", "20.0.0.0/24", "/run/bundle.tar.gz"
        )
        self.assertEqual(
            commands["neighbor"],
            ["/bin/rbgp", "-s", "unix:///tmp/grpc.sock", "--json", "neighbor"],
        )
        self.assertEqual(
            commands["policy_stats"],
            [
                "/bin/rbgp", "-s", "unix:///tmp/grpc.sock", "--json",
                "policy", "stats", "--direction", "both",
            ],
        )
        self.assertEqual(
            commands["rib_prefix"],
            [
                "/bin/rbgp", "-s", "unix:///tmp/grpc.sock", "--json",
                "rib", "--prefix", "20.0.0.0/24",
            ],
        )
        # A fixed --output keeps one bundle; the default name is timestamped
        # and would leave one tarball per attempt behind.
        self.assertEqual(
            commands["doctor"],
            [
                "/bin/rbgp", "-s", "unix:///tmp/grpc.sock", "--json",
                "doctor", "--output", "/run/bundle.tar.gz",
            ],
        )

    def test_clean_stop_writes_one_terminal_summary_as_last_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "load.jsonl")
            engine = load.ManagementPlaneLoad(
                output=path,
                metrics_url="http://127.0.0.1:1/metrics",
                rbgp="/missing/rbgp",
                uds="unix:///tmp/grpc.sock",
                peer_count=1,
                route_prefix="20.0.0.0/24",
                doctor_bundle=str(Path(tmp) / "doctor-bundle.tar.gz"),
                metrics_interval_seconds=1,
                cli_interval_seconds=60,
                doctor_interval_seconds=60,
                timeout_seconds=0.05,
            )
            engine._probe = lambda _operation: load.ProbeResult(0, "ok", 2, "a" * 64)
            stopper = threading.Timer(0.05, engine.request_stop)
            stopper.start()
            self.assertEqual(engine.run(), 0)
            stopper.join()
            raw = Path(path).read_bytes()
        self.assertTrue(raw.endswith(b"\n"))
        records = [json.loads(line) for line in raw.splitlines()]
        summaries = [record for record in records if record["record"] == "summary"]
        self.assertEqual(len(summaries), 1)
        self.assertIs(records[-1], summaries[0])
        self.assertEqual(summaries[0]["result"], "clean_sigterm")
        self.assertGreater(summaries[0]["completed_unix"], 0)
        self.assertLessEqual(summaries[0]["completed_unix"], time.time())
        self.assertNotIn("payload", raw.decode())

    def test_jsonl_sink_completes_short_writes_and_rejects_no_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "short.jsonl")
            sink = load.JsonlSink(path)
            real_write = os.write
            writes = []

            def short_write(fd, data):
                chunk = data[: max(1, len(data) // 2)]
                writes.append(len(chunk))
                return real_write(fd, chunk)

            with mock.patch.object(load.os, "write", side_effect=short_write):
                sink.write({"record": "test", "value": "x" * 64}, terminal=True)
            sink.close()
            records = [json.loads(line) for line in Path(path).read_bytes().splitlines()]
            self.assertEqual(records, [{"record": "test", "value": "x" * 64}])
            self.assertGreater(len(writes), 1)

            stalled_path = str(Path(tmp) / "stalled.jsonl")
            stalled = load.JsonlSink(stalled_path)
            with mock.patch.object(load.os, "write", return_value=0):
                with self.assertRaisesRegex(RuntimeError, "made no progress"):
                    stalled.write({"record": "test"})
            stalled.close()

    def test_jsonl_sink_serializes_close_and_rejects_late_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "serialized.jsonl")
            sink = load.JsonlSink(path)
            real_write = os.write
            write_started = threading.Event()
            allow_write = threading.Event()
            close_attempted = threading.Event()
            close_completed = threading.Event()
            errors = []

            def blocking_write(fd, data):
                write_started.set()
                allow_write.wait()
                return real_write(fd, data)

            def writer():
                try:
                    sink.write({"record": "test"})
                except Exception as error:  # surfaced in the parent test thread
                    errors.append(error)

            def closer():
                close_attempted.set()
                sink.close()
                close_completed.set()

            with mock.patch.object(load.os, "write", side_effect=blocking_write):
                writer_thread = threading.Thread(target=writer)
                writer_thread.start()
                close_thread = threading.Thread(target=closer)
                try:
                    self.assertTrue(write_started.wait(1.0))
                    close_thread.start()
                    self.assertTrue(close_attempted.wait(1.0))
                    self.assertFalse(close_completed.wait(0.05))
                finally:
                    allow_write.set()
                    writer_thread.join(1.0)
                    if close_thread.ident is not None:
                        close_thread.join(1.0)

            self.assertFalse(writer_thread.is_alive())
            self.assertFalse(close_thread.is_alive())
            self.assertFalse(errors)
            self.assertTrue(close_completed.is_set())
            self.assertEqual(
                [json.loads(line) for line in Path(path).read_bytes().splitlines()],
                [{"record": "test"}],
            )
            with mock.patch.object(load.os, "write") as late_write:
                with self.assertRaisesRegex(RuntimeError, "sink is closed"):
                    sink.write({"record": "late"})
                late_write.assert_not_called()
            sink.close()

    def test_failure_path_survivor_cannot_reuse_fd_or_replace_first_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "load.jsonl")
            unrelated = str(Path(tmp) / "unrelated")
            engine = load.ManagementPlaneLoad(
                output=output,
                metrics_url="http://127.0.0.1:1/metrics",
                rbgp="/missing/rbgp",
                uds="unix:///tmp/grpc.sock",
                peer_count=1,
                route_prefix="20.0.0.0/24",
                doctor_bundle=str(Path(tmp) / "doctor-bundle.tar.gz"),
                metrics_interval_seconds=1,
                cli_interval_seconds=60,
                doctor_interval_seconds=60,
                timeout_seconds=0.01,
            )
            sink_fd = engine.sink._fd
            probe_started = threading.Event()
            release_probe = threading.Event()
            self.addCleanup(release_probe.set)

            def probe(operation):
                if operation == "metrics":
                    probe_started.set()
                    release_probe.wait()
                    return load.ProbeResult(0, "ok", 2, "a" * 64)
                if operation == "neighbor":
                    probe_started.wait()
                    raise RuntimeError("first worker failure")
                return load.ProbeResult(0, "ok", 2, "a" * 64)

            engine._probe = probe
            self.assertEqual(engine.run(), 1)
            self.assertEqual(engine._worker_error(), "neighbor:RuntimeError")
            survivors = [
                thread for thread in threading.enumerate()
                if thread.name == "metrics" and thread.is_alive()
            ]
            self.assertEqual(len(survivors), 1)

            unrelated_fd = os.open(
                unrelated, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644
            )
            try:
                self.assertEqual(unrelated_fd, sink_fd)
                os.write(unrelated_fd, b"unrelated\n")
                release_probe.set()
                survivors[0].join(1.0)
                self.assertFalse(survivors[0].is_alive())
            finally:
                release_probe.set()
                os.close(unrelated_fd)

            self.assertEqual(Path(unrelated).read_bytes(), b"unrelated\n")
            self.assertEqual(engine._worker_error(), "neighbor:RuntimeError")

    def test_runner_starts_load_after_convergence_before_measured_window(self):
        runner = (HERE / "run-soak-rs-flagship.sh").read_text()
        main = runner.split("main() {", 1)[1]
        convergence = main.index('log "engine converged')
        load_start = main.index("start_management_load")
        measured_start = main.index("MEASURED_START_MONOTONIC=")
        sample_start = main.index("start_epoch=$(date +%s)")
        early_exit = main.index(
            'pid_running "$MANAGEMENT_LOAD_PID" || abort '
            '"management-plane load exited before engine"'
        )
        measured_end = main.index("MEASURED_END_MONOTONIC=")
        stop = main.index("if ! stop_management_load; then")
        analyzer = main.index("analyze-soak-rs-flagship.py")
        self.assertLess(convergence, load_start)
        self.assertLess(load_start, measured_start)
        self.assertLess(measured_start, sample_start)
        self.assertLess(sample_start, early_exit)
        self.assertLess(sample_start, measured_end)
        self.assertLess(measured_end, stop)
        self.assertLess(stop, analyzer)
        self.assertNotIn("ENABLE_MANAGEMENT", runner)
        self.assertNotIn("grpcurl", runner)
        self.assertNotIn("readonly MANAGEMENT_ROUTE_PREFIX=20.0.0.0/24", runner)
        self.assertIn(
            'MANAGEMENT_ROUTE_PREFIX=$(management_route_prefix '
            '"$SOAK_ROUTES_PER_PEER")',
            runner,
        )
        self.assertIn('--route-prefix "$MANAGEMENT_ROUTE_PREFIX"', runner)
        self.assertIn('"management_route_prefix": "%s"', runner)
        cleanup = runner.split("cleanup() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(
            cleanup.index("stop_management_load"),
            cleanup.index('terminate "$DAEMON_PID"'),
        )


if __name__ == "__main__":
    unittest.main()
