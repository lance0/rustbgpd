#!/usr/bin/env python3
"""Load-bearing terminal-health contracts for the M33 soak analyzer."""

import csv
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


HERE = Path(__file__).parent
FIELDS = [
    "uptime_sec", "mem_mb", "grpc_ok", "session_flaps_total",
    "outbound_drops_total", "msgs_sent_total", "msgs_recv_total",
    "bgp_sessions_established",
]
GOOD_MONITOR = {
    "converged": True,
    "expected": 50000,
    "final_count": 50000,
    "initial_convergence_sec": 1.0,
    "stable_convergence_sec": 1.0,
    "observed_elapsed_sec": 121.0,
    "timed_out": False,
    "total_announcements": 50000,
    "total_withdrawals": 0,
    "updates_received": 10000,
}


def run_analyzer(states, *, terminal=None, omit_header=False, monitor=GOOD_MONITOR,
                 include_monitor_flag=True, row_mutator=None, observe_sec=60,
                 extra_args=(), write_plan=True):
    rows = []
    for index, state in enumerate(states):
        rows.append({
            "uptime_sec": str(index * 3600), "mem_mb": "10",
            "grpc_ok": "1", "session_flaps_total": "0",
            "outbound_drops_total": "0", "msgs_sent_total": str(index + 1),
            "msgs_recv_total": str(index + 1),
            "bgp_sessions_established": state,
        })
    if terminal is not None:
        rows[-1]["bgp_sessions_established"] = terminal
    if row_mutator is not None:
        row_mutator(rows)
    fields = [f for f in FIELDS if not (omit_header and f == "bgp_sessions_established")]
    with tempfile.TemporaryDirectory() as tmp:
        samples = Path(tmp) / "samples.csv"
        if write_plan:
            samples.with_name("run.json").write_text(json.dumps({"count_per_tester": 25000}))
        with samples.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
        monitor_path = Path(tmp) / "monitor.json"
        if monitor is not None:
            text = monitor if isinstance(monitor, str) else json.dumps(monitor)
            monitor_path.write_text(text)
        args = ["python3", str(HERE / "analyze-soak.py"), str(samples),
                "--warmup-sec", "0"]
        if include_monitor_flag:
            args += ["--monitor-json", str(monitor_path)]
        if observe_sec is not None:
            args += ["--observe-sec", str(observe_sec)]
        args += list(extra_args)
        result = subprocess.run(
            args,
            text=True, capture_output=True, check=False,
        )
    payload = json.loads(result.stdout) if result.stdout else None
    return result, payload


def run_runner_sample_metrics(body):
    runner = (HERE / "run-m33-soak.sh").read_text()
    marker = "    awk '\n"
    start = runner.index(marker) + len(marker)
    end = runner.index("\n    ' <<<\"$body\"", start)
    result = subprocess.run(
        ["awk", runner[start:end]],
        input=body,
        text=True,
        capture_output=True,
        check=True,
    )
    return result.stdout.strip().split()


def run_runner_session_classifier(values):
    runner = (HERE / "run-m33-soak.sh").read_text()
    marker = "    awk '\n"
    start = runner.index(marker) + len(marker)
    end = runner.index("\n    ' <<<\"$body\"", start)
    metrics = "\n".join(
        f'bgp_peer_session_established{{interface="",peer="192.0.2.{index}"}} {value}'
        for index, value in enumerate(values, 1)
    )
    result = subprocess.run(
        ["awk", runner[start:end]],
        input=metrics,
        text=True,
        capture_output=True,
        check=True,
    )
    return result.stdout.split()[-1]


class M33AnalyzerContracts(unittest.TestCase):
    # Destructive proof: replacing final-row equality with a tail-any predicate
    # makes terminal_down, NaN, blank, and malformed evidence return zero.
    def test_terminal_sample_alone_declares_session_health(self):
        cases = (
            ("recovered", ["0", "1", "1"], 0),
            ("terminal_down", ["1", "1", "0"], 1),
            ("missing_evidence", ["1", "1", "NaN"], 1),
            ("blank_evidence", ["1", "1", ""], 1),
            ("malformed_evidence", ["1", "1", "wat"], 1),
        )
        for name, states, expected in cases:
            with self.subTest(name=name):
                result, payload = run_analyzer(states)
                self.assertEqual(result.returncode, expected, result.stderr)
                health = payload["terminal_session_health"]
                self.assertEqual(health["healthy"], expected == 0)
                self.assertTrue(health["reason"])

    def test_missing_session_health_header_is_input_error(self):
        result, _ = run_analyzer(["1", "1", "1"], omit_header=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("bgp_sessions_established", result.stderr)

    # Destructive proof: missing/non-numeric counter cells must fail rather
    # than reading as zero deltas.
    def test_missing_counter_cells_fail_closed(self):
        for column in (
            "session_flaps_total", "outbound_drops_total",
            "msgs_sent_total", "msgs_recv_total",
        ):
            for bad in ("", "NaN", "wat", "-0.5", "0.5"):
                with self.subTest(column=column, bad=bad):
                    def mutate(rows, column=column, bad=bad):
                        rows[1][column] = bad
                    result, payload = run_analyzer(
                        ["1", "1", "1"], row_mutator=mutate
                    )
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("verdict", payload)
                    self.assertTrue(
                        any(column in failure for failure in payload["failures"]),
                        payload["failures"],
                    )

    def test_reset_cannot_erase_a_flap_or_drop(self):
        for counter in ("session_flaps_total", "outbound_drops_total"):
            def baseline(rows, counter=counter):
                for row in rows:
                    row[counter] = "3"
            self.assertEqual(run_analyzer(["1"] * 3, row_mutator=baseline)[0].returncode, 0)
            for index in (0, 1):
                with self.subTest(counter=counter, index=index):
                    def change(rows, index=index, counter=counter):
                        rows[index][counter] = "1"
                    result, payload = run_analyzer(["1"] * 3, row_mutator=change)
                    self.assertEqual(result.returncode, 1, payload)
                    self.assertIn(counter, " ".join(payload["failures"]))

    # Destructive proof: a row missing mem_mb must not be silently dropped
    # from peak/slope evidence.
    def test_missing_memory_cell_fails_closed(self):
        def mutate(rows):
            rows[1]["mem_mb"] = "NaN"
        result, payload = run_analyzer(["1", "1", "1"], row_mutator=mutate)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(
            any("mem_mb" in failure for failure in payload["failures"]),
            payload["failures"],
        )

    # Destructive proof: missing/invalid gRPC health cells were skipped by
    # the old grpc_ok == "0" check.
    def test_missing_grpc_health_cell_fails_closed(self):
        for bad in ("", "NaN", "wat"):
            with self.subTest(bad=bad):
                def mutate(rows, bad=bad):
                    rows[1]["grpc_ok"] = bad
                result, payload = run_analyzer(
                    ["1", "1", "1"], row_mutator=mutate
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertGreater(payload["grpc_health_failures"], 0)
                self.assertTrue(
                    any("gRPC" in failure for failure in payload["failures"]),
                    payload["failures"],
                )

    # Destructive proof: monitor evidence is a gate, not informational.
    def test_monitor_json_gate_fails_closed(self):
        cases = (
            ("missing_file", None),
            ("empty", ""),
            ("malformed", "{not json"),
            ("not_object", "[]"),
            ("not_converged", dict(GOOD_MONITOR, converged=False)),
            ("zero_final_count", dict(GOOD_MONITOR, final_count=0)),
            ("negative_final_count", dict(GOOD_MONITOR, final_count=-1)),
            ("smaller_run", dict(GOOD_MONITOR, expected=10000, final_count=10000)),
            ("one_route_missing", dict(GOOD_MONITOR, final_count=49999)),
            ("extra_route", dict(GOOD_MONITOR, final_count=50001)),
            ("timeout", dict(GOOD_MONITOR, timed_out=True)),
            ("duplicate_converged",
             '{"converged": false, "converged": true, "expected": 50000, '
             '"final_count": 50000, "stable_convergence_sec": 1.0, '
             '"observed_elapsed_sec": 121.0, "timed_out": false}'),
            ("non_json_constant",
             '{"converged": true, "expected": 50000, "final_count": 50000, '
             '"stable_convergence_sec": 1.0, "observed_elapsed_sec": 121.0, '
             '"timed_out": false, "extra": NaN}'),
        )
        for name, monitor in cases:
            with self.subTest(name=name):
                result, payload = run_analyzer(
                    ["1", "1", "1"], monitor=monitor
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(
                    any("monitor" in failure for failure in payload["failures"]),
                    payload["failures"],
                )

    def test_absent_monitor_flag_fails_closed(self):
        result, payload = run_analyzer(
            ["1", "1", "1"], include_monitor_flag=False
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(
            any("monitor" in failure for failure in payload["failures"]),
            payload["failures"],
        )

    def test_missing_monitor_plan_fails_closed(self):
        result, payload = run_analyzer(["1", "1", "1"], write_plan=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(
            any("monitor plan" in failure for failure in payload["failures"]),
            payload["failures"],
        )

    def test_counters_must_be_exact_decimals(self):
        for value in ("1.0000000000000001", "-1e-400"):
            with self.subTest(value=value):
                def mutate(rows, value=value):
                    rows[1]["session_flaps_total"] = value
                result, payload = run_analyzer(
                    ["1", "1", "1"], row_mutator=mutate)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(
                    any("session_flaps_total" in failure for failure in payload["failures"]),
                    payload["failures"],
                )

    def test_monitor_observation_window_must_cover_requested_duration(self):
        def without(key):
            monitor = dict(GOOD_MONITOR)
            monitor.pop(key)
            return monitor

        cases = (
            ("missing_stable", without("stable_convergence_sec")),
            ("missing_observed", without("observed_elapsed_sec")),
            ("string_stable", dict(GOOD_MONITOR, stable_convergence_sec="nan")),
            ("negative_observed", dict(GOOD_MONITOR, observed_elapsed_sec=-1)),
            ("stable_after_observed",
             dict(GOOD_MONITOR, stable_convergence_sec=200.0,
                  observed_elapsed_sec=121.0)),
            ("truncated_observation",
             dict(GOOD_MONITOR, stable_convergence_sec=1.0,
                  observed_elapsed_sec=50.0)),
        )
        for name, monitor in cases:
            with self.subTest(name=name):
                result, payload = run_analyzer(
                    ["1", "1", "1"], monitor=monitor)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(
                    any("monitor" in failure for failure in payload["failures"]),
                    payload["failures"],
                )

    def test_missing_or_invalid_observe_duration_fails_closed(self):
        for observe in (None, 0, -1):
            with self.subTest(observe=observe):
                result, payload = run_analyzer(
                    ["1", "1", "1"], observe_sec=observe)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(
                    any("monitor" in failure for failure in payload["failures"]),
                    payload["failures"],
                )

    # Destructive proof: the runner's awk previously emitted 0 for missing
    # counter metrics, making missing evidence look healthy.
    def test_runner_emits_nan_for_missing_counter_metrics(self):
        fields = run_runner_sample_metrics(
            'bgp_rib_loc_prefixes{family="l2vpn_evpn"} 50000\n'
        )
        self.assertEqual(fields, ["50000", "NaN", "NaN", "NaN", "NaN", "NaN", "NaN"])

        partial = (
            'bgp_rib_loc_prefixes{family="l2vpn_evpn"} 50000\n'
            'bgp_rib_adj_out_prefixes{family="l2vpn_evpn"} 100000\n'
            'bgp_session_flaps_total{peer="a"} 3\n'
            'bgp_messages_sent_total{peer="a"} 100\n'
            'bgp_messages_received_total{peer="a"} 50\n'
            'bgp_peer_session_established{peer="a"} 1\n'
            'bgp_peer_session_established{peer="b"} 1\n'
            'bgp_peer_session_established{peer="c"} 1\n'
        )
        self.assertEqual(
            run_runner_sample_metrics(partial),
            ["50000", "100000", "3", "NaN", "100", "50", "1"],
        )

        explicit_zero = (
            'bgp_rib_loc_prefixes{family="l2vpn_evpn"} 50000\n'
            'bgp_rib_adj_out_prefixes{family="l2vpn_evpn"} 100000\n'
            'bgp_session_flaps_total{peer="a"} 0\n'
            'bgp_outbound_route_drops_total{peer="a"} 0\n'
            'bgp_messages_sent_total{peer="a"} 0\n'
            'bgp_messages_received_total{peer="a"} 0\n'
            'bgp_peer_session_established{peer="a"} 1\n'
            'bgp_peer_session_established{peer="b"} 1\n'
            'bgp_peer_session_established{peer="c"} 1\n'
        )
        self.assertEqual(
            run_runner_sample_metrics(explicit_zero),
            ["50000", "100000", "0", "0", "0", "0", "1"],
        )

    def test_runner_emits_nan_for_malformed_counter_series(self):
        base = (
            'bgp_rib_loc_prefixes{family="l2vpn_evpn"} 50000\n'
            'bgp_rib_adj_out_prefixes{family="l2vpn_evpn"} 100000\n'
            'bgp_outbound_route_drops_total{peer="a"} 2\n'
            'bgp_messages_sent_total{peer="a"} 100\n'
            'bgp_messages_received_total{peer="a"} 50\n'
            'bgp_peer_session_established{peer="a"} 1\n'
            'bgp_peer_session_established{peer="b"} 1\n'
            'bgp_peer_session_established{peer="c"} 1\n'
        )
        cases = (
            ("missing_flaps_value",
             base + 'bgp_session_flaps_total{peer="a"}\n',
             ["50000", "100000", "NaN", "2", "100", "50", "1"]),
            ("malformed_drops_value",
             base + 'bgp_outbound_route_drops_total{peer="b"} wat\n',
             ["50000", "100000", "NaN", "NaN", "100", "50", "1"]),
            ("malformed_sent_aggregate",
             base + 'bgp_messages_sent_total{peer="b"} wat\n',
             ["50000", "100000", "NaN", "2", "NaN", "50", "1"]),
            ("malformed_rib_value",
             'bgp_rib_loc_prefixes{family="l2vpn_evpn"} wat\n'
             + base.split("\n", 1)[1],
             ["NaN", "100000", "NaN", "2", "100", "50", "1"]),
        )
        for name, body, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(run_runner_sample_metrics(body), expected)

    def test_runner_sampler_passes_nan_counters(self):
        runner = (HERE / "run-m33-soak.sh").read_text()
        for column in ("flaps", "drops", "sent", "recv"):
            self.assertIn(f'"${{{column}:-NaN}}"', runner)
            self.assertNotIn(f'"${{{column}:-0}}"', runner)

    # Destructive proof: changing the production series cardinality, binary
    # validation, or all-established comparison breaks at least one case.
    def test_runner_classifies_exact_three_binary_session_gauges(self):
        cases = (
            ("all_up", ["1", "1", "1"], "1"),
            ("one_down", ["1", "0", "1"], "0"),
            ("missing", ["1", "1"], "NaN"),
            ("extra", ["1", "1", "1", "1"], "NaN"),
            ("malformed", ["1", "wat", "1"], "NaN"),
            ("non_binary", ["1", "2", "1"], "NaN"),
            ("non_finite", ["1", "+Inf", "1"], "NaN"),
        )
        for name, values, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(run_runner_session_classifier(values), expected)

    def test_early_fragment_of_planned_window_fails(self):
        result, payload = run_analyzer(
            ["1", "1", "1"],
            extra_args=("--duration-sec", "86400",
                        "--sample-interval-sec", "60"))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(
            any("planned duration" in failure for failure in payload["failures"]),
            payload["failures"],
        )

    def test_late_fragment_with_tail_coverage_fails(self):
        def mutate(rows):
            for row, uptime in zip(rows, ("80000", "83000", "86400")):
                row["uptime_sec"] = uptime

        result, payload = run_analyzer(
            ["1", "1", "1"], row_mutator=mutate,
            extra_args=("--duration-sec", "86400",
                        "--sample-interval-sec", "60"))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(
            any("first sample" in failure for failure in payload["failures"]),
            payload["failures"],
        )

    def test_duplicate_header_and_chronology_are_input_errors(self):
        def mutate(rows):
            rows[1]["uptime_sec"] = rows[0]["uptime_sec"]
        result, payload = run_analyzer(["1", "1", "1"], row_mutator=mutate)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIsNone(payload)

        def negative_mem(rows):
            rows[1]["mem_mb"] = "-1"
        result, payload = run_analyzer(["1", "1", "1"], row_mutator=negative_mem)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(any("mem_mb" in failure for failure in payload["failures"]))

        with tempfile.TemporaryDirectory() as tmp:
            samples = Path(tmp) / "samples.csv"
            fields = [*FIELDS, "mem_mb"]
            with samples.open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=fields)
                writer.writeheader()
                writer.writerow({
                    "uptime_sec": "0", "mem_mb": "10", "grpc_ok": "1",
                    "session_flaps_total": "0", "outbound_drops_total": "0",
                    "msgs_sent_total": "1", "msgs_recv_total": "1",
                    "bgp_sessions_established": "1",
                })
            result = subprocess.run(
                ["python3", str(HERE / "analyze-soak.py"), str(samples),
                 "--warmup-sec", "0"],
                text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("duplicate", result.stderr)

    # Destructive proof: removing the scrape, header, sampler assignment, or
    # analyzer requirement breaks one of these independent bindings.
    def test_runner_and_analyzer_bind_terminal_session_evidence(self):
        runner = (HERE / "run-m33-soak.sh").read_text()
        analyzer = (HERE / "analyze-soak.py").read_text()
        self.assertIn('/^bgp_peer_session_established\\{/', runner)
        self.assertIn("sessions != 3", runner)
        self.assertIn("bgp_sessions_established\" > \"$CSV\"", runner)
        self.assertIn("read -r rib_loc adj_out flaps drops sent recv sessions_ok", runner)
        self.assertIn('"bgp_sessions_established",', analyzer)
        self.assertIn('--observe-sec "$MONITOR_OBSERVE_SEC"', runner)
        self.assertIn('--duration-sec "$SOAK_SEC"', runner)
        self.assertIn('--sample-interval-sec "$SAMPLE_INTERVAL"', runner)
        self.assertIn('"monitor_observe_sec"', runner)
        self.assertIn('"soak_seconds"', runner)

    # Destructive proof: doubling the interval or dropping the increment
    # changes the measured sample times.
    def test_m33_sampler_takes_samples_at_successive_sample_times(self):
        runner = (HERE / "run-m33-soak.sh").read_text()
        start = runner.index("run_m33_sampler() {")
        sampler = runner[start:runner.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory() as tmp:
            harness = """
                source "$1"
                SOAK_START=1000
                SAMPLE_INTERVAL=60
                CSV=samples.csv
                SAMPLER_RUN_FLAG=running
                touch running
                timeout() { echo '1MiB / 1GiB|1.0%'; }
                parse_mem_to_mb() { echo 1; }
                sample_metrics() {
                    sleep 1
                    if [[ $(date +%s) -ge 1120 ]]; then rm running; fi
                    echo '10 20 0 0 1 1 1'
                }
            """
            subprocess.run(["bash", "-c", harness + sampler + "run_m33_sampler", "bash",
                            HERE.resolve() / "sample-clock.sh"], cwd=tmp, timeout=5, check=True)
            with (Path(tmp) / "samples.csv").open() as samples:
                self.assertEqual([row[0] for row in csv.reader(samples)], ["1000", "1060", "1120"])


if __name__ == "__main__":
    unittest.main()
