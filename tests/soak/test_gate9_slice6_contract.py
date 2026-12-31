#!/usr/bin/env python3
"""Fail-closed contracts for the Gate 9 slice 6 soak analyzer."""

import csv
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).parent
ANALYZER = HERE / "analyze-gate9-slice6-soak.py"
FIELDS = [
    "ts_unix", "elapsed_sec", "pe1_rss_mb", "pe2_rss_mb",
    "pe1_installed_routes", "pe1_observed_routes", "bgp_established",
    "tenant_present", "churn_cycles",
]


def good_rows(count=10):
    rows = []
    tenant = 1
    for index in range(count):
        # The runner sleeps through warmup before its first sample, so
        # elapsed starts at WARMUP_SEC (120) rather than 0.
        elapsed = 120 + index * 60
        observed = tenant if index == 0 else rows[-1]["tenant_present"]
        rows.append({
            "ts_unix": str(1_000_000 + elapsed),
            "elapsed_sec": str(elapsed),
            "pe1_rss_mb": "20",
            "pe2_rss_mb": "20",
            "pe1_installed_routes": "1",
            "pe1_observed_routes": observed,
            "bgp_established": "1",
            "tenant_present": str(tenant),
            "churn_cycles": str(index // 2),
        })
        tenant = 1 - tenant
    return rows


def run_analyzer(rows, *extra_args):
    with tempfile.TemporaryDirectory() as tmp:
        samples = Path(tmp) / "samples.csv"
        with samples.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        output = Path(tmp) / "report.json"
        result = subprocess.run(
            ["python3", str(ANALYZER), str(samples), "--output", str(output),
             *extra_args],
            text=True, capture_output=True, check=False,
        )
        payload = json.loads(output.read_text()) if output.exists() else None
    return result, payload


def run_analyzer_with_text(csv_text, *extra_args):
    with tempfile.TemporaryDirectory() as tmp:
        samples = Path(tmp) / "samples.csv"
        samples.write_text(csv_text)
        output = Path(tmp) / "report.json"
        result = subprocess.run(
            ["python3", str(ANALYZER), str(samples), "--output", str(output),
             *extra_args],
            text=True, capture_output=True, check=False,
        )
        payload = json.loads(output.read_text()) if output.exists() else None
    return result, payload


class Gate9AnalyzerContracts(unittest.TestCase):
    def default_args(self):
        return ("--duration-sec", "660", "--sample-interval-sec", "60")

    def test_good_fixture_passes(self):
        result, report = run_analyzer(good_rows(), *self.default_args())
        self.assertEqual(result.returncode, 0, report)
        self.assertIsNotNone(report)
        self.assertEqual(report["verdict"], "pass")
        gates = {gate["name"]: gate for gate in report["gates"]}
        for name, gate in gates.items():
            if name.endswith("_rss_slope"):
                self.assertIsNone(gate["pass"])
            else:
                self.assertTrue(gate["pass"], report)
        self.assertEqual(report["max_cycle"], 4)

    def test_empty_evidence_fails(self):
        result, report = run_analyzer([], *self.default_args())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["nonempty_rows"]["pass"])
        self.assertFalse(gates["evidence_complete"]["pass"])

    def test_nan_or_missing_evidence_fails(self):
        mutations = (
            ("rss_nan", "pe1_rss_mb", "NaN"),
            ("rss_empty", "pe2_rss_mb", ""),
            ("observed_missing", "pe1_observed_routes", ""),
            ("bgp_nan", "bgp_established", "NaN"),
        )
        for scenario, field, value in mutations:
            with self.subTest(scenario=scenario):
                rows = good_rows()
                rows[4][field] = value
                result, report = run_analyzer(rows, *self.default_args())
                self.assertEqual(result.returncode, 1, report)
                self.assertFalse(report["gates"][1]["pass"], report)

    def test_negative_measurements_or_counts_fail(self):
        for field in FIELDS:
            with self.subTest(field=field):
                rows = good_rows()
                for row in rows:
                    row[field] = "-20"
                result, report = run_analyzer(rows, *self.default_args())
                self.assertEqual(result.returncode, 1, report)
                gates = {gate["name"]: gate for gate in report["gates"]}
                self.assertFalse(gates["evidence_complete"]["pass"], report)

    def test_duplicate_csv_columns_fail(self):
        header = ",".join([*FIELDS, "bgp_established"])
        lines = [header]
        for row in good_rows():
            values = [str(row[name]) for name in FIELDS]
            values.append("1")
            # DictReader keeps the last duplicate; the first says down.
            values[FIELDS.index("bgp_established")] = "0"
            lines.append(",".join(values))
        result, report = run_analyzer_with_text(
            "\n".join(lines) + "\n", *self.default_args())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["evidence_complete"]["pass"], report)
        self.assertIn("duplicate", gates["evidence_complete"]["detail"])

    def test_elapsed_times_must_strictly_increase(self):
        rows = good_rows()
        rows[5]["elapsed_sec"] = "130"
        result, report = run_analyzer(rows, *self.default_args())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["evidence_complete"]["pass"], report)
        self.assertIn("strictly increase", gates["evidence_complete"]["detail"])

    def test_early_fragment_of_planned_window_fails(self):
        rows = good_rows()[:5]
        result, report = run_analyzer(
            rows, "--duration-sec", "86400", "--sample-interval-sec", "60")
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["evidence_complete"]["pass"], report)
        self.assertIn("planned duration", gates["evidence_complete"]["detail"])

    def test_missing_middle_of_planned_window_fails(self):
        rows = good_rows(5)
        for field in ("ts_unix", "elapsed_sec"):
            rows[-1][field] = str(int(rows[-1][field]) + 86000)
        result, report = run_analyzer(
            rows, "--duration-sec", "86400", "--sample-interval-sec", "60")
        self.assertEqual(result.returncode, 1)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["evidence_complete"]["pass"])

    def test_planned_stop_boundary_tolerates_sample_interval(self):
        rows = good_rows()[:9]  # 120..600, planned 600 + interval 60
        result, report = run_analyzer(
            rows, "--duration-sec", "600", "--sample-interval-sec", "60")
        self.assertEqual(result.returncode, 0, report)

    def test_archived_24h_record_covers_planned_window(self):
        archived = (HERE.parents[1] / "docs" / "artifacts" / "soak" /
                    "gate9-slice6-20260511T214936Z" / "samples.csv")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            result = subprocess.run(
                ["python3", str(ANALYZER), str(archived),
                 "--output", str(output),
                 "--duration-sec", "86400",
                 "--sample-interval-sec", "60"],
                text=True, capture_output=True, check=False,
            )
            report = json.loads(output.read_text())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertTrue(gates["evidence_complete"]["pass"], report)
        self.assertEqual(
            [name for name, gate in gates.items() if not gate["pass"]],
            ["tenant_observed_agreement"], report)

    def test_rss_slope_growth_scored_only_from_one_hour(self):
        rows = good_rows(58)  # 120..3540; covers both planned stops
        for index, row in enumerate(rows):
            row["pe1_rss_mb"] = str(20 + index * 0.1)
        result, report = run_analyzer(
            rows, "--duration-sec", "3599", "--sample-interval-sec", "60")
        self.assertEqual(result.returncode, 0, report)
        self.assertGreater(report["rss_slope_mb_per_hour"]["pe1"], 1)
        gates = {gate["name"]: gate for gate in report["gates"]}
        for node in ("pe1", "pe2"):
            self.assertIsNone(gates[f"{node}_rss_slope"]["pass"])
            self.assertIn("not scored", gates[f"{node}_rss_slope"]["detail"])

        result, report = run_analyzer(
            rows, "--duration-sec", "3600", "--sample-interval-sec", "60")
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["pe1_rss_slope"]["pass"])
        self.assertTrue(gates["pe2_rss_slope"]["pass"])

    def test_hour_run_with_too_few_slope_samples_fails(self):
        rows = good_rows(4)
        for index, row in enumerate(rows):
            row["elapsed_sec"] = str(120 + index * 900)
        result, report = run_analyzer(
            rows, "--duration-sec", "3600", "--sample-interval-sec", "900")
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        for node in ("pe1", "pe2"):
            self.assertFalse(gates[f"{node}_rss_slope"]["pass"], report)
            self.assertIn("fail-closed", gates[f"{node}_rss_slope"]["detail"])

    def test_rss_peak_fails(self):
        rows = good_rows()
        for row in rows:
            row["pe2_rss_mb"] = "500"
        result, report = run_analyzer(rows, *self.default_args())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["pe2_rss_peak"]["pass"])
        self.assertIsNone(gates["pe2_rss_slope"]["pass"])

    def test_post_warmup_bgp_and_installed_must_hold(self):
        for scenario, field in (
            ("bgp_down", "bgp_established"),
            ("installed_missing", "pe1_installed_routes"),
        ):
            with self.subTest(scenario=scenario):
                rows = good_rows()
                rows[5][field] = "0"
                result, report = run_analyzer(rows, *self.default_args())
                self.assertEqual(result.returncode, 1, report)
                gate_name = (
                    "bgp_established_post_warmup" if field == "bgp_established"
                    else "installed_routes_post_warmup")
                gates = {gate["name"]: gate for gate in report["gates"]}
                self.assertFalse(gates[gate_name]["pass"])

    def test_tenant_and_observed_must_agree_within_one_sample(self):
        rows = good_rows()
        for index in range(2, len(rows)):
            rows[index]["tenant_present"] = "1"
            rows[index]["pe1_observed_routes"] = "1"
        rows[5]["pe1_observed_routes"] = "0"
        result, report = run_analyzer(rows, *self.default_args())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["tenant_observed_agreement"]["pass"])

        rows = good_rows()
        for row in rows:
            row["pe1_observed_routes"] = row["tenant_present"]
        result, report = run_analyzer(rows, *self.default_args())
        self.assertEqual(result.returncode, 0, report)

    def test_stuck_observed_state_fails_despite_one_sample_lag(self):
        rows = good_rows()
        for row in rows[4:]:
            row["pe1_observed_routes"] = "1"
        result, report = run_analyzer(rows, *self.default_args())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["tenant_observed_agreement"]["pass"])

    def test_observed_may_lag_new_state_on_final_sample(self):
        rows = good_rows()
        for row in rows[:-1]:
            row["tenant_present"] = "1"
            row["pe1_observed_routes"] = "1"
        rows[-1]["tenant_present"] = "0"
        rows[-1]["pe1_observed_routes"] = "1"
        result, report = run_analyzer(rows, *self.default_args())
        self.assertEqual(result.returncode, 0, report)

    def test_churn_cycles_must_be_monotone_and_reach_floor(self):
        rows = good_rows()
        rows[6]["churn_cycles"] = "0"
        result, report = run_analyzer(rows, *self.default_args())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["churn_cycles_monotone"]["pass"])

        rows = good_rows()
        for row in rows:
            row["churn_cycles"] = "0"
        result, report = run_analyzer(rows, *self.default_args())
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["minimum_churn_cycles"]["pass"])

    def test_recorded_harness_failures_fail(self):
        result, report = run_analyzer(good_rows(), *self.default_args(),
                                      "--harness-failures", "1")
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["harness_failures"]["pass"])

    def test_runner_passes_planned_window_and_persists_it(self):
        runner = (HERE / "run-gate9-slice6-soak.sh").read_text()
        self.assertIn("REQUESTED_DURATION_SEC", runner)
        self.assertIn('"soak_seconds": $REQUESTED_DURATION_SEC', runner)
        self.assertIn('--duration-sec "$REQUESTED_DURATION_SEC"', runner)
        self.assertIn('--sample-interval-sec "$SAMPLE_INTERVAL"', runner)

    # Destructive proof: doubling the interval or dropping the increment
    # changes the measured sample times.
    def test_runner_samples_at_successive_times_from_warmup(self):
        runner = (HERE / "run-gate9-slice6-soak.sh").read_text()
        start = runner.index("gate9_soak_loop() {")
        loop = runner[start:runner.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory() as tmp:
            harness = """
                source "$1"
                START_UNIX=1000
                WARMUP_SEC=4
                SAMPLE_INTERVAL=3
                END_UNIX=1013
                NEXT_CHURN_UNIX=2000
                SAMPLES_CSV=samples.csv
                prom_scrape() { sleep 1; }
                container_rss_mb() { echo 20; }
                prom_extract() { echo 1; }
                bgp_session_up() { echo 1; }
                tenant_present() { echo 1; }
            """
            subprocess.run(["bash", "-c", harness + loop + "gate9_soak_loop", "bash",
                            HERE.resolve() / "sample-clock.sh"], cwd=tmp, timeout=5, check=True)
            with (Path(tmp) / "samples.csv").open() as samples:
                self.assertEqual([row[0] for row in csv.reader(samples)], ["1004", "1007", "1010"])


if __name__ == "__main__":
    unittest.main()
