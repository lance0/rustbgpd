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


def good_rows():
    rows = []
    tenant = 1
    for index in range(10):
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


class Gate9AnalyzerContracts(unittest.TestCase):
    def test_good_fixture_passes(self):
        result, report = run_analyzer(good_rows())
        self.assertEqual(result.returncode, 0, report)
        self.assertIsNotNone(report)
        self.assertEqual(report["verdict"], "pass")
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertTrue(all(gate["pass"] for gate in gates.values()), report)
        self.assertEqual(report["max_cycle"], 4)

    def test_empty_evidence_fails(self):
        result, report = run_analyzer([])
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
                result, report = run_analyzer(rows)
                self.assertEqual(result.returncode, 1, report)
                self.assertFalse(report["gates"][1]["pass"], report)

    def test_rss_slope_growth_fails(self):
        rows = good_rows()
        for index, row in enumerate(rows):
            row["pe1_rss_mb"] = str(20 + index * 10)
        result, report = run_analyzer(rows)
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["pe1_rss_slope"]["pass"])
        self.assertTrue(gates["pe2_rss_slope"]["pass"])

    def test_short_run_unevaluated_slope_fails(self):
        rows = good_rows()[:4]
        result, report = run_analyzer(rows)
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        for node in ("pe1", "pe2"):
            self.assertFalse(gates[f"{node}_rss_slope"]["pass"], report)
            self.assertIn("fail-closed", gates[f"{node}_rss_slope"]["detail"])

    def test_rss_peak_fails(self):
        rows = good_rows()
        for row in rows:
            row["pe2_rss_mb"] = "500"
        result, report = run_analyzer(rows)
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["pe2_rss_peak"]["pass"])
        self.assertTrue(gates["pe2_rss_slope"]["pass"])

    def test_post_warmup_bgp_and_installed_must_hold(self):
        for scenario, field in (
            ("bgp_down", "bgp_established"),
            ("installed_missing", "pe1_installed_routes"),
        ):
            with self.subTest(scenario=scenario):
                rows = good_rows()
                rows[5][field] = "0"
                result, report = run_analyzer(rows)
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
        result, report = run_analyzer(rows)
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["tenant_observed_agreement"]["pass"])

        rows = good_rows()
        for row in rows:
            row["pe1_observed_routes"] = row["tenant_present"]
        result, report = run_analyzer(rows)
        self.assertEqual(result.returncode, 0, report)

    def test_stuck_observed_state_fails_despite_one_sample_lag(self):
        rows = good_rows()
        for row in rows[4:]:
            row["pe1_observed_routes"] = "1"
        result, report = run_analyzer(rows)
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
        result, report = run_analyzer(rows)
        self.assertEqual(result.returncode, 0, report)

    def test_churn_cycles_must_be_monotone_and_reach_floor(self):
        rows = good_rows()
        rows[6]["churn_cycles"] = "0"
        result, report = run_analyzer(rows)
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["churn_cycles_monotone"]["pass"])

        rows = good_rows()
        for row in rows:
            row["churn_cycles"] = "0"
        result, report = run_analyzer(rows)
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["minimum_churn_cycles"]["pass"])

    def test_recorded_harness_failures_fail(self):
        result, report = run_analyzer(good_rows(), "--harness-failures", "1")
        self.assertEqual(result.returncode, 1, report)
        gates = {gate["name"]: gate for gate in report["gates"]}
        self.assertFalse(gates["harness_failures"]["pass"])


if __name__ == "__main__":
    unittest.main()
