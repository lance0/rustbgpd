#!/usr/bin/env python3
"""Fail-closed contracts for the M67 link-drain soak analyzer."""

import csv
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).parent
ORACLE = HERE / "m67-vtep-route-oracles.sh"
FIELDS = [
    "elapsed_sec", "cycle", "phase", "pe1_rss_mb", "pe2_rss_mb",
    "vtep_rss_mb", "pe1_session_established", "pe2_session_established",
    "pe1_restart_count", "pe2_restart_count", "vtep_restart_count",
    "pe1_link_drain", "pe1_operator_drain", "pe2_df", "pe2_nondf",
    "blackout_ms", "release_ms", "failures",
]


def make_rows(pe1_states, pe2_states, rss_values=None):
    rows = []
    for index, (pe1, pe2) in enumerate(zip(pe1_states, pe2_states)):
        rss = "10" if rss_values is None else rss_values[index]
        rows.append({
            "elapsed_sec": str(index * 60),
            "cycle": "0" if index == 0 else "1",
            "phase": ("bootstrap", "drained", "recovered")[index] if index < 3 else "idle",
            "pe1_rss_mb": rss, "pe2_rss_mb": rss, "vtep_rss_mb": rss,
            "pe1_session_established": pe1,
            "pe2_session_established": pe2,
            "pe1_restart_count": "0", "pe2_restart_count": "0",
            "vtep_restart_count": "0",
            "pe1_link_drain": "1" if index == 1 else "0",
            "pe1_operator_drain": "0",
            "pe2_df": "1" if index == 1 else "0",
            "pe2_nondf": "0" if index == 1 else "1",
            "blackout_ms": "100" if index in (1, 2) else "",
            "release_ms": "100" if index == 2 else "",
            "failures": "0",
        })
    return rows


def analyze_csv(samples):
    result = subprocess.run(
        ["python3", str(HERE / "analyze-m67-link-drain-soak.py"),
         str(samples)],
        text=True, capture_output=True, check=False,
    )
    return result, json.loads(result.stdout)


def run_analyzer(pe1_states, pe2_states, rss_values=None):
    return analyze_rows(make_rows(pe1_states, pe2_states, rss_values))


def analyze_rows(rows):
    with tempfile.TemporaryDirectory() as tmp:
        samples = Path(tmp) / "samples.csv"
        with samples.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        return analyze_csv(samples)


class M67AnalyzerContracts(unittest.TestCase):
    # Destructive proof: deleting the terminal gate makes both terminal-down
    # cases return 0; deleting either peer clause breaks its matching case.
    def test_terminal_sessions_must_both_be_established(self):
        count = 31
        all_up = ["1"] * count
        cases = (
            ("recovered", all_up, all_up, True),
            ("pe1_terminal_down", all_up[:-1] + ["0"], all_up, False),
            ("pe2_terminal_down", all_up, all_up[:-1] + ["0"], False),
        )
        for scenario, pe1_states, pe2_states, expected_pass in cases:
            with self.subTest(scenario=scenario):
                result, payload = run_analyzer(pe1_states, pe2_states)
                gates = {gate["name"]: gate for gate in payload["gates"]}
                self.assertEqual(result.returncode, 0 if expected_pass else 1,
                                 result.stderr)
                self.assertTrue(gates["sessions_stayed_established"]["pass"])
                if expected_pass:
                    self.assertTrue(all(gate["pass"] for gate in gates.values()), payload)
                else:
                    self.assertFalse(gates["sessions_established_at_end"]["pass"])
                    self.assertTrue(all(
                        gate["pass"] for name, gate in gates.items()
                        if name != "sessions_established_at_end"
                    ), payload)

    def test_alternating_session_flaps_fail_even_without_a_long_run(self):
        count = 31
        alternating = ["1" if index % 2 == 0 else "down" for index in range(count)]
        stable = ["1"] * count
        for scenario, pe1_states, pe2_states in (
            ("pe1", alternating, stable),
            ("pe2", stable, alternating),
        ):
            with self.subTest(peer=scenario):
                result, payload = run_analyzer(pe1_states, pe2_states)
                gates = {gate["name"]: gate for gate in payload["gates"]}
                self.assertEqual(result.returncode, 1, payload)
                self.assertFalse(gates["sessions_stayed_established"]["pass"])
                self.assertTrue(gates["sessions_established_at_end"]["pass"])
                peer_payload = payload["session_probe_transients"][scenario]
                self.assertEqual(peer_payload["samples"], 15)
                self.assertLessEqual(peer_payload["max_consecutive_samples"], 1)
                self.assertEqual(
                    payload["session_probe_transients"]["allowed_samples"], 2)

    def test_documented_24h_run_stays_passed(self):
        archived = (HERE.parents[1] / "docs" / "artifacts" / "soak" /
                    "m67-link-drain-20260628T141945Z" / "samples.csv")
        result, payload = analyze_csv(archived)
        gates = {gate["name"]: gate for gate in payload["gates"]}
        self.assertEqual(result.returncode, 0, payload)
        self.assertTrue(gates["sessions_stayed_established"]["pass"])
        stats = payload["session_probe_transients"]
        self.assertEqual(stats["pe1"]["samples"], 176)
        self.assertEqual(stats["pe2"]["samples"], 169)
        self.assertEqual(stats["pe1"]["max_consecutive_samples"], 2)
        self.assertEqual(stats["pe2"]["max_consecutive_samples"], 2)

    def test_previous_cycle_cannot_cover_an_unfinished_drain(self):
        rows = make_rows(["1"] * 31, ["1"] * 31)
        rows.append(dict(rows[1], cycle="2", elapsed_sec="1860", blackout_ms="0"))
        recovery = dict(rows[2], cycle="2", elapsed_sec="1920", blackout_ms="0", release_ms="0")
        self.assertEqual(analyze_rows(rows + [recovery])[0].returncode, 0)
        self.assertEqual(analyze_rows(rows)[0].returncode, 1)
        for field, value in (("release_ms", "-1"), ("release_ms", "NaN"), ("cycle", "3"),
                             ("blackout_ms", ""), ("blackout_ms", "1")):
            with self.subTest(field=field, value=value):
                result, _ = analyze_rows(rows + [dict(recovery, **{field: value})])
                self.assertEqual(result.returncode, 1)

    def test_counter_gaps_cannot_borrow_an_earlier_sample(self):
        for field, value in (("failures", ""), ("failures", "0.5"), ("pe1_restart_count", ""),
                             ("pe2_restart_count", "0.9"), ("vtep_restart_count", "NaN")):
            with self.subTest(field=field, value=value):
                rows = make_rows(["1"] * 31, ["1"] * 31)
                rows[-1][field] = value
                self.assertEqual(analyze_rows(rows)[0].returncode, 1)

    def test_counters_must_be_exact_decimals(self):
        for field, value in (("failures", "-1e-400"),
                             ("pe1_restart_count", "1.0000000000000001")):
            with self.subTest(field=field, value=value):
                rows = make_rows(["1"] * 31, ["1"] * 31)
                if field == "pe1_restart_count":
                    for row in rows:
                        row[field] = value
                else:
                    rows[1][field] = value
                self.assertEqual(analyze_rows(rows)[0].returncode, 1)

    def test_three_unanswered_probes_in_a_row_fail(self):
        count = 31
        sustained = ["1"] * count
        sustained[10:13] = ["0", "0", "0"]
        result, payload = run_analyzer(sustained, ["1"] * count)
        gates = {gate["name"]: gate for gate in payload["gates"]}
        self.assertEqual(result.returncode, 1, payload)
        self.assertFalse(gates["sessions_stayed_established"]["pass"])
        self.assertTrue(gates["sessions_established_at_end"]["pass"])
        stats = payload["session_probe_transients"]
        self.assertEqual(stats["pe1"]["samples"], 3)
        self.assertEqual(stats["pe1"]["max_consecutive_samples"], 3)

    def test_bad_evidence_headers_order_and_negatives_are_input_errors(self):
        rows = make_rows(["1"] * 3, ["1"] * 3)
        cases = []
        backwards = [dict(row) for row in rows]
        backwards[2]["elapsed_sec"] = "0"
        cases.append(("backwards", backwards))
        negative = [dict(row) for row in rows]
        negative[1]["pe1_rss_mb"] = "-1"
        cases.append(("negative", negative))
        for name, broken in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                samples = Path(tmp) / "samples.csv"
                with samples.open("w", newline="") as stream:
                    writer = csv.DictWriter(stream, fieldnames=FIELDS)
                    writer.writeheader()
                    writer.writerows(broken)
                result = subprocess.run(
                    ["python3", str(HERE / "analyze-m67-link-drain-soak.py"),
                     str(samples)],
                    text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            samples = Path(tmp) / "samples.csv"
            with samples.open("w", newline="") as stream:
                writer = csv.DictWriter(
                    stream, fieldnames=[*FIELDS, "elapsed_sec"])
                writer.writeheader()
                writer.writerows(rows)
            result = subprocess.run(
                ["python3", str(HERE / "analyze-m67-link-drain-soak.py"),
                 str(samples)],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("duplicate", result.stderr)

    def test_short_run_unevaluated_rss_slope_fails_closed(self):
        states = ["1"] * 3
        result, payload = run_analyzer(states, states)
        gates = {gate["name"]: gate for gate in payload["gates"]}
        self.assertEqual(result.returncode, 1, payload)
        self.assertFalse(payload["slope_enforced"])
        for node in ("pe1", "pe2", "vtep"):
            self.assertFalse(gates[f"{node}_rss_slope"]["pass"], payload)
            self.assertIn("fail-closed", gates[f"{node}_rss_slope"]["detail"])
        other_failures = [
            name for name, gate in gates.items()
            if not gate["pass"] and not name.endswith("_rss_slope")
        ]
        self.assertEqual(other_failures, [], payload)


class M67VtepRouteOracleContracts(unittest.TestCase):
    def run_shell(self, body):
        return subprocess.run(
            ["bash", "-c", body, "bash", str(ORACLE)],
            text=True, capture_output=True, check=False,
        )

    def test_source_is_inert(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                ["bash", "-c", r'''
                    set -u
                    cd "$2"
                    docker() { return 99; }
                    before=$(trap -p)
                    source "$1"
                    [ "$(trap -p)" = "$before" ]
                    [ "$(find . -mindepth 1 -print -quit)" = "" ]
                    [ "$(declare -F | awk '{print $3}' | sort)" = \
                      "docker
vtep_route_count
vtep_routes
wait_vtep_routes_at_least
wait_vtep_routes_gone" ]
                ''', "bash", str(ORACLE), tmp],
                text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_route_oracle_matrix(self):
        result = self.run_shell(r'''
            set -euo pipefail
            source "$1"
            sleep() { :; }
            case_name=""
            counter=$(mktemp)
            trap 'rm -f "$counter"' EXIT
            printf '0\n' >"$counter"

            vtep_ctl() {
                case "$case_name" in
                    exit42) printf '[]\n'; return 42 ;;
                    malformed) printf '[\n' ;;
                    object) printf '{"route":1}\n' ;;
                    null) printf 'null\n' ;;
                    scalar) printf '7\n' ;;
                    nonobject) printf '[{"up":true},7]\n' ;;
                    multiple) printf '[]\n[]\n' ;;
                    empty) printf '[]\n' ;;
                    routes) printf '[{"up":true},{"up":false}]\n' ;;
                    transient|nonmatch_failure)
                        seen=$(<"$counter")
                        printf '%s\n' "$((seen + 1))" >"$counter"
                        if [ "$seen" -eq 0 ]; then
                            if [ "$case_name" = transient ]; then
                                printf '[]\n'; return 42
                            fi
                            printf '[]\n'; return 0
                        fi
                        printf '[]\n'
                        if [ "$case_name" = transient ]; then return 0; fi
                        return 42 ;;
                    *) return 99 ;;
                esac
            }

            expect() {
                want_rc=$1 want_out=$2 want_err=$3
                shift 3
                out=$(mktemp) err=$(mktemp)
                set +e
                "$@" >"$out" 2>"$err"
                rc=$?
                set -e
                [ "$rc" -eq "$want_rc" ]
                [ "$(cat "$out")" = "$want_out" ]
                if [ "$want_err" = yes ]; then [ -s "$err" ]; else [ ! -s "$err" ]; fi
                rm -f "$out" "$err"
            }
            sample_field() { printf 'x,%s,y\n' "$(vtep_route_count 2 192.0.2.1)"; }

            for case_name in exit42 malformed object null scalar nonobject multiple; do
                expect 2 "" yes vtep_routes 2 192.0.2.1
            done
            case_name=exit42
            expect 2 "" yes vtep_route_count 2 192.0.2.1 true
            expect 2 "" yes wait_vtep_routes_at_least 2 192.0.2.1 true 1 1
            expect 2 "" yes wait_vtep_routes_gone 2 192.0.2.1 true 1
            case_name=empty
            expect 0 '[]' no vtep_routes 2 192.0.2.1
            expect 0 0 no vtep_route_count 2 192.0.2.1 true
            expect 0 "" no wait_vtep_routes_gone 2 192.0.2.1 true 1
            case_name=routes
            expect 0 1 no vtep_route_count 2 192.0.2.1 '.up == true'
            expect 0 "" no wait_vtep_routes_at_least 2 192.0.2.1 '.up == true' 1 1
            expect 1 "" no wait_vtep_routes_gone 2 192.0.2.1 true 1
            case_name=transient; printf '0\n' >"$counter"
            expect 0 "" yes wait_vtep_routes_gone 2 192.0.2.1 true 2
            case_name=nonmatch_failure; printf '0\n' >"$counter"
            expect 2 "" yes wait_vtep_routes_at_least 2 192.0.2.1 true 1 2
            case_name=exit42
            expect 0 'x,,y' yes sample_field
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
