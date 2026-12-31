#!/usr/bin/env python3
"""Load-bearing gate contracts for the route-reflector flagship soak analyzer."""

import csv
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
ANALYZER = HERE / "analyze-soak-rr-flagship.py"
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

FIELDS = [
    "timestamp", "elapsed_sec", "rss_mb", "intern_size", "established",
    "flaps_total", "msgs_sent_total", "max_prefix_exceeded_total",
    "readyz_code", "readyz_ms", "registration_pending_oldest_sec",
]


def ts(elapsed):
    return (T0 + timedelta(seconds=elapsed)).strftime("%Y-%m-%dT%H:%M:%SZ")


def cline(elapsed, body):
    return f"[{ts(elapsed)}] {body}"


def smoke_meta(**over):
    meta = {
        "peers": 12, "routes_per_peer": 20, "total_prefixes": 240,
        "expected_nonself": 220, "soak_seconds": 240,
        "sample_interval_sec": 30, "warmup_sec": 30,
        # 240 s x 64 nominal cycles/s x 0.5 (the runner's formula).
        "churn_cycle_floor": 7680,
    }
    meta.update(over)
    return meta


def receipt_line(elapsed, **over):
    fields = {
        "peers": 12, "prefixes": 240, "per_peer": 20, "expected": 220,
        "min_unique": 220, "max_unique": 220, "sessions_up": 12,
        "parse_errors": 0, "churn_cycles": 15000,
    }
    fields.update(over)
    joined = ",".join(f"{k}={v}" for k, v in fields.items())
    return cline(elapsed, f"rr_terminal_receipt,{joined}")


def smoke_cycles(receipt_over=None, with_receipt=True, terminal_at=245,
                 recovered_ms=2100):
    lines = []
    for minute in range(5):
        elapsed = minute * 60
        lines.append(cline(elapsed, (
            f"rr_hold elapsed_s={elapsed} churn_cycles={elapsed * 60} "
            "sessions_up=12 rss_mib=200"
        )))
    if terminal_at is not None:
        lines.append(cline(terminal_at, "rr_terminal refresh wall_us=123456"))
    if with_receipt:
        lines.append(receipt_line(250, **(receipt_over or {})))
    if recovered_ms is not None:
        lines.append(cline(252, f"terminal_readyz recovered_ms={recovered_ms}"))
    return lines


def smoke_rows():
    rows = []
    for i, elapsed in enumerate(range(0, 241, 30)):
        rows.append({
            "timestamp": ts(elapsed), "elapsed_sec": str(elapsed),
            "rss_mb": "200.0", "intern_size": "1000",
            "established": "12", "flaps_total": "0",
            "msgs_sent_total": str(1000 + i * 500),
            "max_prefix_exceeded_total": "0",
            "readyz_code": "200", "readyz_ms": "5.0",
            "registration_pending_oldest_sec": "0",
        })
    return rows


def long_meta():
    return smoke_meta(soak_seconds=86400, sample_interval_sec=3600,
                      warmup_sec=300, churn_cycle_floor=86400 * 32)


def long_cycles():
    lines = []
    for minute in range(0, 1441, 10):
        elapsed = minute * 60
        lines.append(cline(elapsed, (
            f"rr_hold elapsed_s={elapsed} churn_cycles={elapsed * 60} "
            "sessions_up=12 rss_mib=500"
        )))
    lines.append(cline(86450, "rr_terminal refresh wall_us=987654"))
    lines.append(receipt_line(86500, churn_cycles=86400 * 60))
    lines.append(cline(86505, "terminal_readyz recovered_ms=4800"))
    return lines


def long_rows(rss_of=None):
    rows = []
    for i, elapsed in enumerate(range(0, 86401, 3600)):
        rss = 500.0 if rss_of is None else rss_of(elapsed)
        rows.append({
            "timestamp": ts(elapsed), "elapsed_sec": str(elapsed),
            "rss_mb": f"{rss:.1f}", "intern_size": "1000",
            "established": "12", "flaps_total": "0",
            "msgs_sent_total": str(10_000 + i * 5000),
            "max_prefix_exceeded_total": "0",
            "readyz_code": "200", "readyz_ms": "5.0",
            "registration_pending_oldest_sec": "0",
        })
    return rows


def daemon_record(level="INFO", message="daemon ready", **fields):
    return (json.dumps({
        "timestamp": ts(120), "level": level, "target": "rustbgpd",
        "fields": {"message": message, **fields},
    }) + "\n").encode()


DAEMON_BANNER = (
    b"\n  rustbgpd 0.69.0 | AS 65000 | router-id 10.0.0.1\n"
    b"  |- 12 peers (12 iBGP)\n"
    b"  |- grpc: unix:///tmp/flagship/grpc.sock\n"
    b"  |- metrics: http://127.0.0.1:9179/metrics\n\n"
)
CLEAN_DAEMON = DAEMON_BANNER + daemon_record()


def run_analyzer(rows, cycles, meta, fields=FIELDS, daemon=CLEAN_DAEMON,
                 min_slope_seconds=0, meta_bytes=None, csv_text=None):
    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp)
        if csv_text is not None:
            (run_dir / "samples.csv").write_text(csv_text)
        else:
            with (run_dir / "samples.csv").open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=fields,
                                        extrasaction="ignore")
                writer.writeheader()
                writer.writerows(rows)
        (run_dir / "cycles.log").write_text("\n".join(cycles) + "\n")
        if meta_bytes is not None:
            (run_dir / "run.json").write_bytes(meta_bytes)
        else:
            (run_dir / "run.json").write_text(json.dumps(meta))
        if daemon is not None:
            (run_dir / "rustbgpd.log").write_bytes(daemon)
        command = ["python3", str(ANALYZER), str(run_dir)]
        if min_slope_seconds is not None:
            command += ["--min-slope-seconds", str(min_slope_seconds)]
        result = subprocess.run(
            command, text=True, capture_output=True, check=False,
        )
    payload = json.loads(result.stdout) if result.stdout else None
    return result, payload


class RrFlagshipAnalyzerContracts(unittest.TestCase):
    def test_daemon_evidence_fails_closed(self):
        bad_logs = {
            "missing": None, "empty": b"", "blank": b"\n",
            "banner_only": DAEMON_BANNER,
            "malformed": daemon_record() + b'{broken}\n',
            "truncated_json": daemon_record() + b'{"level":',
            "missing_newline": daemon_record().rstrip(b"\n"),
            "panic": daemon_record() + b"thread 'main' panicked at bug.rs:1\n",
            "invalid_utf8": daemon_record() + b"\xff\n",
            "wrong_shape": b'[]\n',
            "duplicate_level": daemon_record("ERROR").replace(
                b'"level": "ERROR"', b'"level": "ERROR", "level": "INFO"'),
            "non_json_nan": daemon_record(value=float("nan")),
            "non_json_infinity": daemon_record(value=float("inf")),
            "missing_fields": b'{"level":"INFO"}\n',
            "missing_banner": daemon_record(),
            "fake_banner_line": daemon_record() + b"  |- ERROR hidden failure\n",
            "banner_incomplete": DAEMON_BANNER.rstrip(b"\n") + b"\n",
            "repeated_banner": DAEMON_BANNER + daemon_record() + DAEMON_BANNER,
            "restarted": DAEMON_BANNER + daemon_record(message="starting rustbgpd") * 2,
            "emfile": daemon_record("ERROR", "listener accept failing; backing off",
                                    error="Too many open files (os error 24)"),
            "decode_error": daemon_record("ERROR", "decode error",
                                               peer="127.1.0.1"),
        }
        for name, raw in bad_logs.items():
            with self.subTest(name=name):
                result, payload = run_analyzer(smoke_rows(), smoke_cycles(),
                                               smoke_meta(), daemon=raw)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(payload["gates"]["daemon_log"]["pass"])
                self.assertEqual(payload["verdict"], "fail")

    def test_daemon_banner_and_warnings_are_reported_without_failure(self):
        raw = (daemon_record() + DAEMON_BANNER
               + daemon_record("WARN", "max prefix exceeded", peer="127.1.0.1")
               + daemon_record("WARN", "peer lagged, requesting resync") * 2)
        result, payload = run_analyzer(smoke_rows(), smoke_cycles(), smoke_meta(),
                                       daemon=raw)
        self.assertEqual(result.returncode, 0, result.stderr)
        gate = payload["gates"]["daemon_log"]
        self.assertTrue(gate["pass"])
        self.assertEqual(gate["value"]["records"], 4)
        self.assertEqual(gate["value"]["warnings_by_message"], {
            "max prefix exceeded": 1, "peer lagged, requesting resync": 2,
        })

    def test_short_smoke_fails_closed_on_unevaluated_slope_gates(self):
        result, payload = run_analyzer(smoke_rows(), smoke_cycles(),
                                       smoke_meta(), min_slope_seconds=None)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(payload["verdict"], "fail")
        self.assertTrue(payload["gates"]["terminal_delivery_exact"]["pass"])
        # Short windows must not silently green-light the slope gates:
        # they fail and carry the explicit not-evaluated annotation.
        self.assertFalse(payload["slope_window_evaluated"])
        for name in ("rss_late_slope_per_hour", "intern_late_slope_per_hour"):
            self.assertFalse(payload["gates"][name]["pass"])
            self.assertIn("not evaluated", payload["gates"][name]["note"])

    def test_live_windows_flaps_and_nonclient_delivery(self):
        meta = smoke_meta(peers=16, total_prefixes=320, expected_nonself=300, live_rounds=3)
        receipt = dict(peers=16, sessions_up=16, prefixes=320, expected=300,
                       min_unique=280, max_unique=300)
        rows = smoke_rows()
        for row in rows:
            age = int(row["elapsed_sec"])
            row["established"] = "15" if age in (30, 60, 210) else "16"
            row["flaps_total"] = "14" if age >= 210 else "8" if age >= 60 else "5"

        # Log collection lags the events. Use the engine clock, not the log stamp.
        live = []
        for peer, down, up in ((2, 56, 57), (3, 58, 59), (7, 60, 180)):
            for state, age in (("down", down), ("up", up)):
                wall = (int(T0.timestamp()) + age) * 1_000_000
                live.append(cline(220, f"live_{state} round=1 peer={peer} wall_us={wall}"))
        live.append(cline(220, "live_round round=1 peers=16 replay=full "
                               "slow_bytes=42 stopped_bytes=1 queued_bytes=0 wait_us=0 settle_us=9"))
        for n, kind in ((2, "partial"), (3, "empty")):
            for peer in (2, 3, 7):
                for state in ("down", "up"):
                    wall = (int(T0.timestamp()) + 180 + n) * 1_000_000
                    live.append(cline(220, f"live_{state} round={n} peer={peer} wall_us={wall}"))
            live.append(cline(220, f"live_round round={n} peers=16 replay={kind} "
                                   "slow_bytes=400 stopped_bytes=600 queued_bytes=0 "
                                   "wait_us=10000 settle_us=9"))
        cycles = live + smoke_cycles(receipt)
        result, payload = run_analyzer(rows, cycles, meta)
        self.assertEqual(result.returncode, 0, (result.stderr, payload))
        for index, field, value, gate in (
            (2, "established", "14", "session_floor"),
            (-1, "established", "15", "session_floor"),
            (-1, "flaps_total", "15", "flap_budget"),
        ):
            with self.subTest(index=index, field=field):
                broken = rows.copy()
                broken[index] = {**rows[index], field: value}
                result, payload = run_analyzer(broken, cycles, meta)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(payload["gates"][gate]["pass"])
        for minimum in (279, 300):
            bad = live + smoke_cycles({**receipt, "min_unique": minimum})
            _, payload = run_analyzer(rows, bad, meta)
            self.assertFalse(payload["gates"]["terminal_delivery_exact"]["pass"])
        for bad in (smoke_cycles(receipt), cycles[:5] + [cycles[5][:-1] + "1"] + cycles[6:]):
            result, payload = run_analyzer(rows, bad, meta)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertFalse(payload["gates"]["live_rounds"]["pass"])

    def test_any_post_warmup_session_dip_fails(self):
        rows = smoke_rows()
        rows[-2]["established"] = "11"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["session_floor"]["pass"])

    def test_counter_reset_cannot_hide_a_flap(self):
        rows = smoke_rows()
        rows[3]["flaps_total"] = "1"
        _, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertFalse(payload["gates"]["flap_budget"]["pass"])

    def test_nonzero_flap_delta_fails(self):
        rows = smoke_rows()
        rows[-1]["flaps_total"] = "1"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["flap_budget"]["pass"])

    def test_short_terminal_delivery_fails(self):
        cycles = smoke_cycles(receipt_over={"min_unique": 219})
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["terminal_delivery_exact"]
        self.assertFalse(gate["pass"])
        self.assertIn("min_unique=219 expected 220", gate["value"]["defects"])

    def test_missing_terminal_receipt_fails(self):
        cycles = smoke_cycles(with_receipt=False)
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["terminal_delivery_exact"]
        self.assertFalse(gate["pass"])
        self.assertIn("missing rr_terminal_receipt", gate["value"]["defects"])
        # Churn evidence falls back to the last hold line (the receipt
        # gate alone fails the run).
        self.assertEqual(payload["final_churn_cycles"], 240 * 60)

    def test_terminal_parse_errors_fail(self):
        cycles = smoke_cycles(receipt_over={"parse_errors": 3})
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["terminal_delivery_exact"]["pass"])

    def test_churn_below_floor_fails(self):
        cycles = smoke_cycles(receipt_over={"churn_cycles": 100})
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["churn_cycle_floor"]["pass"])

    def test_spurious_max_prefix_latch_fails(self):
        rows = smoke_rows()
        rows[4]["max_prefix_exceeded_total"] = "1"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["max_prefix_flat"]["pass"])

    def test_msgs_sent_regression_fails_as_restart_detection(self):
        rows = smoke_rows()
        rows[5]["msgs_sent_total"] = "1"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["msgs_sent_monotone"]["pass"])

    def test_msgs_sent_flat_interval_fails_with_exact_first_interval(self):
        rows = smoke_rows()
        rows[5]["msgs_sent_total"] = rows[4]["msgs_sent_total"]
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertTrue(payload["gates"]["terminal_delivery_exact"]["pass"])
        gate = payload["gates"]["msgs_sent_monotone"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["breaks"], 0)
        self.assertEqual(gate["value"]["flats"], 1)
        self.assertEqual(gate["value"]["first_flat"], {
            "from_timestamp": ts(120),
            "to_timestamp": ts(150),
            "value": 3000,
        })

    def test_hold_window_readyz_503_fails(self):
        # Strictness where the operational claim lives: any non-200 (or
        # >250ms) sample before the terminal-refresh marker fails.
        rows = smoke_rows()
        rows[4]["readyz_code"] = "503"
        rows[4]["readyz_ms"] = "208.0"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["readyz"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["hold_bad_samples"], 1)

    def test_reversed_timestamp_cannot_move_a_miss_into_terminal_refresh(self):
        rows = smoke_rows()
        rows[4].update(timestamp=ts(246), readyz_code="503")
        result, _ = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 2)
        self.assertIn("timestamp", result.stderr)

    def test_hold_window_slow_200_fails(self):
        rows = smoke_rows()
        rows[4]["readyz_ms"] = "300.0"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["readyz"]["pass"])

    def test_terminal_window_503_passes(self):
        # The refresh avalanche may saturate the core actors; a
        # fail-closed 503 inside the terminal-refresh window is the
        # documented busy signal, not a gate failure.
        rows = smoke_rows()
        rows[-1]["readyz_code"] = "503"
        rows[-1]["readyz_ms"] = "208.0"
        cycles = smoke_cycles(terminal_at=235)
        result, payload = run_analyzer(rows, cycles, smoke_meta())
        self.assertEqual(result.returncode, 0, result.stderr)
        gate = payload["gates"]["readyz"]
        self.assertTrue(gate["pass"])
        self.assertEqual(gate["value"]["terminal_window_samples"], 1)

    def test_terminal_window_no_response_fails(self):
        # A timeout/refusal (curl records code 000) is not fail-closed
        # busyness — the endpoint must respond even mid-avalanche.
        rows = smoke_rows()
        rows[-1]["readyz_code"] = "000"
        rows[-1]["readyz_ms"] = "5000.0"
        cycles = smoke_cycles(terminal_at=235)
        result, payload = run_analyzer(rows, cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["readyz"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["terminal_no_response"], 1)

    def test_missing_recovery_line_fails(self):
        cycles = smoke_cycles(recovered_ms=None)
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["readyz"]
        self.assertFalse(gate["pass"])
        self.assertIsNone(gate["value"]["recovered_ms"])

    def test_recovery_over_60s_fails(self):
        cycles = smoke_cycles(recovered_ms=61000)
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["readyz"]["pass"])

    def test_readyz_observation_gap_and_missing_edges_fail(self):
        rows = smoke_rows()
        gap = rows[:3] + rows[5:]  # 60 s -> 150 s gap (>= 2 intervals)
        result, payload = run_analyzer(gap, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["readyz"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["observation_gap_count"], 1)
        for bad in (rows[:6], rows[2:]):  # trailing and leading coverage loss
            with self.subTest(rows=len(bad)):
                result, payload = run_analyzer(bad, smoke_cycles(), smoke_meta())
                self.assertEqual(result.returncode, 1)
                self.assertFalse(payload["gates"]["readyz"]["pass"])
                self.assertGreaterEqual(
                    payload["gates"]["readyz"]["value"]["observation_gap_count"], 1)

    def test_tail_gap_before_terminal_receipt_fails(self):
        cycles = [receipt_line(310) if "rr_terminal_receipt" in line else line
                  for line in smoke_cycles()]
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["readyz"]
        self.assertFalse(gate["pass"])
        self.assertGreaterEqual(gate["value"]["observation_gap_count"], 1)

    def test_old_receipt_cannot_cover_the_terminal_tail(self):
        receipt = receipt_line(340, wall_us=int((T0.timestamp() - 86400) * 1_000_000))
        cycles = [receipt if "rr_terminal_receipt" in line else line for line in smoke_cycles()]
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["readyz"]["pass"])

    def test_slow_scrape_receipt_uses_its_own_time_for_tail_gap(self):
        wall_us = int((T0.timestamp() + 250) * 1_000_000)
        receipt = receipt_line(400, wall_us=wall_us)
        cycles = [receipt if "rr_terminal_receipt" in line else line
                  for line in smoke_cycles()]
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(payload["gates"]["readyz"]["pass"])

    def test_sample_scrape_failure_record_fails(self):
        cycles = smoke_cycles() + [cline(230, "sample scrape failed (consecutive=1)")]
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["readyz"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["sample_scrape_failures"], 1)

    def test_rss_over_ceiling_fails(self):
        rows = smoke_rows()
        rows[4]["rss_mb"] = "1500.0"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["rss_peak_mb"]["pass"])

    def test_abort_record_fails(self):
        cycles = smoke_cycles() + [cline(230, "ABORT: daemon died mid-soak")]
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["no_abort"]["pass"])

    def test_registration_wait_max_is_recorded_and_passes_at_the_bound(self):
        rows = smoke_rows()
        rows[2]["registration_pending_oldest_sec"] = "12"
        rows[4]["registration_pending_oldest_sec"] = "300"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 0, result.stderr)
        gate = payload["gates"]["outbound_registration_wait"]
        self.assertTrue(gate["pass"])
        self.assertEqual(gate["limit"], 300)
        self.assertEqual(gate["value"]["max_seconds"], 300)
        self.assertEqual(gate["value"]["at_elapsed_sec"], 120.0)
        self.assertEqual(payload["max_registration_wait_sec"], 300)

    def test_registration_wait_above_the_bound_fails(self):
        # Seeded: a lost registration keeps ageing across samples.
        rows = smoke_rows()
        for index, wait in ((6, "240"), (7, "270"), (8, "301")):
            rows[index]["registration_pending_oldest_sec"] = wait
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertEqual(payload["verdict"], "fail")
        gate = payload["gates"]["outbound_registration_wait"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["max_seconds"], 301)
        self.assertEqual(gate["value"]["samples_over_limit"], 1)

    def test_registration_wait_missing_or_invalid_is_input_error(self):
        fields = [f for f in FIELDS if f != "registration_pending_oldest_sec"]
        result, _ = run_analyzer(smoke_rows(), smoke_cycles(), smoke_meta(),
                                 fields=fields)
        self.assertEqual(result.returncode, 2)
        self.assertIn("registration_pending_oldest_sec", result.stderr)
        for value in ("nan", "-1", "1.5", ""):
            rows = smoke_rows()
            rows[3]["registration_pending_oldest_sec"] = value
            result, _ = run_analyzer(rows, smoke_cycles(), smoke_meta())
            self.assertEqual(result.returncode, 2, value)

    def test_missing_column_is_input_error(self):
        fields = [f for f in FIELDS if f != "max_prefix_exceeded_total"]
        result, _ = run_analyzer(smoke_rows(), smoke_cycles(), smoke_meta(),
                                 fields=fields)
        self.assertEqual(result.returncode, 2)
        self.assertIn("max_prefix_exceeded_total", result.stderr)

    def test_malformed_metadata_and_duplicate_columns_are_input_errors(self):
        for raw in (b"{broken", b'{"peers": 1, "peers": 2}',
                    b'{"peers": NaN}'):
            with self.subTest(raw=raw):
                result, _ = run_analyzer(smoke_rows(), smoke_cycles(),
                                         smoke_meta(), meta_bytes=raw)
                self.assertEqual(result.returncode, 2, result.stderr)
        result, _ = run_analyzer(smoke_rows(), smoke_cycles(),
                                 smoke_meta(sample_interval_sec=0))
        self.assertEqual(result.returncode, 2, result.stderr)
        rows = smoke_rows()
        rows[3]["elapsed_sec"] = rows[2]["elapsed_sec"]
        result, _ = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 2, result.stderr)
        for column in ("elapsed_sec", "readyz_ms"):
            rows = smoke_rows()
            rows[2][column] = "-1"
            result, _ = run_analyzer(rows, smoke_cycles(), smoke_meta())
            self.assertEqual(result.returncode, 2, column)
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=[*FIELDS, "rss_mb"],
                                extrasaction="ignore")
        writer.writeheader()
        writer.writerows(smoke_rows())
        result, _ = run_analyzer(smoke_rows(), smoke_cycles(), smoke_meta(),
                                 csv_text=buffer.getvalue())
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("duplicate samples.csv column", result.stderr)

    def test_long_window_evaluates_slopes_and_passes_when_flat(self):
        result, payload = run_analyzer(long_rows(), long_cycles(), long_meta(),
                                       min_slope_seconds=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(payload["slope_window_evaluated"])
        self.assertTrue(payload["gates"]["rss_late_slope_per_hour"]["pass"])
        self.assertTrue(payload["gates"]["intern_late_slope_per_hour"]["pass"])

    def test_long_window_late_leak_fails_slope_gate(self):
        def leaking(elapsed):
            return 500.0 + max(0, elapsed - 64800) / 3600 * 20.0

        result, payload = run_analyzer(long_rows(rss_of=leaking),
                                       long_cycles(), long_meta(),
                                       min_slope_seconds=None)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["rss_late_slope_per_hour"]["pass"])

    def test_nonfinite_and_single_point_slope_windows_fail(self):
        spec = importlib.util.spec_from_file_location("rr_soak_analyzer", ANALYZER)
        analyzer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(analyzer)
        rows = smoke_rows()
        for row in rows:
            if float(row["elapsed_sec"]) >= 90:
                row["elapsed_sec"] = "100"
        result = analyzer.analyze(rows, analyzer.parse_cycles(smoke_cycles()),
                                  smoke_meta(), 0)
        self.assertFalse(result["slope_window_evaluated"])
        self.assertFalse(result["gates"]["rss_late_slope_per_hour"]["pass"])
        self.assertFalse(result["gates"]["intern_late_slope_per_hour"]["pass"])
        self.assertIn("not finite", result["gates"]["rss_late_slope_per_hour"]["note"])
        single = smoke_rows()[:4]  # late window has only the 90 s point
        result = analyzer.analyze(single, analyzer.parse_cycles(smoke_cycles()),
                                  smoke_meta(), 0)
        self.assertFalse(result["slope_window_evaluated"])
        self.assertFalse(result["gates"]["rss_late_slope_per_hour"]["pass"])


if __name__ == "__main__":
    unittest.main()
