#!/usr/bin/env python3
"""Load-bearing gate contracts for the route-server flagship soak analyzer."""

import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import management_plane_load as load  # noqa: E402
import rs_flowspec_cycle as flowspec  # noqa: E402

ANALYZER = HERE / "analyze-soak-rs-flagship.py"
ANALYZER_SPEC = importlib.util.spec_from_file_location("rs_soak_analyzer", ANALYZER)
if ANALYZER_SPEC is None or ANALYZER_SPEC.loader is None:
    raise RuntimeError(f"could not load soak analyzer from {ANALYZER}")
analyzer = importlib.util.module_from_spec(ANALYZER_SPEC)
ANALYZER_SPEC.loader.exec_module(analyzer)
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
        "peers": 12, "routes_per_peer": 50, "total_prefixes": 600,
        "soak_seconds": 240, "sample_interval_sec": 30, "warmup_sec": 30,
        "planned_reloads": 4, "planned_trips": 2, "trip_every": 2,
        "max_prefixes": 100, "trip_restart_seconds": 20,
        "management_load_file": "management-plane-load.jsonl",
        "management_metrics_interval_sec": 30,
        "management_cli_interval_sec": 60,
        "management_doctor_interval_sec": 120,
        "management_timeout_sec": 5,
        "management_route_prefix": "20.0.50.0/24",
    }
    meta.update(over)
    meta.setdefault("measured_start_monotonic", 1000.1)
    meta.setdefault(
        "measured_end_monotonic",
        meta["measured_start_monotonic"] + meta["soak_seconds"],
    )
    meta.setdefault("engine_finish_release_monotonic", meta["measured_end_monotonic"] + 0.2)
    return meta


def trip_block(n, start, restart_sec=20, exceeded=None, holddown=None):
    """Full evidence chain for one trip starting at `start` elapsed sec."""
    exceeded = n if exceeded is None else exceeded
    holddown = restart_sec if holddown is None else holddown
    down = start + 1
    up = down + holddown
    return [
        cline(start, f"trip {n} announce_over"),
        cline(down, f"trip {n} torn_down"),
        cline(down + 1, f"trip {n} exceeded_total={exceeded}"),
        cline(down + 2, f"trip {n} countdown_ms={restart_sec * 1000 - 1000} "
                        "action=restart"),
        cline(up, f"trip {n} reestablished"),
        cline(up + 1, f"trip {n} reannounced"),
        cline(up + 4, f"trip {n} complete usage=50 limit=100 headroom=50"),
    ]


def smoke_cycles(reload4=(200, 205), *, neighbor_churn=False):
    """`reload4` is the (issued, complete) elapsed pair for the last reload;
    the smoke fixture's monotonic clock equals its wall-clock elapsed, so a
    pair around a management slot puts that slot inside the reload window."""
    lines = []
    for r, (at, done) in ((1, (40, 45)), (2, (55, 60)), (3, (130, 135)),
                          (4, reload4)):
        lines.append(cline(at, f"reload {r} issued"))
        lines.append(cline(done, f"reload {r} complete"))
        if neighbor_churn:
            for phase in ("flowspec created", "flowspec selected", "flowspec deleted",
                          "flowspec empty", "admitted", "retained", "restarting",
                          "rejoined", "removed"):
                lines.append(cline(done, f"churn {r} {phase}"))
    lines += trip_block(1, 60)
    lines += trip_block(2, 150)
    return lines


def live_cycles():
    lines = []
    for n, (start, replay) in enumerate(((45, "full"), (90, "partial"),
                                         (135, "empty"), (210, "full")), 1):
        wall = (int(T0.timestamp()) + start) * 1_000_000
        for peer in (2, 3, 7):
            for state in ("down", "up"):
                lines.append(cline(start + 6, f"live_{state} round={n} peer={peer} wall_us={wall}"))
                wall += 1_000_000
        lines.append(cline(start + 6, f"live_round round={n} peers=16 replay={replay} "
                                      "slow_bytes=1 stopped_bytes=2 queued_bytes=0 "
                                      "wait_us=1000000 settle_us=5000000"))
    return lines


def smoke_rows():
    rows = []
    for i, elapsed in enumerate(range(0, 241, 30)):
        # Trip 1 window covers elapsed 60; trip 2 covers 150: the dip at 60
        # is the designated member's declared teardown.
        established = 11 if elapsed == 60 else 12
        flaps = 0 if elapsed < 60 else (1 if elapsed < 150 else 2)
        exceeded = 0 if elapsed < 60 else (1 if elapsed < 150 else 2)
        rows.append({
            "timestamp": ts(elapsed), "elapsed_sec": str(elapsed),
            "rss_mb": "100.0", "intern_size": "1000",
            "established": str(established), "flaps_total": str(flaps),
            "msgs_sent_total": str(1000 + i * 500),
            "max_prefix_exceeded_total": str(exceeded),
            "readyz_code": "200", "readyz_ms": "5.0",
            "registration_pending_oldest_sec": "0",
        })
    return rows


def long_meta():
    return smoke_meta(soak_seconds=86400, sample_interval_sec=3600,
                      warmup_sec=300, planned_reloads=48, planned_trips=6,
                      trip_every=8, management_metrics_interval_sec=3600,
                      management_cli_interval_sec=7200,
                      management_doctor_interval_sec=14400,
                      measured_end_monotonic=87400.1)


def long_cycles():
    lines = []
    for r in range(1, 49):
        at = r * 1700
        lines.append(cline(at, f"reload {r} issued"))
        lines.append(cline(at + 10, f"reload {r} complete"))
    for n in range(1, 7):
        lines += trip_block(n, n * 14000 + 100)
    return lines


def long_rows(rss_of=None):
    rows = []
    for i, elapsed in enumerate(range(0, 86401, 3600)):
        rss = 1000.0 if rss_of is None else rss_of(elapsed)
        trips_done = min(6, max(0, (elapsed - 100) // 14000))
        rows.append({
            "timestamp": ts(elapsed), "elapsed_sec": str(elapsed),
            "rss_mb": f"{rss:.1f}", "intern_size": "1000",
            "established": "12", "flaps_total": str(trips_done),
            "msgs_sent_total": str(10_000 + i * 5000),
            "max_prefix_exceeded_total": str(trips_done),
            "readyz_code": "200", "readyz_ms": "5.0",
            "registration_pending_oldest_sec": "0",
        })
    return rows


def management_jsonl(meta, *, missing_operation=None, early=False,
                     missed=False, failure=None, terminal=True,
                     truncated=False, cadence_gap=False, skipped=(),
                     unix_anchor=True, phase_offsets=None, shift_schedules=True):
    """`skipped` lists metrics slot indices whose records are omitted and
    counted as missed, the shape the driver leaves after a slow probe.
    `phase_offsets` is recorded in the start record and, unless
    `shift_schedules` is false, delays each operation's first schedule."""
    operations = ("metrics", "neighbor", "policy_stats", "rib_prefix", "doctor")
    start = meta["measured_start_monotonic"] - 0.1
    end = (meta["measured_end_monotonic"] - 1.0 if early
           else meta["measured_end_monotonic"] + 0.1)
    intervals = {
        "metrics": meta["management_metrics_interval_sec"],
        "neighbor": meta["management_cli_interval_sec"],
        "policy_stats": meta["management_cli_interval_sec"],
        "rib_prefix": meta["management_cli_interval_sec"],
        "doctor": meta["management_doctor_interval_sec"],
    }
    records = [{
        "record": "start", "started_monotonic": start,
        "operations": list(operations), "interval_seconds": intervals,
        "timeout_seconds": meta["management_timeout_sec"],
        "peer_count": meta["peers"],
        "route_prefix": meta["management_route_prefix"],
        **({"phase_offset_seconds": phase_offsets} if phase_offsets else {}),
    }]
    completed = {}
    scheduled = {}
    missed_counts = {operation: 0 for operation in operations}
    digest = hashlib.sha256(b"{}").hexdigest()
    for operation in operations:
        interval = intervals[operation]
        offset = (phase_offsets or {}).get(operation, 0.0) if shift_schedules else 0.0
        count = max(1, int(max(0.0, end - start - offset - 0.1) // interval) + 1)
        if operation == missing_operation:
            count = 0
        completed[operation] = count
        scheduled[operation] = count
        for index in range(count):
            due = start + offset + index * interval
            if operation == "metrics" and index in skipped:
                completed[operation] -= 1
                missed_counts[operation] += 1
                continue
            if cadence_gap and operation == "metrics" and index == 1:
                due += interval / 2
            result = failure if failure and operation == failure[0] else "ok"
            if isinstance(result, tuple):
                result = result[1]
            records.append({
                "record": "operation",
                "scheduled_monotonic": due,
                "started_monotonic": due + 0.001,
                "completed_monotonic": due + 0.002,
                "operation": operation,
                "duration_ms": 1.0,
                "exit": 200 if operation == "metrics" else 0,
                "result": result,
                "bytes": 2,
                "sha256": digest,
            })
    if missed:
        missed_count = int(missed)
        scheduled["metrics"] += missed_count
        missed_counts["metrics"] = missed_count
    if terminal:
        records.append({
            "record": "summary", "started_monotonic": start,
            "stop_requested_monotonic": end - 0.05,
            "completed_monotonic": end, "operation": "summary",
            **({"completed_unix": T0.timestamp() + end} if unix_anchor else {}),
            "duration_ms": (end - start) * 1000, "exit": 0,
            "result": "clean_sigterm", "bytes": 0,
            "sha256": hashlib.sha256(b"").hexdigest(),
            "signal": "SIGTERM", "scheduled": scheduled,
            "completed": completed, "missed": missed_counts,
            "interval_seconds": intervals,
            "timeout_seconds": meta["management_timeout_sec"],
            "peer_count": meta["peers"],
            "route_prefix": meta["management_route_prefix"],
        })
    if meta.get("neighbor_churn"):
        records[0]["neighbor_churn"] = True
        if terminal:
            records[-1]["neighbor_churn"] = True
    raw = b"".join(
        (json.dumps(record, separators=(",", ":")) + "\n").encode()
        for record in records
    )
    return raw + (b'{"record":' if truncated else b"")


def daemon_record(level="INFO", message="daemon ready", *, elapsed=70, **fields):
    return (json.dumps({
        "timestamp": ts(elapsed), "level": level, "target": "rustbgpd",
        "fields": {"message": message, **fields},
    }) + "\n").encode()


FINAL_SHUTDOWN = daemon_record(message="BGP NOTIFICATION", elapsed=200000,
                               direction="received", code=6, subcode=2)
DAEMON_BANNER = (
    b"\n  rustbgpd 0.69.0 | AS 65000 | router-id 10.0.0.1\n"
    b"  |- 12 peers (12 eBGP)\n"
    b"  |- 2 named policies\n"
    b"  |- grpc: unix:///tmp/flagship/grpc.sock\n"
    b"  |- metrics: http://127.0.0.1:9179/metrics\n\n"
)
CLEAN_DAEMON = DAEMON_BANNER + daemon_record() + FINAL_SHUTDOWN


def run_analyzer(rows, cycles, meta, fields=FIELDS, management=None, daemon=CLEAN_DAEMON,
                 shutdown_elapsed=None, files=None, min_slope_seconds=0,
                 meta_bytes=None, csv_text=None):
    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp)
        for name, content in (files or {}).items():
            (run_dir / name).write_bytes(content)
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
        evidence = management_jsonl(meta) if management is None else management
        (run_dir / "management-plane-load.jsonl").write_bytes(evidence)
        if daemon is not None:
            if shutdown_elapsed is not None:
                daemon += daemon_record(message="BGP NOTIFICATION", elapsed=shutdown_elapsed,
                                        direction="received", code=6, subcode=2)
            (run_dir / "rustbgpd.log").write_bytes(daemon)
        command = ["python3", str(ANALYZER), str(run_dir)]
        if min_slope_seconds is not None:
            command += ["--min-slope-seconds", str(min_slope_seconds)]
        result = subprocess.run(
            command, text=True, capture_output=True, check=False,
        )
    payload = json.loads(result.stdout) if result.stdout else None
    return result, payload


class RsFlagshipAnalyzerContracts(unittest.TestCase):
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
            "emfile": daemon_record("ERROR", "listener accept failing; backing off",
                                    error="Too many open files (os error 24)"),
            # The RS fixture includes deliberate trips. Those cannot exempt errors.
            "trip_decode_error": daemon_record("ERROR", "decode error",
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
               + daemon_record("WARN", "peer lagged, requesting resync") * 2
               + FINAL_SHUTDOWN)
        result, payload = run_analyzer(smoke_rows(), smoke_cycles(), smoke_meta(),
                                       daemon=raw)
        self.assertEqual(result.returncode, 0, result.stderr)
        gate = payload["gates"]["daemon_log"]
        self.assertTrue(gate["pass"])
        self.assertEqual(gate["value"]["records"], 5)
        self.assertEqual(gate["value"]["warnings_by_message"], {
            "max prefix exceeded": 1, "peer lagged, requesting resync": 2,
        })

    def test_management_prefix_matches_reloadstall_mapping(self):
        cases = {
            50: "20.0.50.0/24",
            255: "20.0.255.0/24",
            256: "20.1.0.0/24",
            400: "20.1.144.0/24",
            65535: "20.255.255.0/24",
            65536: "21.0.0.0/24",
            15466495: "255.255.255.0/24",
        }
        for routes_per_peer, prefix in cases.items():
            with self.subTest(routes_per_peer=routes_per_peer):
                self.assertEqual(
                    analyzer.expected_management_route_prefix(routes_per_peer),
                    prefix,
                )

    def test_management_prefix_rejects_invalid_route_counts(self):
        for routes_per_peer in (True, 0, -1, 1.0, "400", 15466496):
            with self.subTest(routes_per_peer=routes_per_peer):
                self.assertIsNone(
                    analyzer.expected_management_route_prefix(routes_per_peer)
                )

    def test_short_smoke_fails_closed_on_unevaluated_slope_gates(self):
        result, payload = run_analyzer(smoke_rows(), smoke_cycles(),
                                       smoke_meta(), min_slope_seconds=None)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(payload["verdict"], "fail")
        # The in-window session dip is the declared trip teardown, not a
        # floor violation.
        self.assertTrue(payload["gates"]["session_floor"]["pass"])
        # Short windows must not silently green-light the slope gates:
        # they fail and carry the explicit not-evaluated annotation.
        self.assertFalse(payload["slope_window_evaluated"])
        for name in ("rss_late_slope_per_hour", "intern_late_slope_per_hour"):
            self.assertFalse(payload["gates"][name]["pass"])
            self.assertIn("not evaluated", payload["gates"][name]["note"])

    def test_live_flaps_add_to_trips_without_relaxing_other_gates(self):
        meta = smoke_meta(peers=16, total_prefixes=800, live_rounds=4, neighbor_churn=True)
        # A current run's trips carry the engine's own times.
        cycles = [re.sub(r"( trip \d (?:announce_over|torn_down|reestablished|reannounced))$",
                         lambda m, line=line: f"{m[1]} wall_us={int(analyzer.parse_ts(line[1:21]) * 1_000_000)}",
                         line) for line in smoke_cycles(neighbor_churn=True)] + live_cycles()
        rows = smoke_rows()
        for row in rows:
            age = int(row["elapsed_sec"])
            row["established"] = "15" if age in (60, 210) else "16"
            losses = sum(age >= start + offset for start in (45, 90, 135, 210)
                         for offset in (0, 2, 4))
            row["flaps_total"] = str(int(row["flaps_total"]) + losses)
        result, payload = run_analyzer(rows, cycles, meta)
        self.assertEqual(result.returncode, 0, (result.stderr, payload))
        self.assertEqual(payload["gates"]["flap_budget"]["limit"], 14)
        for delta in (13, 15):
            rows[-1]["flaps_total"] = str(delta)
            _, payload = run_analyzer(rows, cycles, meta)
            self.assert_only_failure(payload, "flap_budget")

    def test_live_evidence_must_match_the_ordered_plan(self):
        rows = smoke_rows()
        for row in rows:
            row["established"] = "16"
        rows[-1]["flaps_total"] = "14"
        live = live_cycles()

        def check(lines, **over):
            meta = smoke_meta(peers=16, **over)
            cycles = analyzer.parse_cycles(smoke_cycles() + lines)
            result = analyzer.analyze(rows, cycles, meta, 3600)
            self.assertEqual(result["verdict"], "fail")
            self.assertFalse(result["gates"]["live_rounds"]["pass"])

        check(live)
        for rounds in (0, -1, None, True, "4", 3, 5):
            with self.subTest(rounds=rounds):
                check(live, live_rounds=rounds)
        for lines in ([], live[:-1], live[1:], live + live[-1:], live[:2] + live[:2] + live[4:],
                      [live[1], live[0], *live[2:]]):
            check(lines, live_rounds=4)
        # The recoveries of another run: a day early or a day late.
        for shift in (-86_400, 86_400):
            shifted = [re.sub("(?<= wall_us=)[0-9]+", lambda m, shift=shift: str(int(m[0]) + shift * 1_000_000), line)
                       for line in live]
            check(shifted, live_rounds=4)
        for i, old, new in (
            (0, "wall_us=", "wall_us=-"), (1, "peer=2", "peer=3"),
            (0, "wall_us=", "wall_us=" + "9" * 400),
            (2, live[2].split("=")[-1], live[0].split("=")[-1]),
            (4, "round=1", "round=2"), (6, "peers=16", "peers=15"),
            (13, "partial", "full"), (20, "empty", "partial"), (27, "full", "empty"),
            (6, "slow_bytes=1", "slow_bytes=0"), (6, "stopped_bytes=2", "stopped_bytes=0"),
            (6, "settle_us=5000000", "settle_us=5000001"), (6, " settle_us=5000000", ""),
            (6, "wait_us=1000000", "wait_us=1000001"), (6, "wait_us=1000000", "wait_us="),
            (6, "wait_us=", "wait_ms="), (6, "wait_us=", "wait_us=0 wait_us="),
        ):
            with self.subTest(i=i, new=new):
                broken = live.copy()
                broken[i] = broken[i].replace(old, new)
                check(broken, live_rounds=4)
        # At scale a stopped reader must also fill the daemon's writer.
        check(live, live_rounds=4, total_prefixes=400_000)

    def test_each_reload_requires_one_complete_churn_cycle_in_order(self):
        meta = smoke_meta(neighbor_churn=True)
        lines = smoke_cycles(neighbor_churn=True)
        result, payload = run_analyzer(smoke_rows(), lines, meta)
        self.assertEqual(result.returncode, 0, (result.stderr, payload))
        self.assertTrue(payload["gates"]["neighbor_churn"]["pass"])
        for phase in ("flowspec empty", "restarting", "rejoined", "removed"):
            i = next(i for i, line in enumerate(lines) if line.endswith(f"churn 2 {phase}"))
            for change, replacement in (
                ("missing", []), ("duplicate", [lines[i], lines[i]]),
                ("wrong round", [lines[i].replace("churn 2 ", "churn 3 ")]),
            ):
                with self.subTest(phase=phase, change=change):
                    broken = lines[:i] + replacement + lines[i + 1:]
                    result, payload = run_analyzer(smoke_rows(), broken, meta)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assert_only_failure(payload, "neighbor_churn")
        late = lines.copy()
        # All steps present in the same order, but after the next reload started.
        issued = late.pop(late.index(cline(55, "reload 2 issued")))
        late.insert(late.index(cline(45, "churn 1 removed")), issued)
        for broken in (smoke_cycles(), late):
            result, payload = run_analyzer(smoke_rows(), broken, meta)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assert_only_failure(payload, "neighbor_churn")

    def test_churn_does_not_waive_static_flaps_or_roster_checks(self):
        meta = smoke_meta(neighbor_churn=True)
        cycles = smoke_cycles(neighbor_churn=True)
        rows = smoke_rows()
        rows[-1]["flaps_total"] = "3"
        _, payload = run_analyzer(rows, cycles, meta)
        self.assert_only_failure(payload, "flap_budget")
        result, _ = run_analyzer(smoke_rows(), cycles, meta, management=management_jsonl(smoke_meta()))
        self.assertEqual(result.returncode, 1)

    def test_controller_rejects_surviving_local_or_selected_rule(self):
        row = {"selected": True, "pending": False, "route": {
            "peer_address": "0.0.0.0", "afi_safi": "ipv4_flowspec",
            "actions": ["drop"], "components": ["dest=203.0.113.7/32"],
        }}
        for local, selected in (([row], []), ([], [row["route"]]), ([], [])):
            responses = [{"ok": True, "outcome": "created"}, [row],
                         {"ok": True, "outcome": "deleted"}, local, selected]
            with self.subTest(local=local, selected=selected), mock.patch(
                "subprocess.check_output", side_effect=map(json.dumps, responses)
            ), mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                if local or selected:
                    with self.assertRaisesRegex(ValueError, "rules after deletion"):
                        flowspec.cycle("rbgp", "unix:///test.sock")
                    self.assertNotIn("empty", out.getvalue())
                else:
                    flowspec.cycle("rbgp", "unix:///test.sock")
                    self.assertEqual(out.getvalue().splitlines(),
                                     ["created", "selected", "deleted", "empty"])

    def test_session_dip_outside_trip_window_fails(self):
        rows = smoke_rows()
        rows[-1]["established"] = "11"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["session_floor"]["pass"])

    def test_two_members_down_inside_trip_window_fails(self):
        rows = smoke_rows()
        rows[2]["established"] = "10"  # elapsed 60, inside trip 1's window
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["session_floor"]["pass"])

    def test_countdown_must_be_observed_during_its_trip(self):
        for age, valid in ((59, False), (60, True), (81, True), (200, False)):
            with self.subTest(age=age):
                cycles = [line.replace(ts(63), ts(age)) if "trip 1 countdown_ms" in line else line
                          for line in smoke_cycles()]
                _, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
                self.assertEqual(payload["gates"]["trip_accounting"]["pass"], valid)

    def test_missing_countdown_evidence_fails(self):
        cycles = [l for l in smoke_cycles() if "trip 2 countdown_ms" not in l]
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["trip_accounting"]
        self.assertFalse(gate["pass"])
        self.assertIn("2", gate["value"]["defects"])

    def test_incomplete_reload_accounting_fails(self):
        cycles = [l for l in smoke_cycles() if "reload 4 complete" not in l]
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["reload_accounting"]["pass"])

    def test_single_missing_reload_pair_fails_long_window(self):
        cycles = [l for l in long_cycles()
                  if "reload 4 issued" not in l and "reload 4 complete" not in l]
        result, payload = run_analyzer(long_rows(), cycles, long_meta(),
                                       min_slope_seconds=None)
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["reload_accounting"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["complete"], 47)

    def test_duplicate_reload_pair_fails_with_all_planned_markers_present(self):
        cycles = long_cycles() + [cline(86480, "reload 4 issued"),
                                  cline(86481, "reload 4 complete")]
        result, payload = run_analyzer(long_rows(), cycles, long_meta(),
                                       min_slope_seconds=None)
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["reload_accounting"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["issued"], 48)

    def test_spurious_latch_off_breaks_exact_exceeded_accounting(self):
        rows = smoke_rows()
        rows[-1]["max_prefix_exceeded_total"] = "3"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["exceeded_exact"]["pass"])

    def test_msgs_sent_regression_fails_as_restart_detection(self):
        rows = smoke_rows()
        rows[5]["msgs_sent_total"] = "1"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["msgs_sent_monotone"]["pass"])

    def test_isolated_readyz_breaches_are_reported_and_pass(self):
        # Isolated breaches pass this gate but retain their diagnostic detail.
        rows = smoke_rows()
        rows[1]["readyz_code"] = "503"
        rows[1]["readyz_ms"] = "400.0"
        rows[3]["readyz_ms"] = "900.0"
        rows[7]["readyz_code"] = "503"
        rows[7]["readyz_ms"] = "300.0"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 0, result.stderr)
        gate = payload["gates"]["readyz"]
        self.assertTrue(gate["pass"])
        self.assertEqual(gate["value"]["bad_samples"], 3)
        self.assertEqual(gate["value"]["status_failures"], 2)
        self.assertEqual(gate["value"]["latency_failures"], 1)
        self.assertEqual(gate["value"]["longest_consecutive"], 1)
        self.assertEqual(gate["value"]["limit_ms"],
                         analyzer.READYZ_MS_LIMIT)
        # Each breach names the availability reload window it fell in:
        # 210 s is inside reload 4 (200 .. 205 + 10 s margin).
        self.assertEqual(
            [(s["elapsed_sec"], s["kind"], s["reload"]) for s in gate["value"]["first"]],
            [(30.0, "status", None), (90.0, "latency", None), (210.0, "status", 4)],
        )
        self.assertEqual(gate["value"]["in_reload_window"], 1)

    def test_three_consecutive_readyz_breaches_fail(self):
        for start in (0, 3, 6):
            with self.subTest(start=start):
                rows = smoke_rows()
                for index in range(start, start + 3):
                    rows[index]["readyz_ms"] = "400.0"
                result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
                self.assertEqual(result.returncode, 1)
                gate = payload["gates"]["readyz"]
                self.assertFalse(gate["pass"])
                self.assertEqual(gate["value"]["bad_samples"], 3)
                self.assertEqual(gate["value"]["longest_consecutive"], 3)
                self.assertEqual(gate["value"]["latency_failures"], 3)
                self.assertEqual(gate["value"]["limit_consecutive"],
                                 analyzer.READYZ_CONSECUTIVE_LIMIT)

    def test_two_consecutive_readyz_breaches_pass_and_stay_visible(self):
        rows = smoke_rows()
        for index in (2, 3, 6, 7):
            rows[index]["readyz_code"] = "503"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 0, result.stderr)
        gate = payload["gates"]["readyz"]
        self.assertTrue(gate["pass"])
        self.assertEqual(gate["value"]["bad_samples"], 4)
        self.assertEqual(gate["value"]["status_failures"], 4)
        self.assertEqual(gate["value"]["latency_failures"], 0)
        self.assertEqual(gate["value"]["longest_consecutive"], 2)

    def test_readyz_status_latency_boundary_and_evidence_cap(self):
        rows = long_rows()
        for row in rows:
            row["readyz_ms"] = "250.1"
        rows[0]["readyz_ms"] = "250.0"
        rows[1].update(readyz_code="000", readyz_ms="0")
        result, payload = run_analyzer(rows, long_cycles(), long_meta())
        self.assertEqual(result.returncode, 1)
        value = payload["gates"]["readyz"]["value"]
        self.assertEqual(value["bad_samples"], 24)
        self.assertEqual(value["longest_consecutive"], 24)
        self.assertEqual(value["status_failures"], 1)
        self.assertEqual(value["latency_failures"], 23)
        self.assertEqual(len(value["first"]), 20)
        self.assertEqual(value["first"][0]["kind"], "status")

    def test_readyz_dropped_scrape_fails_even_at_window_edges(self):
        for elapsed in (0, 120, 239):
            with self.subTest(elapsed=elapsed):
                cycles = smoke_cycles() + [
                    cline(elapsed, "sample scrape failed (consecutive=1)")]
                result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
                self.assertEqual(result.returncode, 1)
                gate = payload["gates"]["readyz"]
                self.assertFalse(gate["pass"])
                self.assertEqual(gate["value"]["sample_scrape_failures"], 1)

    def test_readyz_observation_gap_fails_and_does_not_join_streaks(self):
        rows = long_rows()
        for index in (2, 3, 5):
            rows[index]["readyz_ms"] = "400.0"
        del rows[4]
        result, payload = run_analyzer(rows, long_cycles(), long_meta())
        self.assertEqual(result.returncode, 1)
        self.assertTrue(payload["gates"]["min_samples"]["pass"])
        gate = payload["gates"]["readyz"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["longest_consecutive"], 2)
        self.assertEqual(gate["value"]["observation_gap_count"], 1)

    def test_reversed_sample_clock_is_not_a_trip_window(self):
        rows = smoke_rows()
        rows[7]["established"] = "11"
        self.assertEqual(run_analyzer(rows, smoke_cycles(), smoke_meta())[0].returncode, 1)
        rows[7]["timestamp"] = ts(60)
        result, _ = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 2)
        self.assertIn("timestamp", result.stderr)

    def test_readyz_observation_gap_at_window_edges_fails(self):
        for rows in (long_rows()[2:], long_rows()[:-2]):
            result, payload = run_analyzer(rows, long_cycles(), long_meta())
            self.assertEqual(result.returncode, 1)
            self.assertTrue(payload["gates"]["min_samples"]["pass"])
            self.assertFalse(payload["gates"]["readyz"]["pass"])

    def test_readyz_cadence_allows_one_second_scheduling_drift(self):
        rows = smoke_rows()
        for index, row in enumerate(rows):
            row["elapsed_sec"] = str(index * 31)
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(payload["gates"]["readyz"]["pass"])

    def test_readyz_missing_nonfinite_and_negative_inputs_are_errors(self):
        for column in ("readyz_ms", "readyz_code"):
            for invalid in ("", "NaN", "inf", "-inf", "-1"):
                with self.subTest(column=column, invalid=invalid):
                    rows = smoke_rows()
                    rows[3][column] = invalid
                    result, _ = run_analyzer(rows, smoke_cycles(), smoke_meta())
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(column, result.stderr)

    def test_readyz_cadence_inputs_are_validated(self):
        for interval in (0, -1, True):
            result, _ = run_analyzer(smoke_rows(), smoke_cycles(),
                                     smoke_meta(sample_interval_sec=interval))
            self.assertEqual(result.returncode, 2)
            self.assertIn("sample_interval_sec", result.stderr)
        for elapsed in ("60", "0"):
            rows = smoke_rows()
            rows[3]["elapsed_sec"] = elapsed
            result, _ = run_analyzer(rows, smoke_cycles(), smoke_meta())
            self.assertEqual(result.returncode, 2)
            self.assertIn("strictly increase", result.stderr)

    def test_rss_over_ceiling_fails(self):
        rows = smoke_rows()
        rows[4]["rss_mb"] = "4000.0"
        result, payload = run_analyzer(rows, smoke_cycles(), smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["rss_peak_mb"]["pass"])

    def test_reestablish_before_the_holddown_ends_fails(self):
        base = [line for line in smoke_cycles() if " trip 2 " not in line]
        for held, clean in ((20, True), (19, True), (18, False), (10, False)):
            with self.subTest(held=held):
                cycles = base + trip_block(2, 150, holddown=held)
                _, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
                self.assertEqual(payload["gates"]["trip_accounting"]["pass"], clean)

    def test_holddown_is_measured_by_the_engine(self):
        meta = smoke_meta(peers=16, total_prefixes=800, live_rounds=4)
        rows = smoke_rows()

        def trip_defects(held, *, timed=True, **shift):
            down = (int(T0.timestamp()) + 60) * 1_000_000
            times = {"announce_over": down - 1, "torn_down": down,
                     "reestablished": down + held * 1_000_000, "reannounced": down + held * 1_000_000 + 1}
            for event, seconds in shift.items():
                times[event] += seconds * 1_000_000
            engine = [f"trip 1 {event} wall_us={int(wall)} after_s=0.050" for event, wall in times.items()]
            with tempfile.TemporaryDirectory() as run_dir:
                # The runner itself copies the engine's lines, all of them late.
                subprocess.run(["bash", "-c", 'source "$1"; shift; TRIP_COUNTDOWN_SEEN=1\n'
                                'for line; do handle_line "$line"; TRIP_COUNTDOWN_SEEN=1; done', "bash",
                                str(HERE / "run-soak-rs-flagship.sh"), *engine],
                               check=True, env={**os.environ, "RUN_DIR_OVERRIDE": run_dir})
                copied = (Path(run_dir) / "cycles.log").read_text().splitlines()
            if not timed:
                copied = [line.split(" wall_us=")[0] for line in copied]
            # The CLI observed the countdown when the runner copied the breach.
            observed = copied[0].split("]", 1)[0].lstrip("[")
            evidence = [line.replace(ts(63), observed) for line in trip_block(1, 60) if any(
                word in line for word in ("exceeded_total", "countdown_ms", "complete"))]
            cycles = analyzer.parse_cycles(
                [line for line in smoke_cycles() if " trip 1 " not in line] + copied + evidence)
            defects = analyzer.analyze(rows, cycles, meta, 3600)["gates"]["trip_accounting"]["value"]["defects"]
            return defects.get(1, [])
        self.assertEqual(trip_defects(20), [])
        self.assertEqual(trip_defects(19.95), [])
        self.assertIn("before the hold-down ended", trip_defects(18.9)[0])
        self.assertIn("missing the engine's own time", trip_defects(20, timed=False)[0])
        # A log stamp has whole seconds, so the runner's `complete` can read a second early.
        self.assertEqual(trip_defects(20, reannounced=5.9), [])
        events = ("announce_over", "torn_down", "reestablished", "reannounced")
        for shift in (dict.fromkeys(events, 86_400), dict.fromkeys(events, -86_400),
                      {"announce_over": 2}, {"reannounced": -2}, {"reannounced": 7}):
            with self.subTest(shift=shift):
                self.assertEqual(len(trip_defects(20, **shift)), 1)

    def test_reestablish_over_bound_fails(self):
        cycles = []
        for r, at in ((1, 40), (2, 55), (3, 130), (4, 200)):
            cycles.append(cline(at, f"reload {r} issued"))
            cycles.append(cline(at + 5, f"reload {r} complete"))
        cycles += trip_block(1, 60)
        # Trip 2 re-establishes 200 s after teardown: past the
        # restart_seconds + 60 s bound.
        cycles += trip_block(2, 150, holddown=200)
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["trip_accounting"]["pass"])

    def test_abort_record_fails(self):
        cycles = smoke_cycles() + [cline(230, "ABORT: daemon died mid-soak")]
        result, payload = run_analyzer(smoke_rows(), cycles, smoke_meta())
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["no_abort"]["pass"])

    def test_management_load_missing_operation_fails(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(meta, missing_operation="policy_stats"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_operations"]["pass"])

    def test_doctor_check_failure_fails_the_receipt(self):
        # A red doctor check is the whole point: a misconfigured host must
        # fail the receipt loudly instead of quietly degrading it.
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(
                meta, failure=("doctor", "doctor_check_failed")
            ),
        )
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["management_doctor"]
        self.assertFalse(gate["pass"])
        self.assertEqual(
            gate["value"]["failures"][0],
            {"operation": "doctor", "result": "doctor_check_failed", "exit": 0},
        )
        self.assertFalse(payload["gates"]["management_failures"]["pass"])

    def with_operation_fields(self, meta, operation, **fields):
        records = [json.loads(line) for line in management_jsonl(meta).splitlines()]
        for record in records:
            if record.get("record") == "operation" and record["operation"] == operation:
                record.update(fields)
        return b"".join((json.dumps(record) + "\n").encode() for record in records)

    def test_failed_cli_stderr_excerpt_reaches_the_verdict(self):
        # Negative control through both halves: a failing CLI that writes
        # stderr must surface that text in the reported management failures.
        probe = load.run_cli_command(
            [sys.executable, "-c",
             "import sys; sys.stderr.write('error: status: Unavailable'); raise SystemExit(1)"],
            "neighbor", 5, 1, "20.0.0.0/24",
        )
        meta = smoke_meta()
        evidence = self.with_operation_fields(
            meta, "neighbor", exit=probe.exit_code, result=probe.result,
            bytes=probe.byte_count, sha256=probe.sha256,
            stderr_excerpt=probe.stderr_excerpt,
        )
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta, management=evidence
        )
        self.assertEqual(result.returncode, 1)
        self.assertTrue(payload["gates"]["management_evidence"]["pass"])
        gate = payload["gates"]["management_failures"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["first"][0], {
            "operation": "neighbor", "result": "cli_exit", "exit": 1,
            "stderr_excerpt": "error: status: Unavailable",
        })

    def test_failed_cli_record_without_stderr_excerpt_stays_valid(self):
        # Evidence retained before the excerpt existed has no such field.
        meta = smoke_meta()
        evidence = self.with_operation_fields(
            meta, "neighbor", exit=1, result="cli_exit"
        )
        self.assertNotIn(b"stderr_excerpt", evidence)
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta, management=evidence
        )
        self.assertEqual(result.returncode, 1)
        self.assertTrue(payload["gates"]["management_evidence"]["pass"])
        self.assertEqual(
            payload["gates"]["management_failures"]["value"]["first"][0],
            {"operation": "neighbor", "result": "cli_exit", "exit": 1},
        )

    def test_stderr_excerpt_is_bounded_and_only_on_failed_cli_records(self):
        self.assertEqual(
            analyzer.MANAGEMENT_STDERR_EXCERPT_LIMIT, load.STDERR_EXCERPT_BYTES
        )
        limit = analyzer.MANAGEMENT_STDERR_EXCERPT_LIMIT
        for operation, fields in (
            ("neighbor", {"stderr_excerpt": "noise"}),
            ("metrics", {"result": "http_status", "stderr_excerpt": "x"}),
            ("neighbor", {"result": "cli_exit", "stderr_excerpt": 7}),
            ("neighbor", {"result": "cli_exit", "stderr_excerpt": "x" * (limit + 1)}),
            ("neighbor", {"result": "cli_exit", "stderr": "raw"}),
        ):
            with self.subTest(operation=operation, fields=fields):
                meta = smoke_meta()
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(), meta,
                    management=self.with_operation_fields(meta, operation, **fields),
                )
                self.assertEqual(result.returncode, 1)
                self.assertFalse(payload["gates"]["management_evidence"]["pass"])
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=self.with_operation_fields(
                meta, "neighbor", result="cli_exit", stderr_excerpt="x" * limit
            ),
        )
        self.assertTrue(payload["gates"]["management_evidence"]["pass"])

    def test_failing_doctor_report_names_its_checks_in_the_verdict(self):
        # Through both halves: the driver's parsed red names and saved report
        # file must reach the management_doctor failure record.
        report = json.dumps({
            "bundle": "/run/doctor.tar.gz", "ok": False,
            "checks": [
                {"name": "daemon.healthy", "status": "fail",
                 "detail": "health RPC failed: status: Internal"},
                {"name": "peer.127.1.0.1.session", "status": "fail", "detail": "d"},
            ],
        })
        probe = load.run_cli_command(
            [sys.executable, "-c", f"print({report!r}); raise SystemExit(2)"],
            "doctor", 5, 1, "20.0.0.0/24",
        )
        meta = smoke_meta()
        evidence = self.with_operation_fields(
            meta, "doctor", exit=probe.exit_code, result=probe.result,
            bytes=probe.byte_count, sha256=probe.sha256,
            doctor_output="doctor-report-0001.json",
            failed_checks=list(probe.failed_checks),
        )
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta, management=evidence
        )
        self.assertEqual(result.returncode, 1)
        self.assertTrue(payload["gates"]["management_evidence"]["pass"])
        gate = payload["gates"]["management_doctor"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["failures"][0], {
            "operation": "doctor", "result": "doctor_check_failed", "exit": 2,
            "doctor_output": "doctor-report-0001.json",
            "failed_checks": ["daemon.healthy"],
        })

    def test_doctor_hard_error_keeps_report_without_naming_checks(self):
        # Exit 1 with red JSON is a cli_exit: the report is kept, but naming
        # its checks would make the driver's record schema-invalid here.
        report = json.dumps({
            "bundle": "/run/doctor.tar.gz", "ok": False,
            "checks": [{"name": "daemon.healthy", "status": "fail", "detail": "d"}],
        })
        probe = load.run_cli_command(
            [sys.executable, "-c", f"print({report!r}); raise SystemExit(1)"],
            "doctor", 5, 1, "20.0.0.0/24",
        )
        self.assertEqual(probe.result, "cli_exit")
        self.assertEqual(probe.doctor_output, (report + "\n").encode())
        self.assertEqual(probe.failed_checks, ())
        # Mirror the driver: failed_checks is written only when non-empty.
        fields = {"failed_checks": list(probe.failed_checks)} if probe.failed_checks else {}
        meta = smoke_meta()
        evidence = self.with_operation_fields(
            meta, "doctor", exit=probe.exit_code, result=probe.result,
            bytes=probe.byte_count, sha256=probe.sha256,
            doctor_output="doctor-report-0001.json", **fields,
        )
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta, management=evidence
        )
        self.assertEqual(result.returncode, 1)
        self.assertTrue(payload["gates"]["management_evidence"]["pass"])
        self.assertEqual(payload["gates"]["management_doctor"]["value"]["failures"][0], {
            "operation": "doctor", "result": "cli_exit", "exit": 1,
            "doctor_output": "doctor-report-0001.json",
        })

    def test_doctor_report_fields_are_bounded_and_only_on_nonzero_doctor(self):
        self.assertEqual(analyzer.DOCTOR_FAILED_CHECKS_MAX, load.DOCTOR_FAILED_CHECKS_MAX)
        self.assertEqual(analyzer.DOCTOR_CHECK_NAME_CHARS, load.DOCTOR_CHECK_NAME_CHARS)
        red = {"exit": 2, "result": "doctor_check_failed",
               "doctor_output": "doctor-report-0001.json"}
        for operation, fields in (
            ("neighbor", {"exit": 1, "result": "cli_exit",
                          "doctor_output": "doctor-report-0001.json"}),
            ("doctor", {**red, "exit": 0}),
            ("doctor", {**red, "doctor_output": "../doctor-report-0001.json"}),
            ("doctor", {**red, "doctor_output": 7}),
            ("doctor", {"exit": 2, "result": "doctor_check_failed",
                        "failed_checks": ["daemon.healthy"]}),
            ("doctor", {**red, "result": "ok", "failed_checks": ["daemon.healthy"]}),
            ("doctor", {**red, "failed_checks": []}),
            ("doctor", {**red, "failed_checks": "daemon.healthy"}),
            ("doctor", {**red, "failed_checks": ["x"] * (analyzer.DOCTOR_FAILED_CHECKS_MAX + 1)}),
            ("doctor", {**red, "failed_checks": ["x" * (analyzer.DOCTOR_CHECK_NAME_CHARS + 1)]}),
            ("doctor", {**red, "failed_checks": [7]}),
        ):
            with self.subTest(operation=operation, fields=fields):
                meta = smoke_meta()
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(), meta,
                    management=self.with_operation_fields(meta, operation, **fields),
                )
                self.assertEqual(result.returncode, 1)
                self.assertFalse(payload["gates"]["management_evidence"]["pass"])
        # A peer-only red exits 2 and keeps its report, yet passes the gate.
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=self.with_operation_fields(
                meta, "doctor", exit=2, doctor_output="doctor-report-0001.json"
            ),
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(payload["gates"]["management_doctor"]["pass"])

    def test_doctor_producer_results_survive_receipt_analysis(self):
        for exit_code, name, status, accepted in (
            (0, "daemon.healthy", "ok", True),
            (2, "peer.127.1.0.1.flaps", "fail", True),
            (2, "daemon.rlimit.nofile.7", "fail", False),
            (0, "daemon.rlimit.nofile.7", "fail", False),
            (2, "daemon.healthy", "invalid", False),
            (1, "daemon.healthy", "ok", False),
        ):
            with self.subTest(exit=exit_code, name=name, status=status):
                report = json.dumps({
                    "bundle": "/run/doctor.tar.gz", "ok": status == "ok",
                    "checks": [{"name": name, "status": status}],
                })
                probe = load.run_cli_command(
                    [sys.executable, "-c",
                     f"print({report!r}); raise SystemExit({exit_code})"],
                    "doctor", 5, 1, "20.0.0.0/24",
                )
                meta = smoke_meta()
                records = [json.loads(line) for line in management_jsonl(meta).splitlines()]
                for record in records:
                    if record.get("record") == "operation" and record["operation"] == "doctor":
                        record.update({
                            "exit": probe.exit_code, "result": probe.result,
                            "bytes": probe.byte_count, "sha256": probe.sha256,
                        })
                evidence = b"\n".join(json.dumps(record).encode() for record in records) + b"\n"
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(), meta, management=evidence
                )
                self.assertEqual(result.returncode, 0 if accepted else 1)
                self.assertEqual(payload["gates"]["management_doctor"]["pass"], accepted)

    def test_doctor_exit_exception_does_not_allow_other_cli_or_empty_success(self):
        for operation, exit_code, byte_count in (
            ("neighbor", 2, 2), ("doctor", 1, 2), ("doctor", 2, 0),
        ):
            with self.subTest(operation=operation, exit=exit_code, bytes=byte_count):
                meta = smoke_meta()
                records = [json.loads(line) for line in management_jsonl(meta).splitlines()]
                for record in records:
                    if record.get("record") == "operation" and record["operation"] == operation:
                        record.update({"exit": exit_code, "bytes": byte_count})
                evidence = b"\n".join(json.dumps(record).encode() for record in records) + b"\n"
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(), meta, management=evidence
                )
                self.assertEqual(result.returncode, 1)
                self.assertFalse(payload["gates"]["management_failures"]["pass"])

    def test_missing_doctor_attempts_fail_the_doctor_gate(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(meta, missing_operation="doctor"),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_doctor"]["pass"])
        self.assertEqual(payload["gates"]["management_doctor"]["value"]["attempts"], 0)

    def test_doctor_interval_must_come_from_run_metadata(self):
        meta = smoke_meta()
        evidence = management_jsonl(meta)
        del meta["management_doctor_interval_sec"]
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta, management=evidence
        )
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["management_evidence"]
        self.assertFalse(gate["pass"])
        self.assertIn(
            "run metadata has invalid doctor interval", gate["value"]["errors"]
        )

    def test_management_load_rejects_old_stub_zero_and_mismatched_prefixes(self):
        for prefix in ("20.0.0.0/24", "20.0.51.0/24"):
            with self.subTest(prefix=prefix):
                meta = smoke_meta(management_route_prefix=prefix)
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(), meta,
                    management=management_jsonl(meta),
                )
                self.assertEqual(result.returncode, 1)
                gate = payload["gates"]["management_evidence"]
                self.assertFalse(gate["pass"])
                self.assertTrue(
                    any("mismatches stub 1" in error
                        for error in gate["value"]["errors"])
                )

    def test_management_load_early_death_fails_lifetime_bracket(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(meta, early=True),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_lifetime"]["pass"])

    def test_probe_after_engine_shutdown_fails_lifetime_even_when_result_is_ok(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            shutdown_elapsed=meta["measured_end_monotonic"] - 1,
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_lifetime"]["pass"])
        self.assertTrue(payload["gates"]["management_failures"]["pass"])

    def test_finish_ordering_evidence_is_required(self):
        for missing in ("release", "load_wall_time", "shutdown"):
            with self.subTest(missing=missing):
                meta = smoke_meta()
                records = [json.loads(line) for line in management_jsonl(meta).splitlines()]
                daemon = CLEAN_DAEMON
                if missing == "release":
                    del meta["engine_finish_release_monotonic"]
                elif missing == "load_wall_time":
                    del records[-1]["completed_unix"]
                else:
                    daemon = DAEMON_BANNER + daemon_record()
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(), meta, daemon=daemon,
                    management=b"".join((json.dumps(r) + "\n").encode() for r in records),
                )
                self.assertEqual(result.returncode, 1)
                self.assertFalse(payload["gates"]["management_lifetime"]["pass"])

    def test_finish_release_cannot_precede_management_drain(self):
        meta = smoke_meta()
        meta["engine_finish_release_monotonic"] = meta["measured_end_monotonic"]
        result, payload = run_analyzer(smoke_rows(), smoke_cycles(), meta)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_lifetime"]["pass"])

    def test_teardown_does_not_hide_a_failed_management_result(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            shutdown_elapsed=meta["measured_end_monotonic"] - 1,
            management=management_jsonl(meta, failure=("rib_prefix", "route")),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_lifetime"]["pass"])
        self.assertFalse(payload["gates"]["management_failures"]["pass"])

    def test_management_load_missed_cadence_fails(self):
        # The summary claims a miss the records do not show: no window can
        # excuse a count the observed schedule does not support.
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(meta, missed=True),
        )
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["management_cadence"]
        self.assertFalse(gate["pass"])
        self.assertIn("metrics: summary missed=1 observed=0", gate["value"]["defects"])

    def test_missed_slots_inside_reload_window_pass_up_to_two(self):
        # Metrics slots sit at elapsed 1000 + 10 k (25 slots keep one or two
        # misses above the 90% completion floor); reload 4 spans slots 9 and
        # 12 with the 2 s grace, and one or two misses there are the
        # documented cost of a reload commit.
        for skipped in ((9,), (9, 12)):
            with self.subTest(skipped=skipped):
                meta = smoke_meta(management_metrics_interval_sec=10)
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(reload4=(1088, 1122)), meta,
                    management=management_jsonl(meta, skipped=skipped),
                )
                gate = payload["gates"]["management_cadence"]
                self.assertTrue(gate["pass"], gate["value"])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(gate["value"]["operations"]["metrics"], {
                    "missed": len(skipped),
                    "per_reload": {"4": len(skipped)},
                    "outside_windows": [],
                })

    def test_third_missed_slot_inside_one_reload_window_fails(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(reload4=(1088, 1152)), meta,
            management=management_jsonl(meta, skipped=(3, 4, 5)),
        )
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["management_cadence"]
        self.assertFalse(gate["pass"])
        self.assertIn(
            "metrics: more than 2 missed slots in reload window(s) [4]",
            gate["value"]["defects"],
        )
        self.assertEqual(gate["value"]["operations"]["metrics"]["per_reload"], {"4": 3})

    def test_missed_slot_outside_every_reload_window_fails(self):
        # Reload 4 covers slot 3 (1090); slot 6 (1180) has no reload near it.
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(reload4=(1088, 1092)), meta,
            management=management_jsonl(meta, skipped=(3, 6)),
        )
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["management_cadence"]
        self.assertFalse(gate["pass"])
        self.assertIn(
            "metrics: 1 missed slots outside every reload window",
            gate["value"]["defects"],
        )
        self.assertEqual(gate["value"]["operations"]["metrics"], {
            "missed": 2, "per_reload": {"4": 1}, "outside_windows": [1180.0],
        })

    def test_missed_slot_without_wall_clock_anchor_fails_closed(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(reload4=(1088, 1092)), meta,
            management=management_jsonl(meta, skipped=(3,), unix_anchor=False),
        )
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["management_cadence"]
        self.assertFalse(gate["pass"])
        self.assertIn(
            "metrics: missed slots cannot be placed on the wall clock "
            "(summary lacks completed_unix)",
            gate["value"]["defects"],
        )

    def test_management_load_schedule_gap_fails_even_when_counts_match(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(meta, cadence_gap=True),
        )
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["management_cadence"]
        self.assertFalse(gate["pass"])
        self.assertIn("metrics: scheduled interval drift", gate["value"]["defects"])

    def driver_phase_offsets(self, meta):
        return {
            operation: fraction * meta["management_metrics_interval_sec"]
            for operation, fraction in load.PHASE_FRACTIONS.items()
        }

    def test_management_load_phase_offsets_pass(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(
                meta, phase_offsets=self.driver_phase_offsets(meta)
            ),
        )
        self.assertEqual(result.returncode, 0, payload)
        self.assertTrue(payload["gates"]["management_cadence"]["pass"])
        self.assertTrue(payload["gates"]["management_evidence"]["pass"])

    def test_management_load_first_schedule_must_follow_recorded_phase(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(
                meta, phase_offsets=self.driver_phase_offsets(meta),
                shift_schedules=False,
            ),
        )
        self.assertEqual(result.returncode, 1)
        defects = payload["gates"]["management_cadence"]["value"]["defects"]
        self.assertIn("neighbor: first schedule does not match its recorded phase offset", defects)
        self.assertNotIn("metrics: first schedule does not match its recorded phase offset", defects)

    def test_management_load_phase_offset_must_fall_inside_its_interval(self):
        meta = smoke_meta()
        offsets = self.driver_phase_offsets(meta)
        for bad in (meta["management_cli_interval_sec"], -0.1, "0.5", None):
            with self.subTest(bad=bad):
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(), meta,
                    management=management_jsonl(
                        meta, phase_offsets={**offsets, "neighbor": bad},
                        shift_schedules=False,
                    ),
                )
                self.assertEqual(result.returncode, 1)
                gate = payload["gates"]["management_evidence"]
                self.assertIn(
                    "start record has invalid neighbor phase offset",
                    gate["value"]["errors"],
                )

    def test_management_load_below_ninety_percent_completion_fails(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(meta, missed=2),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_completion"]["pass"])

    def test_management_load_truncated_jsonl_fails(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(meta, truncated=True),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_evidence"]["pass"])

    def test_management_load_missing_terminal_summary_fails(self):
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta,
            management=management_jsonl(meta, terminal=False),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_evidence"]["pass"])

    def test_management_record_limit_counts_physical_line_ending(self):
        meta = smoke_meta()
        original_lines = management_jsonl(meta).splitlines()
        operation_index = next(
            index for index, encoded in enumerate(original_lines)
            if json.loads(encoded).get("record") == "operation"
        )
        operation = json.loads(original_lines[operation_index])

        for ending, admitted_size, rejected_size in (
            (b"\n", 4095, 4096),
            (b"\r\n", 4094, 4095),
        ):
            for payload_size, expected_size_error in (
                (admitted_size, False),
                (rejected_size, True),
            ):
                with self.subTest(
                    ending=ending,
                    payload_size=payload_size,
                ):
                    padded = dict(operation, padding="")
                    encoded = json.dumps(padded, separators=(",", ":")).encode()
                    padded["padding"] = "x" * (payload_size - len(encoded))
                    encoded = json.dumps(padded, separators=(",", ":")).encode()
                    self.assertEqual(len(encoded), payload_size)
                    self.assertEqual(
                        len(encoded + ending),
                        payload_size + len(ending),
                    )

                    physical_lines = [line + b"\n" for line in original_lines]
                    physical_lines[operation_index] = encoded + ending
                    result, payload = run_analyzer(
                        smoke_rows(), smoke_cycles(), meta,
                        management=b"".join(physical_lines),
                    )
                    errors = payload["gates"]["management_evidence"]["value"][
                        "errors"
                    ]
                    size_error = any("record exceeds bound" in error for error in errors)
                    self.assertEqual(size_error, expected_size_error)
                    if expected_size_error:
                        self.assertEqual(result.returncode, 1)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(payload["verdict"], "pass")

    def test_malformed_operations_do_not_count_toward_derived_gates(self):
        meta = smoke_meta()
        records = [json.loads(line) for line in management_jsonl(meta).splitlines()]
        for record in records:
            if record.get("operation") == "policy_stats":
                record["scheduled_monotonic"] = -1.0
                record["sha256"] = "not-a-digest"
        malformed = b"".join(
            (json.dumps(record, separators=(",", ":")) + "\n").encode()
            for record in records
        )
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta, management=malformed
        )
        self.assertEqual(result.returncode, 1)
        gates = payload["gates"]
        self.assertFalse(gates["management_evidence"]["pass"])
        self.assertEqual(gates["management_operations"]["value"]["policy_stats"], 0)
        self.assertFalse(gates["management_operations"]["pass"])
        self.assertEqual(
            gates["management_completion"]["value"]["policy_stats"]["completed"],
            0,
        )
        self.assertEqual(
            gates["management_completion"]["value"]["policy_stats"]["ratio"],
            0.0,
        )
        self.assertFalse(gates["management_completion"]["pass"])
        self.assertFalse(
            any(
                defect.startswith("policy_stats:")
                for defect in gates["management_cadence"]["value"]["defects"]
            )
        )
        duplicate = management_jsonl(meta).replace(
            b'"record":"operation"',
            b'"record":"operation","record":"operation"',
            1,
        )
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(), meta, management=duplicate
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_evidence"]["pass"])
        self.assertIn("malformed JSON",
                      " ".join(payload["gates"]["management_evidence"]["value"]["errors"]))

    def test_management_operation_failure_dispositions_fail(self):
        # `timeout` is an availability miss; its rules are pinned below.
        for disposition in (
            "http_status", "empty", "cli_exit", "json",
            "schema", "cardinality", "route",
        ):
            with self.subTest(disposition=disposition):
                meta = smoke_meta()
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(), meta,
                    management=management_jsonl(
                        meta, failure=("neighbor", disposition)
                    ),
                )
                self.assertEqual(result.returncode, 1)
                self.assertFalse(
                    payload["gates"]["management_failures"]["pass"]
                )

    # Availability misses. Smoke slots: neighbor every 60 s and doctor every
    # 120 s from monotonic 1000, metrics every 30 s; the fixture's wall clock
    # is T0 + monotonic, so reload 4 can be placed around any slot.

    def with_indexed_fields(self, meta, operation, by_index, raw=None):
        records = [json.loads(line) for line in
                   (raw or management_jsonl(meta)).splitlines()]
        seen = 0
        for record in records:
            if record.get("record") == "operation" and record["operation"] == operation:
                record.update(by_index.get(seen, {}))
                seen += 1
        return b"".join((json.dumps(record) + "\n").encode() for record in records)

    def doctor_miss(self, detail, *extra_red):
        """Driver fields plus the saved report for one red doctor run."""
        checks = [
            {"name": "daemon.healthy", "status": "fail", "detail": detail},
            {"name": "peer.127.1.0.1.session", "status": "fail", "detail": "d"},
        ] + [{"name": name, "status": "fail", "detail": "d"} for name in extra_red]
        report = json.dumps({"bundle": "/run/doctor.tar.gz", "ok": False,
                             "checks": checks})
        probe = load.run_cli_command(
            [sys.executable, "-c", f"print({report!r}); raise SystemExit(2)"],
            "doctor", 5, 1, "20.0.0.0/24",
        )
        fields = {
            "exit": probe.exit_code, "result": probe.result,
            "bytes": probe.byte_count, "sha256": probe.sha256,
            "doctor_output": "doctor-report-0002.json",
            "failed_checks": list(probe.failed_checks),
        }
        return fields, {"doctor-report-0002.json": probe.doctor_output}

    def cli_unavailable(self):
        probe = load.run_cli_command(
            [sys.executable, "-c",
             "import sys; sys.stderr.write('Error: temporarily unavailable: "
             "peer manager probe timed out'); raise SystemExit(1)"],
            "neighbor", 5, 1, "20.0.0.0/24",
        )
        return {"exit": probe.exit_code, "result": probe.result,
                "bytes": probe.byte_count, "sha256": probe.sha256,
                "stderr_excerpt": probe.stderr_excerpt}

    UNAVAILABLE_HEALTH = (
        "health RPC failed: code: 'The service is currently unavailable', "
        'message: "peer manager probe timed out (200ms deadline)"'
    )
    TIMEOUT = {"exit": None, "result": "timeout"}

    def assert_only_failure(self, payload, gate):
        self.assertEqual(
            [name for name, item in payload["gates"].items() if not item["pass"]],
            [gate],
        )

    def test_isolated_in_reload_availability_miss_passes_and_is_listed(self):
        doctor_fields, doctor_files = self.doctor_miss(self.UNAVAILABLE_HEALTH)
        for operation, index, fields, files, result_name in (
            ("doctor", 1, doctor_fields, doctor_files, "doctor_check_failed"),
            ("neighbor", 2, self.cli_unavailable(), {}, "cli_exit"),
            ("rib_prefix", 2, self.TIMEOUT, {}, "timeout"),
        ):
            with self.subTest(operation=operation):
                meta = smoke_meta()
                # Slot 1120 lands 9 s after reload 4 completes: inside the
                # 10 s margin.
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(reload4=(1100, 1111)), meta,
                    management=self.with_indexed_fields(meta, operation, {index: fields}),
                    files=files,
                )
                self.assertEqual(result.returncode, 0, payload["gates"])
                gate = payload["gates"]["management_availability"]
                self.assertTrue(gate["pass"])
                self.assertEqual(gate["value"]["count"], 1)
                miss = gate["value"]["misses"][0]
                self.assertEqual(
                    (miss["operation"], miss["result"], miss["reload"], miss["timestamp"]),
                    (operation, result_name, 4, "2026-01-01T00:18:40.001Z"),
                )
                self.assertEqual(payload["gates"]["management_failures"]["value"]["count"], 0)
                if operation == "doctor":
                    self.assertEqual(miss["detail"], self.UNAVAILABLE_HEALTH)
                    self.assertEqual(payload["gates"]["management_doctor"]["value"],
                                     {"attempts": 3, "failures": [],
                                      "availability_misses": 1})

    def test_two_consecutive_availability_misses_fail(self):
        for operation, indices, reload4 in (
            ("neighbor", (1, 2), (1058, 1118)),
            ("doctor", (0, 1), (999, 1118)),
        ):
            with self.subTest(operation=operation):
                meta = smoke_meta()
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(reload4=reload4), meta,
                    management=self.with_indexed_fields(
                        meta, operation, {i: self.TIMEOUT for i in indices}
                    ),
                )
                self.assertEqual(result.returncode, 1)
                self.assert_only_failure(payload, "management_availability")
                gate = payload["gates"]["management_availability"]
                self.assertEqual([m["reload"] for m in gate["value"]["misses"]], [4, 4])
                self.assertEqual(len(gate["value"]["violations"]), 1)
                self.assertIn(f"{operation}: 2 consecutive misses",
                              gate["value"]["violations"][0])

    def test_availability_miss_outside_reload_window_fails(self):
        # Reload 4 completes at 1108: slot 1120 is just past the 10 s margin.
        for reload4 in ((1100, 1108), (200, 205)):
            with self.subTest(reload4=reload4):
                meta = smoke_meta()
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(reload4=reload4), meta,
                    management=self.with_indexed_fields(meta, "neighbor", {2: self.TIMEOUT}),
                )
                self.assertEqual(result.returncode, 1)
                self.assert_only_failure(payload, "management_availability")
                gate = payload["gates"]["management_availability"]
                self.assertIsNone(gate["value"]["misses"][0]["reload"])
                self.assertEqual(gate["value"]["violations"], [
                    "neighbor: miss at 2026-01-01T00:18:40.001Z outside every reload window"
                ])
        meta = smoke_meta()
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(reload4=(1100, 1111)), meta,
            management=self.with_indexed_fields(
                meta, "neighbor", {2: self.TIMEOUT},
                raw=management_jsonl(meta, unix_anchor=False),
            ),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_availability"]["pass"])

    def test_reload_window_extends_to_daemon_sighup_settlement(self):
        # reload 4 completes at 1105 in cycles.log, so 1120 is outside
        # 1105 + 10 s; the daemon's SIGHUP settlement at 1112 extends the
        # window to 1122. Other settlement kinds do not.
        for kind, accepted in (("sighup", True), ("grpc", False), (None, False)):
            with self.subTest(kind=kind):
                daemon = DAEMON_BANNER + daemon_record()
                if kind is not None:
                    daemon += daemon_record(
                        message="runtime config settlement settled",
                        elapsed=1112, kind=kind, operation_id=4,
                    )
                meta = smoke_meta()
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(reload4=(1100, 1105)), meta,
                    management=self.with_indexed_fields(meta, "neighbor", {2: self.TIMEOUT}),
                    daemon=daemon + FINAL_SHUTDOWN,
                )
                gate = payload["gates"]["management_availability"]
                self.assertEqual(result.returncode, 0 if accepted else 1, gate)
                self.assertEqual(gate["value"]["misses"][0]["reload"],
                                 4 if accepted else None)

    def test_correctness_doctor_failure_fails_inside_a_reload_window(self):
        # Inside reload 4's window, so only the classification decides.
        unhealthy, unhealthy_files = self.doctor_miss("daemon reports UNHEALTHY (uptime 1m)")
        extra, extra_files = self.doctor_miss(
            self.UNAVAILABLE_HEALTH, "daemon.rlimit.nofile.7"
        )
        unread, _ = self.doctor_miss(self.UNAVAILABLE_HEALTH)
        # A substituted report: same red check and an availability detail, so
        # its content alone would be tolerated, but not the stdout the record
        # fingerprints.
        recorded, _ = self.doctor_miss(self.UNAVAILABLE_HEALTH)
        _, substituted_files = self.doctor_miss(self.UNAVAILABLE_HEALTH + " (substituted)")
        for name, fields, files in (
            ("unhealthy", unhealthy, unhealthy_files),
            ("second_red_check", extra, extra_files),
            ("report_missing", unread, {}),
            ("report_substituted", recorded, substituted_files),
        ):
            with self.subTest(name=name):
                meta = smoke_meta()
                result, payload = run_analyzer(
                    smoke_rows(), smoke_cycles(reload4=(1119, 1121)), meta,
                    management=self.with_indexed_fields(meta, "doctor", {1: fields}),
                    files=files,
                )
                self.assertEqual(result.returncode, 1)
                self.assertFalse(payload["gates"]["management_doctor"]["pass"])
                self.assertFalse(payload["gates"]["management_failures"]["pass"])
                self.assertEqual(
                    payload["gates"]["management_availability"]["value"]["count"], 0
                )
        meta = smoke_meta()
        cli_error = {"exit": 1, "result": "cli_exit",
                     "stderr_excerpt": "Error: daemon error: snapshot mismatch"}
        result, payload = run_analyzer(
            smoke_rows(), smoke_cycles(reload4=(1119, 1121)), meta,
            management=self.with_indexed_fields(meta, "neighbor", {2: cli_error}),
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_failures"]["pass"])
        self.assertTrue(payload["gates"]["management_availability"]["pass"])

    def test_availability_budget_per_operation(self):
        # Metrics slots 1000, 1060, 1120, 1180 (indices 0, 2, 4, 6), each
        # inside its own reload window and none adjacent.
        cycles = smoke_cycles()
        for n, at in enumerate((999, 1059, 1119, 1179), 5):
            cycles += [cline(at, f"reload {n} issued"), cline(at + 1, f"reload {n} complete")]
        for indices, accepted in (((0, 2, 4), True), ((0, 2, 4, 6), False)):
            with self.subTest(misses=len(indices)):
                meta = smoke_meta(planned_reloads=8)
                result, payload = run_analyzer(
                    smoke_rows(), cycles, meta,
                    management=self.with_indexed_fields(
                        meta, "metrics", {i: self.TIMEOUT for i in indices}
                    ),
                )
                gate = payload["gates"]["management_availability"]
                self.assertEqual(result.returncode, 0 if accepted else 1, gate)
                self.assertEqual(gate["pass"], accepted)
                self.assertEqual([m["reload"] for m in gate["value"]["misses"]],
                                 [5, 6, 7, 8][:len(indices)])
                self.assertEqual(gate["value"]["violations"], [] if accepted else [
                    "metrics: 4 misses exceed the budget of 3"
                ])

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
            return 1000.0 + max(0, elapsed - 64800) / 3600 * 20.0

        result, payload = run_analyzer(long_rows(rss_of=leaking),
                                       long_cycles(), long_meta(),
                                       min_slope_seconds=None)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["rss_late_slope_per_hour"]["pass"])

    def test_nonfinite_and_single_point_slope_windows_fail(self):
        cycles = analyzer.parse_cycles(smoke_cycles())
        meta = smoke_meta()
        rows = smoke_rows()
        for row in rows:
            if float(row["elapsed_sec"]) >= 90:
                row["elapsed_sec"] = "100"
        result = analyzer.analyze(rows, cycles, meta, 0)
        self.assertFalse(result["slope_window_evaluated"])
        self.assertFalse(result["gates"]["rss_late_slope_per_hour"]["pass"])
        self.assertFalse(result["gates"]["intern_late_slope_per_hour"]["pass"])
        self.assertIn("not finite", result["gates"]["rss_late_slope_per_hour"]["note"])
        single = smoke_rows()[:4]  # late window has only the 90 s point
        result = analyzer.analyze(single, cycles, meta, 0)
        self.assertFalse(result["slope_window_evaluated"])
        self.assertFalse(result["gates"]["rss_late_slope_per_hour"]["pass"])


if __name__ == "__main__":
    unittest.main()
