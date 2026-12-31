#!/usr/bin/env python3
"""Load-bearing gate contracts for the EVPN route-reflector soak analyzer.

Every scenario-specific gate gets a plausible broken run that must fail."""

import csv
import gzip
import hashlib
import importlib.util
import json
import re
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).parent
ANALYZER = HERE / "analyze-soak-evpn-rr.py"
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
FIELDS = [
    "timestamp", "elapsed_sec", "rss_mb", "intern_size", "established",
    "flaps_total", "msgs_sent_total", "max_prefix_exceeded_total",
    "readyz_code", "readyz_ms", "registration_pending_oldest_sec", "allocated_mb",
]
OPERATIONS = ("metrics", "neighbor", "evpn_received", "evpn_advertised", "doctor")
PEERS = 12
EXPECTED = (PEERS - 1) * (40 + 10)


def ts(elapsed):
    return (T0 + timedelta(seconds=elapsed)).strftime("%Y-%m-%dT%H:%M:%SZ")


def cline(elapsed, body):
    return f"[{ts(elapsed)}] {body}"


def smoke_meta(**over):
    meta = {
        "peers": PEERS, "type2_per_client": 40, "type5_per_client": 10,
        "shift2_per_epoch": 8, "shift5_per_epoch": 2,
        "expected_per_client": EXPECTED, "soak_seconds": 240, "epoch_sec": 20,
        "churn_sec": 8, "converge_cap_sec": 60, "reestablish_cap_sec": 120,
        "planned_epochs": 12, "flap_every": 4, "reload_every": 3,
        "planned_flaps": 3, "planned_reloads": 4, "sample_interval_sec": 30,
        "warmup_sec": 30, "metrics_snapshot_every": 3,
        "management_load_file": "management-plane-load.jsonl",
        "management_metrics_interval_sec": 30,
        "management_cli_interval_sec": 60,
        "management_doctor_interval_sec": 120,
        "management_timeout_sec": 5,
        "management_evpn_peer": "127.1.0.1",
        "measured_start_monotonic": 1000.1,
        "measured_end_monotonic": 1240.1,
        "engine_finish_release_monotonic": 1240.3,
    }
    meta.update(over)
    return meta


def wall_us(elapsed):
    return round((T0.timestamp() + elapsed) * 1_000_000)


def epoch_line(n, **over):
    flap = n % 4 == 0
    fields = {
        # The driver's own time for the exact check: half a second before
        # the runner copies the line into cycles.log at 20 (n - 1) + 10.
        "n": n, "check_wall_us": wall_us(20 * (n - 1) + 9.5),
        "receivers": PEERS, "expected": EXPECTED, "min_live": EXPECTED,
        "max_live": EXPECTED, "converged": 1, "converge_ms": 412,
        "churn_events": 20 * (PEERS - 1 if flap else PEERS),
        "flap_client": 1 + (n // 4 - 1) % (PEERS - 1) if flap else -1,
        "reload": n // 3 if n % 3 == 0 else 0,
        "invalid": 0, "parse_errors": 0, "self_reflected": 0,
    }
    fields.update(over)
    return "evpn_epoch " + " ".join(f"{k}={v}" for k, v in fields.items())


def receipt_line(**over):
    fields = {
        "clients": PEERS, "expected": EXPECTED, "epochs": 12, "converged_epochs": 12,
        "flaps": 3, "reloads": 4, "receivers": PEERS, "min_live": EXPECTED,
        "max_live": EXPECTED, "invalid": 0, "parse_errors": 0, "self_reflected": 0,
    }
    fields.update(over)
    return "evpn_receipt " + " ".join(f"{k}={v}" for k, v in fields.items())


def smoke_cycles(epoch_over=None, drop=(), extra=()):
    """Epoch n starts at 20 (n - 1); flaps every fourth epoch, reloads every third."""
    lines = []
    for n in range(1, 13):
        start = 20 * (n - 1)
        if n % 3 == 0:
            lines.append(cline(start, f"reload {n // 3} issued"))
        if n % 4 == 0:
            k = n // 4
            client = 1 + (k - 1) % (PEERS - 1)
            lines.append(cline(start, f"evpn_flap n={k} client={client} down wall_us={wall_us(start)}"))
            lines.append(cline(start + 1, (
                f"evpn_flap n={k} client={client} up wall_us={wall_us(start + 1)} reestablish_ms=900")))
        if n % 3 == 0:
            lines.append(cline(start + 9, f"reload {n // 3} complete"))
        lines.append(cline(start + 10, epoch_line(n, **(epoch_over or {}).get(n, {}))))
    lines.append(cline(241, receipt_line()))
    lines += [cline(242, body) for body in extra]
    return [line for line in lines if not any(d in line for d in drop)]


def smoke_rows():
    rows = []
    for elapsed in range(0, 241, 30):
        flaps = sum(1 for k in range(1, 4) if 20 * (4 * k - 1) <= elapsed)
        rows.append({
            "timestamp": ts(elapsed), "elapsed_sec": elapsed, "rss_mb": 100.0,
            "intern_size": 50, "established": PEERS, "flaps_total": flaps,
            "msgs_sent_total": 1000 + elapsed * 50, "max_prefix_exceeded_total": 0,
            "readyz_code": 200, "readyz_ms": 5.0,
            "registration_pending_oldest_sec": 0, "allocated_mb": 90.0,
        })
    return rows


def slope_rows(rss=lambda late: 100.0, allocated=lambda late: 90.0):
    """Six hours of samples; each memory column is a function of the hours
    since 4.5 h, where the late window starts. Only the memory gates are
    meant to be read from such a run."""
    rows = []
    for elapsed in range(0, 21601, 30):
        late = max(0.0, elapsed / 3600 - 4.5)
        rows.append({**smoke_rows()[-1], "timestamp": ts(elapsed), "elapsed_sec": elapsed,
                     "rss_mb": rss(late), "allocated_mb": allocated(late)})
    return rows


def rss_jump(late):
    """A 60 MB step half an hour before the end."""
    return 100.0 if late < 1 else 160.0


def snapshots(values_by_snapshot):
    """One gzip member per snapshot, as the runner appends them."""
    blob = b""
    for index, values in enumerate(values_by_snapshot):
        body = f"# snapshot {ts(index * 90)} elapsed_sec={index * 90}\n"
        body += "# TYPE bgp_messages_sent_total counter\n"
        for peer, value in values.items():
            body += f'bgp_messages_sent_total{{peer="{peer}",type="update"}} {value}\n'
        body += "bgp_session_flaps_total 0\n"
        blob += gzip.compress(body.encode())
    return blob


CLEAN_SNAPSHOTS = snapshots([
    {"127.1.0.1": 10, "127.1.0.2": 10},
    {"127.1.0.1": 20, "127.1.0.2": 15},
    {"127.1.0.1": 30, "127.1.0.2": 15},
])


def management_jsonl(meta, *, failure=None, peer=None):
    start = meta["measured_start_monotonic"] - 0.1
    end = meta["measured_end_monotonic"] + 0.1
    intervals = {
        op: meta["management_metrics_interval_sec"] if op == "metrics"
        else meta["management_doctor_interval_sec"] if op == "doctor"
        else meta["management_cli_interval_sec"]
        for op in OPERATIONS
    }
    identity = {"evpn_peer": peer or meta["management_evpn_peer"]}
    records = [{
        "record": "start", "started_monotonic": start, "operations": list(OPERATIONS),
        "interval_seconds": intervals, "timeout_seconds": meta["management_timeout_sec"],
        "peer_count": meta["peers"], **identity,
    }]
    counts = {}
    digest = hashlib.sha256(b"{}").hexdigest()
    for op in OPERATIONS:
        count = int((end - start - 0.1) // intervals[op]) + 1
        counts[op] = count
        for index in range(count):
            due = start + index * intervals[op]
            records.append({
                "record": "operation", "scheduled_monotonic": due,
                "started_monotonic": due + 0.001, "completed_monotonic": due + 0.002,
                "operation": op, "duration_ms": 1.0,
                "exit": 200 if op == "metrics" else 0,
                "result": failure[1] if failure and failure[0] == op else "ok",
                "bytes": 2, "sha256": digest,
            })
    records.append({
        "record": "summary", "started_monotonic": start,
        "stop_requested_monotonic": end - 0.05, "completed_monotonic": end,
        "completed_unix": T0.timestamp() + end, "operation": "summary",
        "duration_ms": (end - start) * 1000, "exit": 0, "result": "clean_sigterm",
        "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest(), "signal": "SIGTERM",
        "scheduled": counts, "completed": counts,
        "missed": {op: 0 for op in OPERATIONS}, "interval_seconds": intervals,
        "timeout_seconds": meta["management_timeout_sec"], "peer_count": meta["peers"],
        **identity,
    })
    return b"".join((json.dumps(r) + "\n").encode() for r in records)


def ts_us(elapsed):
    return (T0 + timedelta(seconds=elapsed)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def daemon_record(message, elapsed, **fields):
    return (json.dumps({
        "timestamp": ts_us(elapsed), "level": "INFO", "target": "rustbgpd",
        "fields": {"message": message, **fields},
    }) + "\n").encode()


DEFERRED = "outbound channel full \u2014 EVPN update deferred"
DAEMON_BANNER = (
    b"\n  rustbgpd 0.69.0 | AS 65000 | router-id 10.0.0.1\n"
    b"  |- 12 peers (12 eBGP)\n"
    b"  |- 2 named policies\n"
    b"  |- grpc: unix:///tmp/flagship/grpc.sock\n"
    b"  |- metrics: http://127.0.0.1:9179/metrics\n\n"
)
CLEAN_DAEMON = DAEMON_BANNER + daemon_record("daemon ready", 70) + daemon_record(
    "BGP NOTIFICATION", 200000, direction="received", code=6, subcode=2)


def run_analyzer(rows=None, cycles=None, meta=None, management=None,
                 snapshots_blob=CLEAN_SNAPSHOTS, daemon=CLEAN_DAEMON, fields=FIELDS,
                 probe=None, min_slope_seconds=0, meta_bytes=None):
    meta = smoke_meta() if meta is None else meta
    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp)
        with (run_dir / "samples.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(smoke_rows() if rows is None else rows)
        (run_dir / "cycles.log").write_text(
            "\n".join(smoke_cycles() if cycles is None else cycles) + "\n")
        if meta_bytes is not None:
            (run_dir / "run.json").write_bytes(meta_bytes)
        else:
            (run_dir / "run.json").write_text(json.dumps(meta))
        (run_dir / "management-plane-load.jsonl").write_bytes(
            management_jsonl(meta) if management is None else management)
        if snapshots_blob is not None:
            (run_dir / "metrics-snapshots.txt.gz").write_bytes(snapshots_blob)
        (run_dir / "rustbgpd.log").write_bytes(daemon)
        if probe is not None:
            (run_dir / "probe.jsonl").write_bytes(probe)
        command = ["python3", str(ANALYZER), str(run_dir)]
        if min_slope_seconds is not None:
            command += ["--min-slope-seconds", str(min_slope_seconds)]
        result = subprocess.run(
            command, text=True, capture_output=True, check=False,
        )
    payload = json.loads(result.stdout) if result.stdout else None
    return result, payload


class EvpnRrAnalyzerContracts(unittest.TestCase):
    def assert_only_failure(self, gate, **kwargs):
        result, payload = run_analyzer(**kwargs)
        self.assertEqual(result.returncode, 1, result.stderr)
        failed = sorted(k for k, g in payload["gates"].items() if not g["pass"])
        self.assertEqual(failed, [gate], json.dumps(payload["gates"], indent=1))
        return payload["gates"][gate]

    def test_clean_smoke_run_passes_every_gate(self):
        # The short smoke evaluates slopes with the minimum window overridden.
        result, payload = run_analyzer()
        self.assertEqual(result.returncode, 0, payload)
        self.assertEqual(set(payload["gates"]), {
            "min_samples", "msgs_sent_monotone", "readyz", "rss_peak_mb",
            "allocated_late_slope_per_hour", "intern_late_slope_per_hour", "no_abort",
            "outbound_registration_wait", "reload_accounting", "session_floor", "flap_accounting", "flap_budget",
            "max_prefix_flat", "evpn_convergence", "evpn_terminal_receipt",
            "evpn_sessions_not_lost", "sent_counters_monotone",
            "evpn_deferral_recovery", "daemon_log",
            "management_evidence", "management_lifetime", "management_operations",
            "management_completion", "management_cadence", "management_failures",
            "management_availability", "management_doctor",
        })
        self.assertTrue(all(g["pass"] for g in payload["gates"].values()))

    def test_session_dip_outside_flap_window_fails(self):
        rows = smoke_rows()
        rows[6]["established"] = PEERS - 1  # elapsed 180: no flap window covers it
        self.assert_only_failure("session_floor", rows=rows)

    def test_two_clients_down_inside_flap_window_fails(self):
        rows = smoke_rows()
        rows[2]["established"] = PEERS - 2  # elapsed 60: inside flap 1's window
        self.assert_only_failure("session_floor", rows=rows)

    def test_one_client_down_inside_flap_window_passes(self):
        rows = smoke_rows()
        rows[2]["established"] = PEERS - 1
        result, payload = run_analyzer(rows=rows)
        self.assertEqual(result.returncode, 0, payload["gates"]["session_floor"])

    def test_reload_without_completion_fails(self):
        self.assert_only_failure("reload_accounting",
                                 cycles=smoke_cycles(drop=("reload 2 complete",)))

    def test_flap_that_never_came_back_fails(self):
        result, payload = run_analyzer(cycles=smoke_cycles(drop=("n=3 client=3 up",)))
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["flap_accounting"]
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["value"]["executed"], 2)
        # The daemon still counted three flaps against two completed ones.
        self.assertFalse(payload["gates"]["flap_budget"]["pass"])

    def test_flap_of_client_zero_fails(self):
        cycles = [line.replace("n=1 client=1 ", "n=1 client=0 ") for line in smoke_cycles()]
        self.assert_only_failure("flap_accounting", cycles=cycles)

    def test_counter_reset_cannot_hide_a_flap(self):
        rows = smoke_rows()
        rows[3]["flaps_total"] += 1
        self.assert_only_failure("flap_budget", rows=rows)

    def test_unplanned_daemon_flap_breaks_exact_budget(self):
        rows = smoke_rows()
        for row in rows[4:]:
            row["flaps_total"] += 1
        self.assert_only_failure("flap_budget", rows=rows)

    def test_short_default_run_fails_closed_on_unevaluated_slope_gates(self):
        result, payload = run_analyzer(min_slope_seconds=None)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(payload["slope_window_evaluated"])
        for name in ("allocated_late_slope_per_hour", "intern_late_slope_per_hour"):
            self.assertFalse(payload["gates"][name]["pass"])
            self.assertIn("not evaluated", payload["gates"][name]["note"])

    def test_missing_banner_fails_closed(self):
        raw = daemon_record("daemon ready", 70) + daemon_record(
            "BGP NOTIFICATION", 200000, direction="received", code=6, subcode=2)
        result, payload = run_analyzer(daemon=raw)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(payload["gates"]["daemon_log"]["pass"])
        self.assertIn("missing startup banner",
                      payload["gates"]["daemon_log"]["value"]["examples"])
        self.assertEqual(payload["verdict"], "fail")

    def test_nonfinite_and_single_point_allocated_slope_windows_fail(self):
        spec = importlib.util.spec_from_file_location("evpn_rr_analyzer", ANALYZER)
        analyzer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(analyzer)
        flat = [{"elapsed_sec": t, "allocated_mb": 90.0}
                for t in range(240, 14641, 120)]
        gate = analyzer.allocated_slope_gate(flat, 3600)
        self.assertTrue(gate["pass"])
        self.assertEqual(gate["value"], 0.0)
        same_time = [{"elapsed_sec": 100, "allocated_mb": 90.0} for _ in range(3)]
        gate = analyzer.allocated_slope_gate(same_time, 0)
        self.assertFalse(gate["pass"])
        self.assertIn("not finite", gate["note"])
        gate = analyzer.allocated_slope_gate(same_time[:1], 0)
        self.assertFalse(gate["pass"])
        self.assertIn("not evaluated", gate["note"])

    def test_leak_in_allocated_memory_fails(self):
        result, payload = run_analyzer(rows=slope_rows(allocated=lambda late: 90.0 + 20.0 * late))
        self.assertEqual(result.returncode, 1, result.stderr)
        gate = payload["gates"]["allocated_late_slope_per_hour"]
        self.assertFalse(gate["pass"])
        self.assertAlmostEqual(gate["value"], 20.0)

    def test_late_window_of_exactly_the_minimum_is_evaluated(self):
        spec = importlib.util.spec_from_file_location("evpn_rr_analyzer", ANALYZER)
        analyzer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(analyzer)
        # In hours, this window of 3600 s comes out a little too short.
        rows = [{"elapsed_sec": t, "allocated_mb": 90 + 20 * t / 3600}
                for t in range(240, 14641, 120)]
        gate = analyzer.allocated_slope_gate(rows, 3600)
        self.assertAlmostEqual(gate["value"], 20)
        self.assertFalse(gate["pass"])

    def test_late_rss_jump_with_flat_allocated_memory_passes_and_is_reported(self):
        _, payload = run_analyzer(rows=slope_rows(rss=rss_jump))
        self.assertEqual(payload["gates"]["allocated_late_slope_per_hour"]["value"], 0.0)
        self.assertTrue(payload["gates"]["allocated_late_slope_per_hour"]["pass"])
        self.assertTrue(payload["gates"]["rss_peak_mb"]["pass"])
        self.assertNotIn("rss_late_slope_per_hour", payload["gates"])
        self.assertGreater(payload["rss_late_slope_per_hour"], 10.0)

    def test_run_recorded_without_allocated_memory_keeps_the_rss_slope_gate(self):
        _, payload = run_analyzer(rows=slope_rows(rss=rss_jump), fields=FIELDS[:-1])
        self.assertFalse(payload["gates"]["rss_late_slope_per_hour"]["pass"])
        self.assertNotIn("allocated_late_slope_per_hour", payload["gates"])

    def test_missing_allocated_sample_is_an_input_error(self):
        for value in ("", "nan", "inf", "0.0", "-1"):
            rows = smoke_rows()
            rows[3]["allocated_mb"] = value
            result, payload = run_analyzer(rows=rows)
            self.assertEqual(result.returncode, 2, repr(value))
            self.assertIn("row 5: invalid allocated_mb", result.stderr)
            self.assertIsNone(payload)

    def test_rss_peak_uses_the_scenario_ceiling(self):
        rows = smoke_rows()
        rows[4]["rss_mb"] = 3500.0  # above scenario 10's 3072 MB, below 4096
        result, payload = run_analyzer(rows=rows)
        self.assertEqual(result.returncode, 0, payload["gates"]["rss_peak_mb"])
        rows[4]["rss_mb"] = 4096.0
        gate = self.assert_only_failure("rss_peak_mb", rows=rows)
        self.assertEqual(gate["limit"], 4096.0)

    def test_registration_wait_above_the_bound_fails(self):
        rows = smoke_rows()
        rows[3]["registration_pending_oldest_sec"] = 300
        result, payload = run_analyzer(rows=rows)
        gate = payload["gates"]["outbound_registration_wait"]
        self.assertEqual(result.returncode, 0, gate)
        self.assertEqual(gate["value"]["max_seconds"], 300)
        # Seeded: a lost registration keeps ageing past the bound.
        for index, wait in ((6, 240), (7, 270), (8, 301)):
            rows[index]["registration_pending_oldest_sec"] = wait
        gate = self.assert_only_failure("outbound_registration_wait", rows=rows)
        self.assertEqual(gate["limit"], 300)
        self.assertEqual(gate["value"]["max_seconds"], 301)

    def test_spurious_max_prefix_latch_fails(self):
        rows = smoke_rows()
        rows[5]["max_prefix_exceeded_total"] = 1
        self.assert_only_failure("max_prefix_flat", rows=rows)

    def test_one_client_missing_one_reflected_route_fails(self):
        cycles = smoke_cycles(epoch_over={7: {"min_live": EXPECTED - 1, "converged": 0}})
        gate = self.assert_only_failure("evpn_convergence", cycles=cycles)
        self.assertIn("epoch 7", gate["value"]["defects"][0])

    def test_reflected_foreign_route_fails_even_when_counts_match(self):
        cycles = smoke_cycles(epoch_over={4: {"invalid": 1}})
        self.assert_only_failure("evpn_convergence", cycles=cycles)

    def test_self_reflected_route_fails_even_when_counts_match(self):
        cycles = smoke_cycles(epoch_over={6: {"self_reflected": 1}})
        gate = self.assert_only_failure("evpn_convergence", cycles=cycles)
        self.assertIn("self_reflected=1", gate["value"]["defects"][0])
        receipt = [line.replace(" self_reflected=0", " self_reflected=1")
                   if "evpn_receipt" in line else line for line in smoke_cycles()]
        self.assert_only_failure("evpn_terminal_receipt", cycles=receipt)

    def deferrals(self, *elapsed):
        records = b"".join(
            daemon_record(DEFERRED, e, peer=f"127.1.0.{i + 2}")
            for i, e in enumerate(elapsed))
        return (DAEMON_BANNER + daemon_record("daemon ready", 1) + records
                + daemon_record("BGP NOTIFICATION", 200000,
                                direction="received", code=6, subcode=2))

    def test_deferrals_followed_by_exact_epochs_pass_and_are_reported(self):
        result, payload = run_analyzer(daemon=self.deferrals(15, 15, 95))
        self.assertEqual(result.returncode, 0, payload["gates"])
        gate = payload["gates"]["evpn_deferral_recovery"]
        self.assertEqual(gate["value"]["count"], 3)
        self.assertEqual(gate["value"]["first"], ts(15))
        self.assertEqual(gate["value"]["last"], ts(95))
        self.assertEqual(gate["value"]["peers"], 3)
        # Epoch 2 (logged at 30) and epoch 6 (logged at 110) are the checks.
        self.assertEqual(gate["value"]["checked_by_epochs"], [2, 6])

    def test_deferral_then_missing_route_fails(self):
        cycles = smoke_cycles(epoch_over={6: {"min_live": EXPECTED - 1, "converged": 0}})
        result, payload = run_analyzer(cycles=cycles, daemon=self.deferrals(95))
        self.assertEqual(result.returncode, 1)
        gate = payload["gates"]["evpn_deferral_recovery"]
        self.assertFalse(gate["pass"])
        self.assertIn("epoch 6", gate["value"]["unrecovered"][0]["reason"])

    def test_deferral_then_stale_withdrawal_fails(self):
        cycles = smoke_cycles(epoch_over={6: {"max_live": EXPECTED + 1, "converged": 0}})
        result, payload = run_analyzer(cycles=cycles, daemon=self.deferrals(95))
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["evpn_deferral_recovery"]["pass"])

    def test_deferral_without_a_later_epoch_check_fails(self):
        gate = self.assert_only_failure(
            "evpn_deferral_recovery", daemon=self.deferrals(235))
        self.assertIn("no later epoch", gate["value"]["unrecovered"][0]["reason"])

    def checked_by(self, *deferred, cycles=None):
        result, payload = run_analyzer(cycles=cycles, daemon=self.deferrals(*deferred))
        return result, payload["gates"]["evpn_deferral_recovery"]

    def test_check_before_the_deferral_never_proves_recovery_despite_a_later_copy(self):
        # Epoch 5's check ran at 89.5 and the runner copied it into
        # cycles.log at 90, after a deferral at 89.7: only epoch 6 proves it.
        result, gate = self.checked_by(89.7)
        self.assertEqual(result.returncode, 0, gate)
        self.assertEqual(gate["value"]["checked_by_epochs"], [6])

    def test_check_strictly_after_the_deferral_proves_recovery(self):
        result, gate = self.checked_by(89.4)
        self.assertEqual(result.returncode, 0, gate)
        self.assertEqual(gate["value"]["checked_by_epochs"], [5])

    def test_check_at_the_same_instant_is_not_proof(self):
        _, gate = self.checked_by(89.5)
        self.assertEqual(gate["value"]["checked_by_epochs"], [6])

    def test_epoch_without_driver_check_time_is_not_proof(self):
        cycles = [
            " ".join(part for part in line.split(" ") if not part.startswith("check_wall_us="))
            for line in smoke_cycles()
        ]
        result, payload = run_analyzer(cycles=cycles, daemon=self.deferrals(15))
        self.assertEqual(result.returncode, 1)
        # Missing driver check times also fail the convergence gate closed.
        self.assertFalse(payload["gates"]["evpn_convergence"]["pass"])
        gate = payload["gates"]["evpn_deferral_recovery"]
        self.assertFalse(gate["pass"])
        self.assertIn("no later epoch", gate["value"]["unrecovered"][0]["reason"])

    def test_teardown_deferrals_are_reported_but_not_gated(self):
        result, payload = run_analyzer(daemon=self.deferrals(200001))
        self.assertEqual(result.returncode, 0, payload["gates"])
        value = payload["gates"]["evpn_deferral_recovery"]["value"]
        self.assertEqual((value["count"], value["teardown_excluded"]), (0, 1))

    def test_unreadable_daemon_log_fails_the_deferral_gate_closed(self):
        result, payload = run_analyzer(daemon=b'{"not json\n')
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["evpn_deferral_recovery"]["pass"])

    def test_missing_epoch_line_fails(self):
        cycles = smoke_cycles(drop=("evpn_epoch n=5 ",))
        self.assert_only_failure("evpn_convergence", cycles=cycles)

    def test_convergence_over_cap_fails(self):
        cycles = smoke_cycles(epoch_over={2: {"converge_ms": 60001}})
        self.assert_only_failure("evpn_convergence", cycles=cycles)

    def test_skipped_churn_fails(self):
        cycles = smoke_cycles(epoch_over={5: {"churn_events": 0}})
        self.assert_only_failure("evpn_convergence", cycles=cycles)

    def test_missing_terminal_receipt_fails(self):
        self.assert_only_failure("evpn_terminal_receipt",
                                 cycles=smoke_cycles(drop=("evpn_receipt",)))

    def test_lost_session_fails(self):
        cycles = smoke_cycles(extra=("evpn_session_lost client=4 wall_us=9",))
        self.assert_only_failure("evpn_sessions_not_lost", cycles=cycles)

    def test_per_peer_sent_counter_reset_fails_while_aggregate_grows(self):
        blob = snapshots([
            {"127.1.0.1": 10, "127.1.0.2": 10},
            {"127.1.0.1": 40, "127.1.0.2": 3},
        ])
        gate = self.assert_only_failure("sent_counters_monotone", snapshots_blob=blob)
        self.assertEqual(gate["value"]["decreases"][0]["to"], 3.0)

    def test_nonfinite_sent_counter_cannot_hide_a_reset(self):
        blob = snapshots([{"127.1.0.1": 10}, {"127.1.0.1": "NaN"}, {"127.1.0.1": 2}])
        self.assert_only_failure("sent_counters_monotone", snapshots_blob=blob)

    def test_duplicate_sent_counter_fails_closed(self):
        blob = gzip.compress(
            b"# snapshot 0\n"
            b'bgp_messages_sent_total{peer="127.1.0.1"} 10\n'
            b'bgp_messages_sent_total{peer="127.1.0.1"} 20\n'
            b"bgp_session_flaps_total 0\n"
        ) + gzip.compress(
            b"# snapshot 1\n"
            b'bgp_messages_sent_total{peer="127.1.0.1"} 30\n'
            b"bgp_session_flaps_total 0\n"
        )
        gate = self.assert_only_failure("sent_counters_monotone",
                                        snapshots_blob=blob)
        self.assertIn("duplicate sent counter", gate["value"]["error"])

    def test_duplicate_run_json_member_is_input_error(self):
        result, _ = run_analyzer(meta_bytes=b'{"peers": 12, "peers": 12}')
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_vanished_sent_series_fails(self):
        blob = snapshots([{"127.1.0.1": 10, "127.1.0.2": 10}, {"127.1.0.1": 20}])
        self.assert_only_failure("sent_counters_monotone", snapshots_blob=blob)

    def test_missing_or_single_snapshot_evidence_fails_closed(self):
        for blob in (None, snapshots([{"127.1.0.1": 1}]), b"not gzip",
                     snapshots([{}, {}])):
            with self.subTest(blob=blob if blob is None else len(blob)):
                self.assert_only_failure("sent_counters_monotone", snapshots_blob=blob)

    def test_management_identity_must_be_client_zero(self):
        meta = smoke_meta(management_evpn_peer="127.1.0.2")
        result, payload = run_analyzer(meta=meta)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not client 0",
                      payload["gates"]["management_evidence"]["value"]["errors"][0])

    def test_failed_evpn_view_read_fails(self):
        meta = smoke_meta()
        management = management_jsonl(meta, failure=("evpn_advertised", "route"))
        self.assert_only_failure("management_failures", management=management)

    def test_unicast_operation_set_is_rejected(self):
        meta = smoke_meta()
        raw = management_jsonl(meta).replace(b"evpn_received", b"rib_prefix")
        result, payload = run_analyzer(management=raw)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(payload["gates"]["management_evidence"]["pass"])

    def test_missing_metadata_is_an_input_error(self):
        for key in ("planned_epochs", "expected_per_client", "planned_flaps"):
            with self.subTest(key=key):
                meta = smoke_meta()
                del meta[key]
                result, _ = run_analyzer(meta=meta)
                self.assertEqual(result.returncode, 2)


REFLECTOR_FIELDS = [*FIELDS, "livez_code", "livez_ms", "log_drops", "refresh_stale"]


def reflector_cycles(checks=(40, 120, 200)):
    """Three rounds. The runner copies each round's lines together."""
    lines = []
    for n, check in enumerate(checks, 1):
        copied = int(check) + 1
        replay = (50, 40, 0)[n - 1]
        for i, name in enumerate((
                "churn", "late", "home", "away", "back", "sticky", "rtc_off", "rtc_return", "rtc_on",
                "deny", "permit", "pending", "expired", "clear", "gr_replay", "gr_restore",
                "llgr_replay", "llgr_restore")):
            if name in ("late", "rtc_return", "gr_replay", "llgr_replay"):
                index, client = {"late": (1, 11), "rtc_return": (2, 6),
                                 "gr_replay": (3, 1), "llgr_replay": (4, 2)}[name]
                flap = f"evpn_flap n={(n - 1) * 4 + index} client={client}"
                lines.append(cline(copied, f"{flap} down wall_us={wall_us(check - 2)}"))
                lines.append(cline(copied, f"{flap} up wall_us={wall_us(check - 1)} reestablish_ms=1000"))
            if name in ("deny", "permit"):
                reload = 2 * n - int(name == "deny")
                lines.extend(cline(copied, f"reload {reload} {state}") for state in ("issued", "complete"))
            extra = {
                "churn": " plain=1 enhanced=1 paused_ms=1000 slow_cycles=2 writer_bytes=1 "
                         "refreshed_ms=1",
                "late": " eor=1",
                "rtc_return": " eor=1",
                "gr_replay": f" stale=50 replay={replay} eor=1",
                "llgr_replay": f" stale=50 replay={replay} eor=1",
            }.get(name, "")
            lines.append(cline(copied, f"evpn_step n={n} step={name} receivers={PEERS} "
                               f"check_wall_us={wall_us(check) - (18 - i) * 1000} "
                               f"converge_ms={10_500 if name == 'expired' else 1}{extra}"))
        lines.append(cline(copied, epoch_line(n, check_wall_us=wall_us(check), flap_client=11,
                                              reload=2 * n, churn_events=20 * PEERS)))
    lines.append(cline(240, receipt_line(epochs=3, converged_epochs=3, flaps=12, reloads=6)))
    return lines


def probe_record(event, t, seconds=0.01, **fields):
    return (json.dumps({"event": event, "t": T0.timestamp() + t, "start": T0.timestamp() + t - seconds,
                        "seconds": seconds, **fields}) + "\n").encode()


PROBE_TIMES = range(1, 241)


def probe_records(waits=PROBE_TIMES, ready=PROBE_TIMES):
    return (b"".join(probe_record("wait", t, seen=True) for t in waits)
            + b"".join(probe_record("readyz", t) for t in ready))


def reflector_run():
    meta = smoke_meta(reflector_version=1, epoch_sec=80, planned_epochs=3,
                      flap_every=1, reload_every=1, planned_flaps=12, planned_reloads=6)
    rows = smoke_rows()
    for row in rows:
        elapsed = row["elapsed_sec"]
        row.update(established=PEERS + 2, livez_code=200, livez_ms=2.0, log_drops=0,
                   refresh_stale=5 if elapsed == 30 else 0,
                   flaps_total=4 * sum(elapsed >= t for t in (40, 120, 200)))
    return dict(meta=meta, cycles=reflector_cycles(), rows=rows, fields=REFLECTOR_FIELDS,
                management=management_jsonl({**meta, "peers": PEERS + 2}), probe=probe_records())


class ReflectorContracts(unittest.TestCase):
    def failure(self, gate, **over):
        result, payload = run_analyzer(**{**reflector_run(), **over})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(payload["gates"][gate]["pass"], gate)
        return payload["gates"][gate]

    def test_complete_three_round_rotation(self):
        run = reflector_run()
        run["rows"][4].update(established=PEERS + 1, livez_ms=1000)
        result, payload = run_analyzer(**run)
        self.assertEqual(result.returncode, 0, payload or result.stderr)
        self.assertEqual(payload["gates"]["progress"]["value"]["longest_gap_sec"], 80)

    def test_final_table_has_the_same_deadline_as_each_step(self):
        for ms, status in ((10000, 0), (10001, 1)):
            run = reflector_run()
            run["cycles"] = [line.replace("converge_ms=412", f"converge_ms={ms}")
                             if "evpn_epoch n=2 " in line else line for line in run["cycles"]]
            result, payload = run_analyzer(**run)
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertEqual(payload["gates"]["evpn_convergence"]["pass"], status == 0)

    def test_rss_ceiling_follows_the_current_rounds(self):
        rows = reflector_run()["rows"]
        rows[4]["rss_mb"] = 1700.0
        self.assertEqual(self.failure("rss_peak_mb", rows=rows)["limit"], 1700.0)

    def test_version_cannot_be_stripped_or_unknown(self):
        for evidence in (dict(probe=b""), dict(cycles=reflector_cycles())):
            result, _ = run_analyzer(**evidence)
            self.assertEqual(result.returncode, 2)
            self.assertIn("reflector_version", result.stderr)
        for edits in (dict(reflector_version=True), dict(reflector_version=2), dict(flap_every=3),
                      dict(reload_every=2), dict(planned_reloads=3), dict(planned_flaps=3),
                      dict(expected_per_client=EXPECTED - 1), dict(peers=11),
                      dict(planned_epochs=2, epoch_sec=120, planned_flaps=8, planned_reloads=4)):
            with self.subTest(edits=edits):
                run = reflector_run()
                run["meta"].update(edits)
                result, _ = run_analyzer(**run)
                self.assertEqual(result.returncode, 2)

    def test_round_must_check_each_step_once_in_order(self):
        lines = reflector_cycles()
        i = next(i for i, line in enumerate(lines) if "n=2 step=away " in line)
        for replacement in ([], [lines[i], lines[i]], [lines[i].replace("away", "home")]):
            self.failure("evpn_steps", cycles=lines[:i] + replacement + lines[i + 1:])
        lines[i], lines[i + 1] = lines[i + 1], lines[i]
        self.failure("evpn_steps", cycles=lines)

    def test_flaps_and_reloads_must_run_before_the_step_that_checks_them(self):
        # Each kind of record stays in its own order here.
        for event, step in (("n=5 client=11 up", "n=2 step=late "), ("n=5 client=11 down", "n=2 step=churn "),
                            ("reload 3 complete", "n=2 step=deny "), ("reload 4 issued", "n=2 step=deny ")):
            with self.subTest(event=event):
                lines = reflector_cycles()
                a, b = (next(i for i, line in enumerate(lines) if text in line) for text in (event, step))
                lines.insert(b, lines.pop(a))
                self.failure("evpn_steps", cycles=lines)

    def test_step_evidence_is_checked_each_round(self):
        for which, before, after in (
                ("n=1 step=churn ", "plain=1", "plain=0"),
                ("n=2 step=churn ", "enhanced=1", ""),
                ("n=3 step=churn ", "paused_ms=1000", "paused_ms=999"),
                ("n=2 step=churn ", "slow_cycles=2", "slow_cycles=1"),
                ("n=1 step=churn ", "writer_bytes=1", "writer_bytes=0"),
                ("n=3 step=churn ", "writer_bytes=1", ""),
                ("n=2 step=churn ", "refreshed_ms=1", "refreshed_ms=10001"),
                ("n=3 step=churn ", "refreshed_ms=1", "refreshed_ms=2"),
                ("n=1 step=expired ", "converge_ms=10500", "converge_ms=8999"),
                ("n=2 step=expired ", "converge_ms=10500", "converge_ms=20001"),
                ("n=1 step=churn ", "refreshed_ms=1", ""),
                ("n=3 step=late ", "eor=1", "eor=0"),
                ("n=2 step=rtc_return ", "eor=1", ""),
                ("n=1 step=gr_replay ", "stale=50", "stale=49"),
                ("n=2 step=llgr_replay ", "replay=40", "replay=50"),
                ("n=3 step=gr_replay ", "replay=0", "replay=40"),
                ("n=1 step=llgr_replay ", "eor=1", ""),
                ("n=1 step=sticky ", "receivers=12", "receivers=11"),
                ("n=3 step=pending ", "n=3", "n=2"),
                ("n=1 step=rtc_on ", "converge_ms=1", "converge_ms=10001"),
                ("n=1 step=churn ", "converge_ms=1", "converge_ms=10001"),
                ("n=2 step=permit ", "converge_ms=1", "converge_ms=-1"),
                ("n=2 step=back ", "check_wall_us=", "other="),
                ("n=3 step=expired ", "check_wall_us=", "check_wall_us=0 other="),
                ("n=2 step=home ", "check_wall_us=", f"check_wall_us={wall_us(125)} other=")):
            with self.subTest(which=which, before=before):
                lines = [line.replace(before, after) if which in line else line for line in reflector_cycles()]
                self.failure("evpn_steps", cycles=lines)

    def test_log_copy_delay_cannot_extend_the_flap_window(self):
        run = reflector_run()
        run["rows"][5]["established"] = PEERS + 1  # +150s; last recovery +119s, copied +121s
        self.failure("session_floor", **run)

    def test_current_flap_requires_a_driver_time(self):
        lines = [line.replace("down wall_us=", "down other=") for line in reflector_cycles()]
        result, _ = run_analyzer(**{**reflector_run(), "cycles": lines})
        self.assertEqual(result.returncode, 2)

    def test_flap_time_must_be_inside_the_measured_run(self):
        lines = [re.sub(r"(evpn_flap n=1 client=11 down) wall_us=\d+", r"\1 wall_us=1",
                        line) for line in reflector_cycles()]
        self.assertNotEqual(lines, reflector_cycles())
        result, _ = run_analyzer(**{**reflector_run(), "cycles": lines})
        self.assertEqual(result.returncode, 2)

    def test_flap_interval_must_fit_the_recovery_bound(self):
        lines = reflector_cycles()
        for index, line in enumerate(lines):
            if "evpn_flap n=11 client=1 down" in line:
                lines[index] = re.sub(r"wall_us=\d+", f"wall_us={wall_us(0)}", line)
            elif "evpn_flap n=11 client=1 up" in line:
                lines[index] = re.sub(r"wall_us=\d+", f"wall_us={wall_us(201)}", line)
        self.failure("flap_accounting", cycles=lines)

    def test_flap_time_after_a_small_clock_step_is_accepted(self):
        lines = reflector_cycles()
        indices = [i for i, line in enumerate(lines) if "evpn_flap" in line][:2]
        for index, offset in zip(indices, (1_000_000, 1_500_000)):
            stamp = re.search(r"^\[[^\]]+\]", lines[index]).group(0)
            copied = datetime.fromisoformat(stamp[1:-1]).replace(tzinfo=timezone.utc)
            wall = int((copied.timestamp() + 1) * 1_000_000) + offset - 1_000_000
            lines[index] = re.sub(r"wall_us=\d+", f"wall_us={wall}", lines[index])
        result, payload = run_analyzer(**{**reflector_run(), "cycles": lines})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(payload["gates"]["flap_accounting"]["pass"])

    def test_invalid_or_ambiguous_cycle_evidence(self):
        for replacement in ("plain=1.5", "plain=0 plain=1"):
            lines = [line.replace("plain=1", replacement) for line in reflector_cycles()]
            result, _ = run_analyzer(**{**reflector_run(), "cycles": lines})
            self.assertEqual(result.returncode, 2)

    def test_exact_schedule_and_multiplicity(self):
        for old, new in (("n=5 client=11 ", "n=5 client=3 "), ("n=11 client=1 ", "n=11 client=2 "),
                         ("reload 4 issued", "reload 3 issued")):
            lines = [line.replace(old, new) for line in reflector_cycles()]
            self.failure("evpn_steps", cycles=lines)
        for event in ("n=3 client=1 down", "reload 5 complete"):
            lines = reflector_cycles()
            i = next(i for i, line in enumerate(lines) if event in line)
            lines.insert(i, lines[i])
            self.failure("evpn_steps", cycles=lines)
        for old, new in (("churn_events=240", "churn_events=220"), ("flap_client=11", "flap_client=1"),
                         ("reload=4", "reload=2")):
            lines = [line.replace(old, new) for line in reflector_cycles()]
            self.failure("evpn_convergence", cycles=lines)

    def test_wall_clock_progress_including_edges_and_short_run(self):
        for checks in ((141, 170, 200), (40, 181, 200), (20, 60, 99)):
            gate = self.failure("progress", cycles=reflector_cycles(checks))
            self.assertEqual(gate["value"]["longest_gap_sec"], 141)
        rows = reflector_run()["rows"]
        rows[-1]["elapsed_sec"] = 239
        self.failure("progress", rows=rows)
        rows[-1].update(elapsed_sec=240, timestamp=ts(239))
        self.failure("progress", rows=rows)
        meta = reflector_run()["meta"]
        meta["measured_end_monotonic"] -= 1
        self.failure("progress", meta=meta)

    def test_progress_rejects_runtime_beyond_one_epoch_of_slack(self):
        rows = reflector_run()["rows"]
        rows[-1]["elapsed_sec"] = "321"
        rows[-1]["timestamp"] = ts(321)
        gate = self.failure("progress", rows=rows)
        self.assertFalse(gate["pass"])
        self.assertEqual(gate["limit"]["elapsed_at_most"], 320)

    def test_probe_peers_are_part_of_wire_and_management_counts(self):
        rows = reflector_run()["rows"]
        rows[0]["established"] = PEERS + 1
        self.failure("session_floor", rows=rows)
        rows[0]["established"] = PEERS + 2
        rows[4]["established"] = PEERS
        self.failure("session_floor", rows=rows)
        self.failure("management_evidence", management=management_jsonl(reflector_run()["meta"]))

    def test_probe_evidence_missing_malformed_or_reports_failure(self):
        for fault in (None, b"{", b'{"event":"wait","event":"readyz"}\n',
                      probe_record("loss", 10), probe_record("finding", 10),
                      probe_record("wait", 10, seconds=float("nan"), seen=True)):
            with self.subTest(fault=fault):
                self.failure("probe_evidence", probe=None if fault is None else probe_records() + fault)
        self.failure("unrelated_client", probe=probe_records(waits=[]))
        self.failure("probe_readyz", probe=probe_records(ready=[]))

    def test_probe_seen_and_latency_limits(self):
        for extra in ({}, {"seen": False}, {"seen": 1}, {"seen": True, "seconds": 1.0001}):
            self.failure("unrelated_client", probe=probe_records() + probe_record("wait", 240.1, **extra))
        self.failure("probe_readyz", probe=probe_records() + probe_record("readyz", 240.1, 1.0001))
        # Three slow waits in 240 are enough to move the 99th percentile.
        for seconds in (0.25, 0.2501):
            probe = probe_records(waits=range(1, 238)) + b"".join(
                probe_record("wait", t, seconds, seen=True) for t in (238, 239, 240))
            result, payload = run_analyzer(**{**reflector_run(), "probe": probe})
            self.assertEqual(payload["gates"]["unrelated_client"]["p99"], seconds)
            self.assertEqual(result.returncode, int(seconds > 0.25))

    def test_probe_gap_bound_includes_both_edges_and_each_series(self):
        for hole in (range(1, 11), range(101, 111), range(230, 241)):
            times = [t for t in range(1, 241) if t not in hole]
            self.failure("unrelated_client", probe=probe_records(waits=times))
            self.failure("probe_readyz", probe=probe_records(ready=times))
        result, payload = run_analyzer(**{**reflector_run(), "probe": probe_records(range(10, 240, 10), range(10, 240, 10))})
        self.assertEqual(result.returncode, 0, payload or result.stderr)

    def test_liveness_drops_and_final_refresh_sweep(self):
        for field, value, gate in (("livez_code", 503, "livez"), ("livez_ms", 1000.1, "livez"),
                                   ("log_drops", 1, "log_drops"), ("refresh_stale", 1, "refresh_stale")):
            rows = reflector_run()["rows"]
            rows[-1 if field == "refresh_stale" else 1][field] = value
            self.failure(gate, rows=rows)

    def test_no_legacy_fallback_for_missing_current_samples(self):
        for field in ("allocated_mb", "livez_code", "livez_ms", "log_drops", "refresh_stale"):
            run = reflector_run()
            run["fields"] = [f for f in REFLECTOR_FIELDS if f != field]
            result, _ = run_analyzer(**run)
            self.assertEqual(result.returncode, 2)
            self.assertIn(field, result.stderr)


if __name__ == "__main__":
    unittest.main()
