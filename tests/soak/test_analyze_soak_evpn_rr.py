#!/usr/bin/env python3
"""Load-bearing gate contracts for the EVPN route-reflector soak analyzer.

Every scenario-specific gate gets a plausible broken run that must fail."""

import csv
import gzip
import hashlib
import importlib.util
import json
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
            lines.append(cline(start, f"evpn_flap n={k} client={client} down wall_us=1"))
            lines.append(cline(start + 1, (
                f"evpn_flap n={k} client={client} up wall_us=2 reestablish_ms=900")))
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
CLEAN_DAEMON = daemon_record("daemon ready", 70) + daemon_record(
    "BGP NOTIFICATION", 200000, direction="received", code=6, subcode=2)


def run_analyzer(rows=None, cycles=None, meta=None, management=None,
                 snapshots_blob=CLEAN_SNAPSHOTS, daemon=CLEAN_DAEMON, fields=FIELDS):
    meta = smoke_meta() if meta is None else meta
    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp)
        with (run_dir / "samples.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(smoke_rows() if rows is None else rows)
        (run_dir / "cycles.log").write_text(
            "\n".join(smoke_cycles() if cycles is None else cycles) + "\n")
        (run_dir / "run.json").write_text(json.dumps(meta))
        (run_dir / "management-plane-load.jsonl").write_bytes(
            management_jsonl(meta) if management is None else management)
        if snapshots_blob is not None:
            (run_dir / "metrics-snapshots.txt.gz").write_bytes(snapshots_blob)
        (run_dir / "rustbgpd.log").write_bytes(daemon)
        result = subprocess.run(
            ["python3", str(ANALYZER), str(run_dir)],
            text=True, capture_output=True, check=False,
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

    def test_unplanned_daemon_flap_breaks_exact_budget(self):
        rows = smoke_rows()
        for row in rows[4:]:
            row["flaps_total"] += 1
        self.assert_only_failure("flap_budget", rows=rows)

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
        return daemon_record("daemon ready", 1) + records + daemon_record(
            "BGP NOTIFICATION", 200000, direction="received", code=6, subcode=2)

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


if __name__ == "__main__":
    unittest.main()
