#!/usr/bin/env python3
"""Post-hoc analyzer for the route-server flagship soak.

Reads samples.csv + cycles.log + run.json + rustbgpd.log and
management-plane-load.jsonl emitted by
run-soak-rs-flagship.sh and emits a JSON verdict against the
precommitted gates in docs/soaks/soak-acceptance-gates.md (scenario 10):

  - minimum sample count (>= 0.9 x soak_seconds / sample_interval)
  - session floor: every post-warmup sample fully Established, except the
    one planned teardown inside a trip or recovery window
  - reload accounting exact: issued == barrier-verified complete,
    complete >= 0.9 x planned
  - trip accounting exact: executed == planned, full evidence chain per
    cycle (breach counter, hold-down countdown, bounded re-establish,
    headroom sanity), zero unexpected latch-offs
  - exceeded-counter exact: final bgp_max_prefix_exceeded_total == trips
  - flap budget exact: session-flap delta == trips + 3 per live round
  - counter monotonicity: bgp_messages_sent_total never decreases
  - readyz availability: fewer than 3 consecutive samples that miss
    200 within 250 ms; counts and first 20 breaches reported either way;
    missing observations fail closed
  - management-plane load brackets the measured window, retains every
    operation, completes >= 90% of scheduled probes, and splits non-ok
    results into two classes:
      * correctness (`management_failures`, `management_doctor`): zero
        tolerance. Any wrong, inconsistent or invalid answer, any doctor
        check red for a reason other than a transient availability error,
        and every invalid ok result. A non-ok CLI record's bounded stderr
        excerpt, when present, is carried into the reported failures, as
        are a nonzero doctor exit's saved report file and red check names.
      * availability (`management_availability`): a probe timeout, a CLI
        that exits with gRPC UNAVAILABLE or DEADLINE_EXCEEDED
        (`Error: temporarily unavailable` / `Error: deadline exceeded`), or
        a doctor report whose only red non-peer check is `daemon.healthy`
        failing its health RPC with UNAVAILABLE or DEADLINE_EXCEEDED.
        Judged like readyz; the bars, fixed before any replay:
          - 2 consecutive misses of one operation fail (doctor runs, each
            5 s CLI query and /metrics alike);
          - a miss whose [start, completion] does not overlap a reload
            window fails; so does a miss that cannot be placed on the wall
            clock. A reload window runs from `reload N issued` in
            cycles.log to the later of `reload N complete` and the
            daemon's SIGHUP settlement (`runtime config settlement
            settled`, kind sighup, in rustbgpd.log, before the next reload
            is issued), plus a 10 s margin;
          - more than 3 misses of one operation per run fail (the
            scenario is a 24 h run: at most 3 per 24 h per operation).
        Every miss is listed with timestamp, operation, result and the
        reload it overlapped, whether tolerated or not. `/readyz` and the
        doctor health RPC share the peer-manager probe, so each readyz
        breach also names the reload window (same definition) it fell in;
        the readyz pass rule above is unchanged.
  - management cadence: every missed probe slot falls inside a reload
    window [issued - 2 s, complete + 2 s] from cycles.log and no window
    holds more than 2 missed slots per operation; a miss outside every
    window, a third miss in one window, a schedule that drifts off the
    interval grid, or a miss that cannot be placed on the wall clock
    (summary without completed_unix) fails
  - outbound registration wait: the maximum sampled
    bgp_rib_outbound_registration_pending_oldest_seconds is recorded and
    must not exceed 300 s
  - RSS peak ceiling; late-window RSS/intern slope (evaluated only when
    the late window spans >= --min-slope-seconds)
  - no ABORT record in cycles.log
  - complete daemon JSON log, no ERROR records; WARN counts reported

Stdlib only. Exit code 0 on pass, 1 on any gate failure, 2 on
harness/input error.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import sys
from datetime import datetime, timezone
from itertools import zip_longest
from pathlib import Path
from typing import Optional

from flagship_daemon_log import analyze_daemon_log
from flagship_live import session_gates
from management_plane_load import doctor_failed_checks
from soak_evidence import (
    check_csv_columns,
    check_nonnegative,
    check_time_order,
    strict_json_loads,
)

REQUIRED = {
    "timestamp", "elapsed_sec", "rss_mb", "intern_size", "established",
    "flaps_total", "msgs_sent_total", "max_prefix_exceeded_total",
    "readyz_code", "readyz_ms", "registration_pending_oldest_sec",
}
COUNTERS = {
    "intern_size", "established", "flaps_total", "msgs_sent_total",
    "max_prefix_exceeded_total", "readyz_code",
    "registration_pending_oldest_sec",
}

RSS_PEAK_LIMIT_MB = 3072.0
RSS_LATE_SLOPE_LIMIT = 10.0     # MB/h over the late window
INTERN_LATE_SLOPE_LIMIT = 100.0  # entries/h over the late window
READYZ_MS_LIMIT = 250.0
# The RIB's oldest Established-but-unregistered outbound registration wait
# (bgp_rib_outbound_registration_pending_oldest_seconds). A deferred
# registration clears in seconds once queued imports drain; the bound matches
# the BgpPeerOutboundUnregistered alert's five-minute hold, so only a
# registration that is stuck or lost exceeds it. A soak gate only: the
# daemon's readiness does not use it.
REGISTRATION_WAIT_LIMIT_SEC = 300
# This scenario borrows Kubernetes readiness probes' failureThreshold default
# of 3. Its 30 s sampling interval and 250 ms latency limit are separate soak
# acceptance choices, not Kubernetes probe semantics. Three samples span at
# least 60 s, permitting longer outages than the default 10 s probe interval.
# The endpoint remains unchanged; isolated breaches are still reported.
READYZ_CONSECUTIVE_LIMIT = 3
REESTABLISH_GRACE_SEC = 60
# The engine polls for the teardown, so its clock starts a little late. Older
# receipts have only whole-second log stamps, which can read 1 s short.
TRIP_SLACK_SEC = 1
MANAGEMENT_OPERATIONS = (
    "metrics", "neighbor", "policy_stats", "rib_prefix", "doctor",
)
MANAGEMENT_RECORD_LIMIT = 4096
# Optional on non-ok CLI records only; older evidence without it stays valid.
# Each retained stderr byte decodes to at most one character.
MANAGEMENT_STDERR_EXCERPT_LIMIT = 512
# Optional on nonzero-exit doctor records only: the saved stdout report's file
# name and the bounded red configuration check names the driver parsed from it.
DOCTOR_OUTPUT_RE = re.compile(r"^doctor-report-[0-9]{4,}\.json$")
DOCTOR_FAILED_CHECKS_MAX = 4
DOCTOR_CHECK_NAME_CHARS = 64
# A missed management probe slot is tolerated only inside a reload window
# (cycles.log issued - grace .. complete + grace) and at most this many per
# window per operation; operator reads get deadlines, not priority over the
# reload commit.
RELOAD_WINDOW_GRACE_SEC = 2.0
RELOAD_WINDOW_MISS_LIMIT = 2
# Availability misses (see the module docstring): readyz-style tolerance for
# transient UNAVAILABLE / deadline errors, never for wrong answers.
AVAILABILITY_CONSECUTIVE_LIMIT = 2
AVAILABILITY_RELOAD_MARGIN_SEC = 10.0
AVAILABILITY_BUDGET_PER_OPERATION = 3
# rbgp's stderr for a gRPC UNAVAILABLE or DEADLINE_EXCEEDED status
# (crates/cli/src/error.rs), and doctor's daemon.healthy detail when its
# health RPC fails with either (tonic's Status Display).
CLI_AVAILABILITY_RE = re.compile(
    r"^Error: (?:temporarily unavailable|deadline exceeded)\b"
)
DOCTOR_HEALTH_AVAILABILITY_RE = re.compile(
    r"^health RPC failed: code: '(?:The service is currently unavailable"
    r"|Deadline expired before operation could complete)'"
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

CYCLE_RE = re.compile(
    r"^\[(?P<ts>[0-9T:\-]+Z)\] (?P<body>.*)$"
)


def safe_float(value: str | None) -> Optional[float]:
    if value is None or value in ("", "NaN", "nan"):
        return None
    try:
        parsed = float(value)
    except ValueError:
        return None
    return parsed if math.isfinite(parsed) else None


def safe_int(value: str | None) -> Optional[int]:
    f = safe_float(value)
    if f is None or not f.is_integer():
        return None
    return int(f)


def parse_ts(value: str) -> float:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    ).timestamp()


def finite_number(value: object) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    parsed = float(value)
    return parsed if math.isfinite(parsed) else None


def expected_management_route_prefix(routes_per_peer: object) -> Optional[str]:
    """Recompute stub 1's first /24 using reloadstall's Rust mapping."""
    if (
        isinstance(routes_per_peer, bool)
        or not isinstance(routes_per_peer, int)
        or routes_per_peer <= 0
    ):
        return None
    first = 20 + (routes_per_peer >> 16)
    if first > 255:
        return None
    second = (routes_per_peer >> 8) & 0xFF
    third = routes_per_peer & 0xFF
    return f"{first}.{second}.{third}.0/24"


def route_prefix_identity(meta: dict) -> tuple[dict, list[str]]:
    """The route-server soak's management identity: stub 1's first route."""
    expected_prefix = meta.get("management_route_prefix")
    derived_prefix = expected_management_route_prefix(meta.get("routes_per_peer"))
    errors = []
    if derived_prefix is None:
        errors.append(
            "run metadata routes_per_peer cannot map to a management route prefix"
        )
    elif expected_prefix != derived_prefix:
        errors.append(
            "run metadata management route prefix mismatches stub 1 first route"
        )
    identity = {"route_prefix": expected_prefix}
    if meta.get("neighbor_churn"):
        identity["neighbor_churn"] = True
    return identity, errors


def doctor_availability_detail(run_dir: Optional[str], record: dict) -> Optional[str]:
    """The `daemon.healthy` detail when the saved report's only red non-peer
    check is a health RPC that failed UNAVAILABLE or DEADLINE_EXCEEDED.

    Anything else, including an unreadable report or one whose length or
    SHA-256 differs from the operation record, stays a correctness failure."""
    if run_dir is None or record.get("failed_checks") != ["daemon.healthy"]:
        return None
    # The record's bytes/sha256 fingerprint the doctor's whole stdout, which
    # the driver saves verbatim below its 4 MiB cap: only that exact report
    # may excuse the failure.
    try:
        raw = (Path(run_dir) / record["doctor_output"]).read_bytes()
        if (len(raw) != record["bytes"]
                or hashlib.sha256(raw).hexdigest() != record["sha256"]):
            return None
        report = strict_json_loads(raw)
    except (OSError, ValueError):
        return None
    if doctor_failed_checks(report) != ["daemon.healthy"]:
        return None
    detail = next(
        check.get("detail") for check in report["checks"]
        if check["name"] == "daemon.healthy" and check["status"] == "fail"
    )
    if isinstance(detail, str) and DOCTOR_HEALTH_AVAILABILITY_RE.match(detail):
        return detail
    return None


def availability_miss(record: dict, run_dir: Optional[str]) -> Optional[dict]:
    """Extra listing fields for a transient availability miss, or None for a
    correctness failure."""
    result = record["result"]
    if result == "timeout":
        return {}
    if result == "cli_exit" and CLI_AVAILABILITY_RE.match(
        record.get("stderr_excerpt", "")
    ):
        return {}
    if result == "doctor_check_failed":
        detail = doctor_availability_detail(run_dir, record)
        if detail is not None:
            return {"detail": detail[:256]}
    return None


def availability_reload_windows(cycles: dict, margin: float) -> dict[int, tuple[float, float]]:
    """Availability reload windows (wall clock): `reload N issued` to the
    later of `reload N complete` and any daemon SIGHUP settlement before the
    next reload is issued, plus `margin`. Shared by the readyz annotation
    and the management availability gate."""
    issued = sorted(cycles["reload_issued"].items(), key=lambda item: item[1])
    settled = cycles.get("sighup_settled", [])
    windows = {}
    for position, (n, start) in enumerate(issued):
        if n not in cycles["reload_complete"]:
            continue
        following = (issued[position + 1][1] if position + 1 < len(issued)
                     else math.inf)
        end = max([cycles["reload_complete"][n],
                   *(t for t in settled if start <= t < following)])
        windows[n] = (start, end + margin)
    return dict(sorted(windows.items()))


def utc_iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")


def analyze_management_load(
    raw: bytes, meta: dict, first_shutdown: object, cycles: dict,
    operations_set: tuple[str, ...] = MANAGEMENT_OPERATIONS,
    identity_check=route_prefix_identity,
    run_dir: Optional[str] = None,
) -> dict:
    """Validate bounded JSONL evidence without trusting its terminal summary.

    `operations_set` and `identity_check` let another soak (the EVPN RR soak)
    reuse these gates with its own operation set and identity fields.
    `run_dir` locates saved doctor reports; without it every red doctor
    report is a correctness failure."""
    schema_errors: list[str] = []
    failures: list[dict] = []
    misses: list[dict] = []
    starts: list[dict] = []
    summaries: list[dict] = []
    operations: dict[str, list[dict]] = {
        operation: [] for operation in operations_set
    }

    if not raw.endswith(b"\n"):
        schema_errors.append("JSONL does not end with a complete record")
    lines = raw.splitlines(keepends=True)
    records: list[dict] = []
    for line_number, encoded in enumerate(lines, 1):
        if len(encoded) > MANAGEMENT_RECORD_LIMIT:
            schema_errors.append(f"line {line_number}: record exceeds bound")
            continue
        try:
            record = strict_json_loads(encoded)
        except (UnicodeDecodeError, ValueError):
            schema_errors.append(f"line {line_number}: malformed JSON")
            continue
        if not isinstance(record, dict):
            schema_errors.append(f"line {line_number}: record is not an object")
            continue
        if any(key in record for key in ("payload", "stdout", "stderr")):
            schema_errors.append(f"line {line_number}: retained response payload")
        records.append(record)
        kind = record.get("record")
        if kind == "start":
            starts.append(record)
        elif kind == "summary":
            summaries.append(record)
        elif kind == "operation":
            operation = record.get("operation")
            if operation not in operations:
                schema_errors.append(
                    f"line {line_number}: unknown operation {operation!r}"
                )
                continue
            scheduled = finite_number(record.get("scheduled_monotonic"))
            started = finite_number(record.get("started_monotonic"))
            completed = finite_number(record.get("completed_monotonic"))
            duration = finite_number(record.get("duration_ms"))
            byte_count = record.get("bytes")
            if (
                scheduled is None or started is None or completed is None
                or duration is None or duration < 0
                or not scheduled <= started <= completed
                or abs(duration - (completed - started) * 1000) > 2.0
                or isinstance(byte_count, bool)
                or not isinstance(byte_count, int) or byte_count < 0
                or not isinstance(record.get("sha256"), str)
                or SHA256_RE.fullmatch(record["sha256"]) is None
                or not isinstance(record.get("result"), str)
                or (record.get("exit") is not None
                    and (isinstance(record["exit"], bool)
                         or not isinstance(record["exit"], int)))
                or ("stderr_excerpt" in record
                    and (operation == "metrics" or record["result"] == "ok"
                         or not isinstance(record["stderr_excerpt"], str)
                         or len(record["stderr_excerpt"])
                         > MANAGEMENT_STDERR_EXCERPT_LIMIT))
                or ("doctor_output" in record
                    and (operation != "doctor" or record.get("exit") in (0, None)
                         or not isinstance(record["doctor_output"], str)
                         or DOCTOR_OUTPUT_RE.fullmatch(record["doctor_output"])
                         is None))
                or ("failed_checks" in record
                    and (record["result"] != "doctor_check_failed"
                         or "doctor_output" not in record
                         or not isinstance(record["failed_checks"], list)
                         or not 0 < len(record["failed_checks"])
                         <= DOCTOR_FAILED_CHECKS_MAX
                         or not all(
                             isinstance(name, str)
                             and 0 < len(name) <= DOCTOR_CHECK_NAME_CHARS
                             for name in record["failed_checks"]
                         )))
            ):
                schema_errors.append(
                    f"line {line_number}: invalid bounded operation record"
                )
                continue
            operations[operation].append(record)
            if record["result"] != "ok":
                failure = {
                    "operation": operation,
                    "result": record["result"],
                    "exit": record.get("exit"),
                }
                for field in ("stderr_excerpt", "doctor_output", "failed_checks"):
                    if field in record:
                        failure[field] = record[field]
                transient = availability_miss(record, run_dir)
                if transient is None:
                    failures.append(failure)
                else:
                    misses.append({
                        **failure, **transient,
                        "index": len(operations[operation]) - 1,
                        "started_monotonic": started,
                        "completed_monotonic": completed,
                    })
            elif operation == "metrics" and record.get("exit") != 200:
                failures.append({
                    "operation": operation,
                    "result": "invalid_http_success",
                    "exit": record.get("exit"),
                })
            elif operation != "metrics" and record.get("exit") not in (
                (0, 2) if operation == "doctor" else (0,)
            ):
                failures.append({
                    "operation": operation,
                    "result": "invalid_cli_success",
                    "exit": record.get("exit"),
                })
            elif byte_count == 0:
                failures.append({
                    "operation": operation,
                    "result": "empty_success",
                    "exit": record.get("exit"),
                })
        else:
            schema_errors.append(f"line {line_number}: unknown record type {kind!r}")

    if len(starts) != 1:
        schema_errors.append(f"expected one start record, found {len(starts)}")
    if len(summaries) != 1:
        schema_errors.append(f"expected one terminal summary, found {len(summaries)}")
    if records and records[0].get("record") != "start":
        schema_errors.append("start record is not first")
    if records and records[-1].get("record") != "summary":
        schema_errors.append("terminal summary is not last")

    expected_intervals = {
        operation: meta.get(
            "management_metrics_interval_sec" if operation == "metrics"
            else "management_doctor_interval_sec" if operation == "doctor"
            else "management_cli_interval_sec"
        )
        for operation in operations_set
    }
    expected_timeout = meta.get("management_timeout_sec")
    expected_peers = meta.get("peers")
    identity, identity_errors = identity_check(meta)
    schema_errors.extend(identity_errors)
    for operation, interval in expected_intervals.items():
        parsed = finite_number(interval)
        if parsed is None or parsed <= 0:
            schema_errors.append(
                f"run metadata has invalid {operation} interval"
            )
    parsed_timeout = finite_number(expected_timeout)
    if parsed_timeout is None or parsed_timeout <= 0:
        schema_errors.append("run metadata has invalid management timeout")
    if (
        isinstance(expected_peers, bool) or not isinstance(expected_peers, int)
        or expected_peers <= 0
    ):
        schema_errors.append("run metadata has invalid peer cardinality")
    started_at = None
    # Older drivers start every worker at load start and record no phases.
    phase_offsets = {operation: 0.0 for operation in operations_set}
    summary_end = None
    summary_end_unix = None
    stop_requested = None
    summary_scheduled = {operation: 0 for operation in operations_set}
    summary_completed = {operation: 0 for operation in operations_set}
    summary_missed = {operation: 0 for operation in operations_set}

    if len(starts) == 1:
        start = starts[0]
        started_at = finite_number(start.get("started_monotonic"))
        if (
            started_at is None
            or start.get("operations") != list(operations_set)
            or start.get("interval_seconds") != expected_intervals
            or start.get("timeout_seconds") != expected_timeout
            or start.get("peer_count") != expected_peers
            or any(start.get(key) != value for key, value in identity.items())
        ):
            schema_errors.append("start record does not match run metadata")
        recorded_phases = start.get("phase_offset_seconds", phase_offsets)
        if not isinstance(recorded_phases, dict) or set(recorded_phases) != set(
            operations_set
        ):
            schema_errors.append("start record has invalid phase offsets")
        else:
            for operation in operations_set:
                offset = finite_number(recorded_phases[operation])
                interval = finite_number(expected_intervals[operation])
                if offset is None or offset < 0 or (
                    interval is not None and offset >= interval
                ):
                    schema_errors.append(
                        f"start record has invalid {operation} phase offset"
                    )
                else:
                    phase_offsets[operation] = offset

    if len(summaries) == 1:
        summary = summaries[0]
        summary_start = finite_number(summary.get("started_monotonic"))
        stop_requested = finite_number(summary.get("stop_requested_monotonic"))
        summary_end = finite_number(summary.get("completed_monotonic"))
        summary_end_unix = finite_number(summary.get("completed_unix"))
        duration = finite_number(summary.get("duration_ms"))
        if (
            summary_start is None or stop_requested is None
            or summary_end is None or duration is None
            or not summary_start <= stop_requested <= summary_end
            or abs(duration - (summary_end - summary_start) * 1000) > 2.0
            or summary.get("operation") != "summary"
            or summary.get("exit") != 0
            or summary.get("result") != "clean_sigterm"
            or summary.get("signal") != "SIGTERM"
            or summary.get("bytes") != 0
            or SHA256_RE.fullmatch(str(summary.get("sha256", ""))) is None
            or summary.get("interval_seconds") != expected_intervals
            or summary.get("timeout_seconds") != expected_timeout
            or summary.get("peer_count") != expected_peers
            or any(summary.get(key) != value for key, value in identity.items())
            or started_at is None or abs(summary_start - started_at) > 0.001
        ):
            schema_errors.append("terminal summary is invalid or mismatches metadata")
        for field, target in (
            ("scheduled", summary_scheduled),
            ("completed", summary_completed),
            ("missed", summary_missed),
        ):
            value = summary.get(field)
            if not isinstance(value, dict) or set(value) != set(operations_set):
                schema_errors.append(f"terminal summary has invalid {field} counts")
                continue
            for operation in operations_set:
                count = value[operation]
                if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                    schema_errors.append(
                        f"terminal summary has invalid {field}.{operation}"
                    )
                else:
                    target[operation] = count

    count_mismatches = []
    coverage = {}
    cadence_defects = []
    cadence_misses = {}
    # Wall-clock anchor for placing monotonic schedule slots against the
    # UTC reload markers in cycles.log.
    clock_offset = (
        summary_end_unix - summary_end
        if summary_end_unix is not None and summary_end is not None else None
    )
    reload_windows = {
        n: (issued - RELOAD_WINDOW_GRACE_SEC,
            cycles["reload_complete"][n] + RELOAD_WINDOW_GRACE_SEC)
        for n, issued in cycles["reload_issued"].items()
        if n in cycles["reload_complete"]
    }
    for operation in operations_set:
        observed = len(operations[operation])
        if summary_completed[operation] != observed:
            count_mismatches.append(
                f"{operation}: summary completed={summary_completed[operation]} "
                f"observed={observed}"
            )
        if summary_scheduled[operation] != (
            summary_completed[operation] + summary_missed[operation]
        ):
            count_mismatches.append(f"{operation}: scheduled != completed + missed")
        scheduled = summary_scheduled[operation]
        ratio = observed / scheduled if scheduled else 0.0
        coverage[operation] = {
            "scheduled": scheduled,
            "completed": observed,
            "ratio": ratio,
        }
        missed_slots: list[float] = []
        per_reload: dict[int, int] = {}
        outside: list[float] = []
        interval = finite_number(expected_intervals.get(operation))
        if started_at is not None and stop_requested is not None and interval and interval > 0:
            schedules = [
                finite_number(record.get("scheduled_monotonic"))
                for record in operations[operation]
            ]
            if schedules and schedules[0] is not None:
                if abs(schedules[0] - started_at - phase_offsets[operation]) > 0.002:
                    cadence_defects.append(
                        f"{operation}: first schedule does not match its recorded phase offset"
                    )
                # The driver advances `due` by exactly `interval`, so a gap of
                # k intervals means k - 1 skipped slots; anything off that
                # grid is drift the driver cannot produce.
                drift = False
                for previous, current in zip(schedules, schedules[1:]):
                    if previous is None or current is None:
                        drift = True
                        continue
                    steps = round((current - previous) / interval)
                    if steps < 1 or abs((current - previous) - steps * interval) > 0.002:
                        drift = True
                        continue
                    missed_slots.extend(
                        previous + step * interval for step in range(1, steps)
                    )
                if drift:
                    cadence_defects.append(f"{operation}: scheduled interval drift")
            if len(missed_slots) != summary_missed[operation]:
                cadence_defects.append(
                    f"{operation}: summary missed={summary_missed[operation]} "
                    f"observed={len(missed_slots)}"
                )
            if missed_slots and clock_offset is None:
                cadence_defects.append(
                    f"{operation}: missed slots cannot be placed on the wall "
                    "clock (summary lacks completed_unix)"
                )
            for slot in missed_slots if clock_offset is not None else ():
                wall = slot + clock_offset
                hit = next(
                    (n for n, (lo, hi) in reload_windows.items() if lo <= wall <= hi),
                    None,
                )
                if hit is None:
                    outside.append(slot)
                else:
                    per_reload[hit] = per_reload.get(hit, 0) + 1
            if outside:
                cadence_defects.append(
                    f"{operation}: {len(outside)} missed slots outside every "
                    "reload window"
                )
            over = {n: c for n, c in per_reload.items() if c > RELOAD_WINDOW_MISS_LIMIT}
            if over:
                cadence_defects.append(
                    f"{operation}: more than {RELOAD_WINDOW_MISS_LIMIT} missed "
                    f"slots in reload window(s) {sorted(over)}"
                )
            active_lifetime = stop_requested - started_at - phase_offsets[operation]
            expected_floor = max(
                1,
                math.floor(max(0.0, active_lifetime - 0.1) / interval) + 1,
            )
            if scheduled < expected_floor:
                cadence_defects.append(
                    f"{operation}: scheduled={scheduled} expected>={expected_floor}"
                )
        cadence_misses[operation] = {
            "missed": len(missed_slots),
            "per_reload": {str(n): per_reload[n] for n in sorted(per_reload)},
            "outside_windows": outside[:20],
        }

    # Availability misses: placed on the wall clock like missed slots, each
    # judged against reload windows, adjacency and the per-operation budget.
    availability_windows = availability_reload_windows(cycles, AVAILABILITY_RELOAD_MARGIN_SEC)
    availability_violations: list[str] = []
    listed_misses: list[dict] = []
    misses_per_operation = {operation: 0 for operation in operations_set}
    streaks: dict[str, tuple[int, int]] = {}
    for miss in misses:
        operation = miss["operation"]
        misses_per_operation[operation] += 1
        entry = {
            key: value for key, value in miss.items()
            if key not in ("index", "started_monotonic", "completed_monotonic")
        }
        reload = None
        if clock_offset is None:
            entry["timestamp"] = None
            availability_violations.append(
                f"{operation}: miss cannot be placed on the wall clock "
                "(summary lacks completed_unix)"
            )
        else:
            lo = miss["started_monotonic"] + clock_offset
            hi = miss["completed_monotonic"] + clock_offset
            entry["timestamp"] = utc_iso(lo)
            reload = next(
                (n for n, (start, end) in availability_windows.items()
                 if lo <= end and hi >= start),
                None,
            )
            if reload is None:
                availability_violations.append(
                    f"{operation}: miss at {entry['timestamp']} outside every "
                    "reload window"
                )
        entry["reload"] = reload
        previous_index, length = streaks.get(operation, (-2, 0))
        length = length + 1 if miss["index"] == previous_index + 1 else 1
        streaks[operation] = (miss["index"], length)
        if length == AVAILABILITY_CONSECUTIVE_LIMIT:
            availability_violations.append(
                f"{operation}: {AVAILABILITY_CONSECUTIVE_LIMIT} consecutive "
                f"misses ending at {entry['timestamp']}"
            )
        listed_misses.append(entry)
    for operation, count in misses_per_operation.items():
        if count > AVAILABILITY_BUDGET_PER_OPERATION:
            availability_violations.append(
                f"{operation}: {count} misses exceed the budget of "
                f"{AVAILABILITY_BUDGET_PER_OPERATION}"
            )

    measured_start = finite_number(meta.get("measured_start_monotonic"))
    measured_end = finite_number(meta.get("measured_end_monotonic"))
    finish_release = finite_number(meta.get("engine_finish_release_monotonic"))
    first_shutdown = finite_number(first_shutdown)
    last_operation = max(
        (record["completed_monotonic"]
         for group in operations.values() for record in group), default=None,
    )
    brackets = (
        started_at is not None and stop_requested is not None
        and summary_end is not None
        and measured_start is not None and measured_end is not None
        and started_at <= measured_start <= measured_end
        <= stop_requested <= summary_end
        and finish_release is not None and summary_end <= finish_release
        and last_operation is not None and last_operation <= summary_end
        and summary_end_unix is not None and first_shutdown is not None
        and summary_end_unix < first_shutdown
    )

    return {
        "management_evidence": {
            "value": {"errors": schema_errors[:20], "count_mismatches": count_mismatches},
            "pass": not schema_errors and not count_mismatches,
        },
        "management_lifetime": {
            "value": {
                "load_start": started_at,
                "measured_start": measured_start,
                "measured_end": measured_end,
                "stop_requested": stop_requested,
                "load_end": summary_end,
                "last_operation_completed": last_operation,
                "engine_finish_release": finish_release,
                "load_end_unix": summary_end_unix,
                "engine_first_shutdown_unix": first_shutdown,
            },
            "pass": brackets,
        },
        "management_operations": {
            "value": {operation: len(records) for operation, records in operations.items()},
            "pass": all(operations[operation] for operation in operations_set),
        },
        "management_completion": {
            "value": coverage,
            "limit": 0.9,
            "pass": all(item["ratio"] >= 0.9 for item in coverage.values()),
        },
        "management_cadence": {
            "value": {"defects": cadence_defects, "operations": cadence_misses},
            "limit": RELOAD_WINDOW_MISS_LIMIT,
            "pass": not cadence_defects,
        },
        # Correctness: zero tolerance.
        "management_failures": {
            "value": {"count": len(failures), "first": failures[:20]},
            "pass": not failures,
        },
        # Availability: isolated in-reload misses are tolerated and listed.
        "management_availability": {
            "value": {
                "count": len(misses),
                "per_operation": misses_per_operation,
                "misses": listed_misses,
                "violations": availability_violations[:20],
                "limit_consecutive": AVAILABILITY_CONSECUTIVE_LIMIT,
                "limit_per_operation": AVAILABILITY_BUDGET_PER_OPERATION,
                "reload_margin_sec": AVAILABILITY_RELOAD_MARGIN_SEC,
            },
            "pass": not availability_violations,
        },
        # `rbgp doctor` is the only in-band assertion that the daemon's own
        # run context stayed sane for the whole window. A red check reaches
        # here as the driver's `doctor_check_failed` result: the driver runs
        # `rbgp --json doctor`, accepts its documented exit 2 ("bundle
        # written, at least one check red") as a report rather than a CLI
        # failure, and classifies the parsed report. A nonzero exit also saves
        # that report beside the evidence, and the failure names the file and
        # the red configuration checks. Per-peer session checks are
        # excluded there — the scenario trips the designated member on
        # purpose, and the session/flap/trip gates above measure peer health
        # exactly. This gate is the configuration verdict; a lone
        # `daemon.healthy` UNAVAILABLE/deadline miss is judged by
        # `management_availability` instead and only counted here.
        "management_doctor": {
            "value": {
                "attempts": len(operations["doctor"]),
                "failures": [
                    failure for failure in failures
                    if failure["operation"] == "doctor"
                ][:20],
                "availability_misses": misses_per_operation.get("doctor", 0),
            },
            "pass": bool(operations["doctor"]) and not any(
                failure["operation"] == "doctor" for failure in failures
            ),
        },
    }


def linreg(xs: list[float], ys: list[float]) -> float:
    if len(xs) < 2:
        return float("nan")
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return float("nan")
    return num / den


def parse_cycles(lines: list[str]) -> dict:
    """Structured view of cycles.log: reload issued/complete stamps by
    number, per-trip evidence, trip windows (epoch seconds), abort records."""
    reload_issued: dict[int, float] = {}
    reload_complete: dict[int, float] = {}
    # Keep the order and multiplicity that the timestamp maps discard.
    reload_events: list[str] = []
    live = []
    trips: dict[int, dict] = {}
    aborts: list[str] = []
    sample_scrape_failures = 0
    for raw in lines:
        m = CYCLE_RE.match(raw.strip())
        if not m:
            continue
        ts = parse_ts(m.group("ts"))
        body = m.group("body")
        if body.startswith("live_"):
            live.append(body)
            continue
        if body.startswith("sample scrape failed"):
            sample_scrape_failures += 1
            continue
        if body.startswith("ABORT:"):
            aborts.append(body)
            continue
        r = re.match(r"^reload (\d+) issued$", body)
        if r:
            reload_issued[int(r.group(1))] = ts
            reload_events.append(body)
            continue
        r = re.match(r"^reload (\d+) complete$", body)
        if r:
            reload_complete[int(r.group(1))] = ts
            reload_events.append(body)
            continue
        if body.startswith("churn "):
            reload_events.append(body)
            continue
        r = re.match(r"^trip (\d+) (.+)$", body)
        if not r:
            continue
        n = int(r.group(1))
        rest = r.group(2)
        trip = trips.setdefault(n, {})
        e = re.match(r"^(announce_over|torn_down|reestablished|reannounced)"
                     r"(?: wall_us=([0-9]{1,39}))?$", rest)
        if e:
            # Prefer the engine's own time: the runner can copy a line late.
            trip[e.group(1)] = int(e.group(2)) / 1_000_000 if e.group(2) else ts
            if e.group(1) in ("announce_over", "reestablished"):
                trip[e.group(1) + "_logged"] = ts
            if not e.group(2):
                trip["copied"] = True
        else:
            e = re.match(r"^exceeded_total=(\d+)$", rest)
            if e:
                trip["exceeded_total"] = int(e.group(1))
                continue
            e = re.match(r"^countdown_ms=(\d+) action=(\S+)$", rest)
            if e:
                trip["countdown_ms"] = int(e.group(1))
                trip["countdown_action"] = e.group(2)
                trip["countdown_logged"] = ts
                continue
            e = re.match(r"^complete usage=(\d+) limit=(\d+) headroom=(\d+)$", rest)
            if e:
                trip["complete"] = ts
                trip["usage"] = int(e.group(1))
                trip["limit"] = int(e.group(2))
                trip["headroom"] = int(e.group(3))
    return {
        "reload_issued": reload_issued,
        "reload_complete": reload_complete,
        "reload_events": reload_events,
        "live": live,
        "trips": trips,
        "aborts": aborts,
        "sample_scrape_failures": sample_scrape_failures,
    }


def check_trip(n: int, trip: dict, meta: dict, start: float, end: float) -> list[str]:
    """Evidence-chain defects for one trip cycle (empty = clean)."""
    defects = []
    if "live_rounds" in meta and "copied" in trip:
        defects.append("missing the engine's own time")
    events = ("announce_over", "torn_down", "reestablished", "reannounced", "complete")
    for key in events:
        if key not in trip:
            defects.append(f"missing {key}")
    times = [start, *(trip[key] for key in events if key in trip), end]
    if any(b < a - TRIP_SLACK_SEC for a, b in zip(times, times[1:])):
        defects.append("events out of order or outside the measured run")
    if trip.get("exceeded_total") != n:
        defects.append(
            f"exceeded_total={trip.get('exceeded_total')} expected {n}"
        )
    if trip.get("countdown_action") != "restart":
        defects.append(f"countdown action={trip.get('countdown_action')}")
    # The CLI observation and both copied markers use the runner's clock,
    # unlike the engine timestamps used below for the hold duration.
    if ("countdown_logged" in trip and "announce_over_logged" in trip and "reestablished_logged" in trip
            and not trip["announce_over_logged"] <= trip["countdown_logged"] <= trip["reestablished_logged"]):
        defects.append("countdown outside the observed trip")
    countdown = trip.get("countdown_ms")
    restart_ms = meta["trip_restart_seconds"] * 1000
    if countdown is None or not 0 < countdown <= restart_ms:
        defects.append(f"countdown_ms={countdown} outside (0, {restart_ms}]")
    if "torn_down" in trip and "reestablished" in trip:
        held = trip["reestablished"] - trip["torn_down"]
        bound = meta["trip_restart_seconds"] + REESTABLISH_GRACE_SEC
        if held > bound:
            defects.append(f"re-establish took {held:.0f}s > {bound}s bound")
        if held < meta["trip_restart_seconds"] - TRIP_SLACK_SEC:
            defects.append(f"re-established after {held:.1f}s, before the hold-down ended")
    if "usage" in trip:
        if trip["usage"] != meta["routes_per_peer"]:
            defects.append(f"usage={trip['usage']} != routes_per_peer")
        if trip["limit"] != meta["max_prefixes"]:
            defects.append(f"limit={trip['limit']} != max_prefixes")
        if trip["usage"] + trip["headroom"] != trip["limit"]:
            defects.append("usage + headroom != limit")
    return defects


def registration_wait_gate(rows: list[dict[str, str]],
                           elapsed: list[float]) -> dict:
    """Max sampled oldest-registration wait; FAIL above the bound."""
    waits = [int(float(r["registration_pending_oldest_sec"])) for r in rows]
    peak = max(range(len(waits)), key=waits.__getitem__)
    return {
        "value": {
            "max_seconds": waits[peak],
            "at_elapsed_sec": elapsed[peak],
            "samples_over_limit": sum(1 for w in waits
                                      if w > REGISTRATION_WAIT_LIMIT_SEC),
        },
        "limit": REGISTRATION_WAIT_LIMIT_SEC,
        "pass": waits[peak] <= REGISTRATION_WAIT_LIMIT_SEC,
    }


def analyze(rows: list[dict[str, str]], cycles: dict, meta: dict,
            min_slope_seconds: float) -> dict:
    planned_reloads = meta["planned_reloads"]
    planned_trips = meta["planned_trips"]
    grace = meta["sample_interval_sec"]

    trips = cycles["trips"]
    executed_trips = sorted(n for n, t in trips.items() if "complete" in t)
    trip_windows = [
        (t["announce_over"] - grace, t["reestablished"] + grace)
        for t in trips.values()
        if "announce_over" in t and "reestablished" in t
    ]

    # Per-row series.
    elapsed = [float(r["elapsed_sec"]) for r in rows]
    rss = [float(r["rss_mb"]) for r in rows]
    intern = [int(r["intern_size"]) for r in rows]
    msgs = [int(r["msgs_sent_total"]) for r in rows]
    exceeded = [int(r["max_prefix_exceeded_total"]) for r in rows]
    readyz_code = [int(r["readyz_code"]) for r in rows]
    readyz_ms = [float(r["readyz_ms"]) for r in rows]
    stamps = [parse_ts(r["timestamp"]) for r in rows]

    issued = len(cycles["reload_issued"])
    complete = len(cycles["reload_complete"])

    # The last sample can precede the end by an interval; two fail as a gap.
    end = stamps[-1] + 2 * grace
    trip_defects = {
        n: check_trip(n, trips.get(n, {}), meta, stamps[0], end)
        for n in range(1, planned_trips + 1)
    }
    trip_defects = {n: d for n, d in trip_defects.items() if d}

    monotone_breaks = sum(
        1 for a, b in zip(msgs, msgs[1:]) if b < a
    )
    readyz_bad = []
    readyz_windows = availability_reload_windows(cycles, AVAILABILITY_RELOAD_MARGIN_SEC)
    # The sampler drops the entire row after a failed metrics scrape. Such
    # probes are unknown, never healthy. A two-period gap also catches a
    # missing row without treating ordinary one-second scheduling drift as
    # lost evidence. Include the planned window edges.
    sample_boundaries = [0.0, *elapsed, max(elapsed[-1], meta["soak_seconds"])]
    observation_gaps = [
        {"from_sec": a, "to_sec": b}
        for a, b in zip(sample_boundaries, sample_boundaries[1:])
        if b - a >= 2 * grace
    ]
    readyz_longest_run = readyz_run = 0
    for index, (code, ms) in enumerate(zip(readyz_code, readyz_ms)):
        if index and elapsed[index] - elapsed[index - 1] >= 2 * grace:
            readyz_run = 0
        if code == 200 and ms <= READYZ_MS_LIMIT:
            readyz_run = 0
            continue
        readyz_run += 1
        readyz_longest_run = max(readyz_longest_run, readyz_run)
        readyz_bad.append({
            "elapsed_sec": elapsed[index],
            "code": code,
            "latency_ms": ms,
            # Status includes the sampler's 000 sentinel for curl failure;
            # latency means an HTTP 200 response exceeded the limit.
            "kind": "status" if code != 200 else "latency",
            "reload": next(
                (n for n, (lo, hi) in readyz_windows.items()
                 if lo <= stamps[index] <= hi),
                None,
            ),
        })

    peak_rss = max(rss) if rss else float("nan")

    # Late window: final 25 % of the elapsed span.
    span = elapsed[-1] if elapsed else 0.0
    late_start = 0.75 * span
    late = [(e, r, i2) for e, r, i2 in zip(elapsed, rss, intern)
            if e >= late_start]
    late_span = late[-1][0] - late[0][0] if len(late) >= 2 else 0.0
    slope_window = len(late) >= 2 and late_span >= min_slope_seconds
    rss_slope = linreg([e / 3600 for e, _, _ in late],
                       [r for _, r, _ in late]) if slope_window else None
    intern_slope = linreg([e / 3600 for e, _, _ in late],
                          [i2 for _, _, i2 in late]) if slope_window else None
    slope_evaluated = (
        slope_window
        and rss_slope is not None and math.isfinite(rss_slope)
        and intern_slope is not None and math.isfinite(intern_slope)
    )
    slope_note = (
        f"late window {late_span:.0f}s < {min_slope_seconds:.0f}s: "
        "not evaluated (precommitted for >= 24 h windows)"
        if not slope_window
        else "late-window slope is not finite: not evaluated"
    )

    expected_samples = 0.9 * meta["soak_seconds"] / meta["sample_interval_sec"]

    gates = {
        "min_samples": {
            "value": len(rows),
            "limit": expected_samples,
            "pass": len(rows) >= expected_samples,
        },
        **session_gates(meta, cycles["live"], rows, elapsed, stamps,
                        trips=len(executed_trips), trip_windows=trip_windows),
        "reload_accounting": {
            "value": {"issued": issued, "complete": complete,
                      "planned": planned_reloads},
            "pass": planned_reloads > 0 and issued == complete == planned_reloads
            and sorted(cycles["reload_issued"]) == list(range(1, planned_reloads + 1))
            and sorted(cycles["reload_complete"]) == list(range(1, planned_reloads + 1))
            and sum(event.endswith(" issued") for event in cycles["reload_events"])
            == planned_reloads
            and sum(event.endswith(" complete") for event in cycles["reload_events"])
            == planned_reloads,
        },
        "trip_accounting": {
            "value": {"executed": len(executed_trips),
                      "planned": planned_trips,
                      "defects": trip_defects},
            "pass": len(executed_trips) == planned_trips and not trip_defects,
        },
        "exceeded_exact": {
            "value": exceeded[-1] if exceeded else None,
            "limit": len(executed_trips),
            "pass": bool(exceeded) and exceeded[-1] == len(executed_trips),
        },
        "msgs_sent_monotone": {
            "value": {"breaks": monotone_breaks},
            "pass": monotone_breaks == 0,
        },
        "readyz": {
            "value": {
                "bad_samples": len(readyz_bad),
                "status_failures": sum(
                    1 for s in readyz_bad if s["kind"] == "status"),
                "latency_failures": sum(
                    1 for s in readyz_bad if s["kind"] == "latency"),
                "longest_consecutive": readyz_longest_run,
                "first": readyz_bad[:20],
                "in_reload_window": sum(
                    1 for s in readyz_bad if s["reload"] is not None),
                "limit_ms": READYZ_MS_LIMIT,
                "limit_consecutive": READYZ_CONSECUTIVE_LIMIT,
                "sample_scrape_failures": cycles["sample_scrape_failures"],
                "observation_gaps": observation_gaps[:20],
                "observation_gap_count": len(observation_gaps),
            },
            "pass": (readyz_longest_run < READYZ_CONSECUTIVE_LIMIT
                     and not cycles["sample_scrape_failures"]
                     and not observation_gaps),
        },
        "rss_peak_mb": {
            "value": peak_rss if not math.isnan(peak_rss) else None,
            "limit": RSS_PEAK_LIMIT_MB,
            "pass": (not math.isnan(peak_rss)) and peak_rss < RSS_PEAK_LIMIT_MB,
        },
        "rss_late_slope_per_hour": {
            "value": rss_slope,
            "limit": RSS_LATE_SLOPE_LIMIT,
            "pass": slope_evaluated and rss_slope < RSS_LATE_SLOPE_LIMIT,
            "note": None if slope_evaluated else slope_note,
        },
        "intern_late_slope_per_hour": {
            "value": intern_slope,
            "limit": INTERN_LATE_SLOPE_LIMIT,
            "pass": slope_evaluated and intern_slope < INTERN_LATE_SLOPE_LIMIT,
            "note": None if slope_evaluated else slope_note,
        },
        "no_abort": {
            "value": cycles["aborts"],
            "pass": not cycles["aborts"],
        },
        "outbound_registration_wait": registration_wait_gate(rows, elapsed),
    }

    observed = cycles["reload_events"]
    if meta.get("neighbor_churn") or any(line.startswith("churn ") for line in observed):
        # Log order only: the runner finishes FlowSpec before reading the
        # engine's neighbor markers. The two checks can run concurrently.
        phases = ("flowspec created", "flowspec selected", "flowspec deleted", "flowspec empty",
                  "admitted", "retained", "restarting", "rejoined", "removed")
        expected = (
            event for n in range(1, planned_reloads + 1)
            for event in (f"reload {n} issued", f"reload {n} complete",
                          *(f"churn {n} {phase}" for phase in phases))
        )
        mismatch = next(
            ({"expected": want, "observed": got}
             for want, got in zip_longest(expected, observed) if want != got),
            None,
        )
        gates["neighbor_churn"] = {
            "value": {"planned": planned_reloads, "first_mismatch": mismatch},
            "pass": meta.get("neighbor_churn") is True and planned_reloads > 0 and mismatch is None,
        }

    all_pass = all(g["pass"] for g in gates.values())
    return {
        "verdict": "pass" if all_pass else "fail",
        "samples": len(rows),
        "reloads_issued": issued,
        "reloads_complete": complete,
        "trips_executed": len(executed_trips),
        "trips_planned": planned_trips,
        "peak_rss_mb": peak_rss if not math.isnan(peak_rss) else None,
        "rss_late_slope_per_hour": rss_slope,
        "intern_late_slope_per_hour": intern_slope,
        "slope_window_evaluated": slope_evaluated,
        "max_registration_wait_sec":
            gates["outbound_registration_wait"]["value"]["max_seconds"],
        "gates": gates,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze the route-server flagship soak")
    parser.add_argument("run_dir",
                        help="Run directory (samples.csv, cycles.log, run.json, rustbgpd.log)")
    parser.add_argument("--output", help="Write verdict JSON to this path")
    parser.add_argument("--min-slope-seconds", type=float, default=3600.0,
                        help="Minimum late-window span before the slope gates "
                             "are evaluated (default 3600)")
    args = parser.parse_args()

    try:
        with open(f"{args.run_dir}/run.json", encoding="utf-8") as f:
            meta = strict_json_loads(f.read())
        if not isinstance(meta, dict):
            raise ValueError("run.json is not an object")
        with open(f"{args.run_dir}/samples.csv", newline="",
                  encoding="utf-8") as f:
            reader = csv.DictReader(f)
            columns = check_csv_columns(reader.fieldnames or [])
            missing = REQUIRED - set(columns)
            if missing:
                print("error: missing required columns: "
                      + ", ".join(sorted(missing)), file=sys.stderr)
                return 2
            rows = list(reader)
        with open(f"{args.run_dir}/cycles.log", encoding="utf-8") as f:
            cycle_lines = f.readlines()
    except (OSError, ValueError) as e:
        print(f"error reading run dir: {e}", file=sys.stderr)
        return 2

    for key in ("peers", "routes_per_peer", "planned_reloads", "planned_trips",
                "warmup_sec", "sample_interval_sec", "soak_seconds",
                "trip_restart_seconds", "max_prefixes"):
        if isinstance(meta.get(key), bool) or not isinstance(meta.get(key), int):
            print(f"error: run.json missing integer {key}", file=sys.stderr)
            return 2

    if (isinstance(meta["sample_interval_sec"], bool)
            or meta["sample_interval_sec"] <= 0):
        print("error: sample_interval_sec must be positive", file=sys.stderr)
        return 2

    if not isinstance(meta.get("neighbor_churn", False), bool):
        print("error: run.json neighbor_churn must be boolean", file=sys.stderr)
        return 2

    load_file = meta.get("management_load_file")
    if load_file != "management-plane-load.jsonl":
        print("error: run.json has invalid management_load_file", file=sys.stderr)
        return 2
    try:
        with open(f"{args.run_dir}/{load_file}", "rb") as f:
            management_raw = f.read()
    except OSError as e:
        print(f"error reading management-plane evidence: {e}", file=sys.stderr)
        return 2

    if not rows:
        print("error: samples.csv is empty", file=sys.stderr)
        return 2
    previous_stamp = None
    for line, row in enumerate(rows, 2):
        for column in REQUIRED - {"timestamp"}:
            value = safe_float(row.get(column))
            if value is None:
                print(f"error: row {line}: invalid {column}", file=sys.stderr)
                return 2
            try:
                check_nonnegative(value, column, line=line)
            except ValueError:
                print(f"error: row {line}: invalid {column}", file=sys.stderr)
                return 2
            if column in COUNTERS and not value.is_integer():
                print(f"error: row {line}: invalid counter {column}",
                      file=sys.stderr)
                return 2
        try:
            stamp = parse_ts(row["timestamp"])
            if previous_stamp is not None and stamp < previous_stamp:
                raise ValueError("timestamp went backwards")
            previous_stamp = stamp
        except ValueError:
            print(f"error: row {line}: invalid timestamp", file=sys.stderr)
            return 2
    try:
        check_time_order([float(r["elapsed_sec"]) for r in rows],
                         label="elapsed_sec", strict=True)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    cycles = parse_cycles(cycle_lines)
    daemon_log = analyze_daemon_log(args.run_dir, require_banner=True)
    cycles["sighup_settled"] = daemon_log["value"]["sighup_settlements_unix"]
    result = analyze(rows, cycles, meta, args.min_slope_seconds)
    result["gates"]["daemon_log"] = daemon_log
    result["gates"].update(analyze_management_load(
        management_raw, meta,
        result["gates"]["daemon_log"]["value"]["first_administrative_shutdown_unix"],
        cycles, run_dir=args.run_dir,
    ))
    result["verdict"] = (
        "pass" if all(gate["pass"] for gate in result["gates"].values())
        else "fail"
    )
    out = json.dumps(result, indent=2)
    print(out)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
    return 0 if result["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
