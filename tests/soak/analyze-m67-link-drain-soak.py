#!/usr/bin/env python3
"""Post-hoc analyzer for M67 link-drain churn soak runs.

Reads the CSV emitted by run-m67-link-drain-churn-soak.sh and produces a JSON
verdict for the soak-specific gates:

  - no recorded harness failures,
  - vtep sessions to both PEs have no confirmed loss or sustained probe
    gap and are Established in the final CSV row,
  - container restart counters stay flat,
  - each drain has its own measured recovery,
  - pe1/pe2 DF role and link-drain gauges transition through the expected states,
  - every blackout sample was actually measured (no -1 unmeasured sentinel),
  - measured blackout and recovery-release samples remain under their bounds,
  - PE/VTEP RSS peak and post-warmup slope stay below configured caps.

Stdlib only. Exit code 0 on pass, 1 on gate failure, 2 on harness/input error.
"""

from __future__ import annotations

import argparse
import csv
from decimal import Decimal, InvalidOperation
import json
import math
import sys
from typing import Iterable

from soak_evidence import (
    check_csv_columns,
    check_nonnegative,
    check_time_order,
)


def safe_float(value: str | None) -> float | None:
    if value is None or value in ("", "NaN", "unknown", "unreachable"):
        return None
    try:
        parsed = float(value)
    except ValueError:
        return None
    return parsed if math.isfinite(parsed) else None


def safe_int(value: str | None) -> int | None:
    if value is None or value in ("", "NaN", "unknown", "unreachable"):
        return None
    try:
        parsed = Decimal(value)
    except (InvalidOperation, TypeError, ValueError):
        return None
    if not parsed.is_finite() or parsed != parsed.to_integral_value():
        return None
    try:
        if not math.isfinite(float(parsed)):
            return None
    except (OverflowError, ValueError):
        return None
    return int(parsed)


def linreg(xs: list[float], ys: list[float]) -> float:
    if len(xs) < 2:
        return float("nan")
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    numerator = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    denominator = sum((x - mean_x) ** 2 for x in xs)
    if denominator == 0:
        return float("nan")
    return numerator / denominator


def numeric_values(rows: Iterable[dict[str, str]], key: str) -> list[float]:
    values: list[float] = []
    for row in rows:
        value = safe_float(row.get(key))
        if value is not None:
            values.append(value)
    return values


def false_run_stats(rows: list[dict[str, str]], key: str) -> tuple[int, int, int]:
    """Return total non-1 samples, number of non-1 runs, and max run length."""
    total = 0
    runs = 0
    current_run = 0
    max_run = 0
    for row in rows:
        if row.get(key) == "1":
            if current_run:
                max_run = max(max_run, current_run)
                current_run = 0
            continue
        total += 1
        if current_run == 0:
            runs += 1
        current_run += 1
    if current_run:
        max_run = max(max_run, current_run)
    return total, runs, max_run


def is_flat(rows: list[dict[str, str]], key: str) -> bool:
    first = safe_int(rows[0].get(key))
    return first is not None and all(safe_int(row.get(key)) == first for row in rows)


def slope_mb_per_hour(rows: list[dict[str, str]], key: str) -> float:
    points: list[tuple[float, float]] = []
    for row in rows:
        elapsed = safe_float(row.get("elapsed_sec"))
        value = safe_float(row.get(key))
        if elapsed is not None and value is not None:
            points.append((elapsed / 3600.0, value))
    if len(points) < 5:
        return float("nan")
    xs = [point[0] for point in points]
    ys = [point[1] for point in points]
    return linreg(xs, ys)


def peak(rows: list[dict[str, str]], key: str) -> float:
    values = numeric_values(rows, key)
    return max(values) if values else float("nan")


def complete_cycles(rows: list[dict[str, str]]) -> bool:
    cycle = 0
    pending = None
    for index, row in enumerate(rows):
        phase = row.get("phase")
        if index == 0:
            if phase != "bootstrap":
                return False
        elif pending is not None:
            if (phase != "recovered" or safe_float(row.get("blackout_ms")) != pending
                    or safe_float(row.get("release_ms")) is None):
                return False
            pending = None
        elif phase == "drained":
            cycle += 1
            pending = safe_float(row.get("blackout_ms"))
            if pending is None:
                return False
        elif phase != "idle" or not cycle:
            return False
        if safe_int(row.get("cycle")) != cycle:
            return False
    return cycle > 0 and pending is None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("samples_csv")
    parser.add_argument("--output", help="optional path to write JSON verdict")
    parser.add_argument("--min-cycles", type=int, default=1)
    parser.add_argument("--mem-slope-fail", type=float, default=1.5,
                        help="MB/hour above which memory-slope gate fails")
    parser.add_argument("--mem-peak-fail", type=float, default=512.0,
                        help="MB above which peak-RSS gate fails")
    parser.add_argument("--warmup-sec", type=int, default=300,
                        help="elapsed seconds discarded before RSS slope")
    parser.add_argument("--min-slope-seconds", type=int, default=1800,
                        help="minimum runtime before enforcing RSS slope; "
                             "runs below it fail the slope gate")
    parser.add_argument("--blackout-bound-ms", type=int, default=30000)
    parser.add_argument("--release-bound-ms", type=int, default=30000)
    parser.add_argument("--session-transient-samples", type=int, default=2,
                        help="maximum consecutive unanswered session probes")
    args = parser.parse_args()

    try:
        with open(args.samples_csv, newline="") as handle:
            reader = csv.DictReader(handle)
            check_csv_columns(reader.fieldnames or [])
            rows = list(reader)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read {args.samples_csv}: {exc}", file=sys.stderr)
        sys.exit(2)

    if len(rows) < 3:
        print("ERROR: too few sample rows for analysis (need >= 3)", file=sys.stderr)
        sys.exit(2)

    elapsed_values = []
    for line, row in enumerate(rows, 2):
        value = safe_int(row.get("elapsed_sec"))
        if value is None:
            print(f"ERROR: row {line}: invalid elapsed_sec", file=sys.stderr)
            sys.exit(2)
        try:
            check_nonnegative(value, "elapsed_sec", line=line)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            sys.exit(2)
        elapsed_values.append(value)
    try:
        check_time_order(elapsed_values, label="elapsed_sec", strict=True)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    for line, row in enumerate(rows, 2):
        for column in (
                "cycle", "pe1_rss_mb", "pe2_rss_mb", "vtep_rss_mb",
                "pe1_session_established", "pe2_session_established",
                "pe1_restart_count", "pe2_restart_count",
                "vtep_restart_count", "pe1_link_drain",
                "pe1_operator_drain", "pe2_df", "pe2_nondf", "failures"):
            value = safe_float(row.get(column))
            if value is None:
                continue
            try:
                check_nonnegative(value, column, line=line)
            except ValueError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                sys.exit(2)
    runtime_sec = max(elapsed_values) - min(elapsed_values)
    max_cycle = max((safe_int(row.get("cycle")) or 0) for row in rows)
    phases = {row.get("phase") or "" for row in rows}
    steady_rows = [
        row for row in rows
        if (safe_int(row.get("elapsed_sec")) or 0) >= args.warmup_sec
    ]
    slope_enforced = runtime_sec >= args.min_slope_seconds and len(steady_rows) >= 5
    if len(steady_rows) < 5:
        # Short smoke runs still get a verdict; use the whole window and make the
        # report explicit that slope confidence is low.
        steady_rows = rows
        slope_window = "full_run_short_smoke"
    else:
        slope_window = f"post_{args.warmup_sec}s"

    blackout_samples = numeric_values(rows, "blackout_ms")
    release_samples = numeric_values(rows, "release_ms")
    bad_counts = sum(safe_int(row.get("failures")) != 0 for row in rows)
    pe1_session_stats = false_run_stats(rows, "pe1_session_established")
    pe2_session_stats = false_run_stats(rows, "pe2_session_established")
    # Historical zeroes conflated missing probes and session loss. Keep
    # the consecutive-miss budget for them; new probes mark a real loss.
    invalid_sessions = sum(
        row.get(key) not in ("0", "1")
        for row in rows for key in ("pe1_session_established", "pe2_session_established")
    )

    slopes = {
        "pe1": slope_mb_per_hour(steady_rows, "pe1_rss_mb"),
        "pe2": slope_mb_per_hour(steady_rows, "pe2_rss_mb"),
        "vtep": slope_mb_per_hour(steady_rows, "vtep_rss_mb"),
    }
    peaks = {
        "pe1": peak(rows, "pe1_rss_mb"),
        "pe2": peak(rows, "pe2_rss_mb"),
        "vtep": peak(rows, "vtep_rss_mb"),
    }

    gates: list[dict[str, object]] = []

    def gate(name: str, passed: bool, detail: str) -> None:
        gates.append({"name": name, "pass": bool(passed), "detail": detail})

    gate("no_harness_failures", bad_counts == 0,
         f"rows with missing, invalid or nonzero failures={bad_counts}")
    gate("minimum_cycles", max_cycle >= args.min_cycles,
         f"observed {max_cycle} cycle(s), required {args.min_cycles}")
    gate("sessions_stayed_established",
         pe1_session_stats[2] <= args.session_transient_samples
         and pe2_session_stats[2] <= args.session_transient_samples
         and invalid_sessions == 0,
         f"down or invalid session samples={invalid_sessions}; probe gaps "
         f"(pe1={pe1_session_stats[0]} across {pe1_session_stats[1]} run(s), "
         f"max consecutive={pe1_session_stats[2]}; "
         f"pe2={pe2_session_stats[0]} across {pe2_session_stats[1]} run(s), "
         f"max consecutive={pe2_session_stats[2]}; "
         f"allowed consecutive per peer={args.session_transient_samples})")
    gate("sessions_established_at_end",
         rows[-1].get("pe1_session_established") == "1"
         and rows[-1].get("pe2_session_established") == "1",
         "final CSV vtep neighbor states "
         f"(pe1={rows[-1].get('pe1_session_established')}, "
         f"pe2={rows[-1].get('pe2_session_established')})")
    gate("restart_counts_flat",
         is_flat(rows, "pe1_restart_count")
         and is_flat(rows, "pe2_restart_count")
         and is_flat(rows, "vtep_restart_count"),
         "docker restart counters did not change")
    gate("drained_and_recovered_phases_observed",
         complete_cycles(rows),
         f"expected consecutive drain/recovery pairs with timings; phases={sorted(phases)}")
    gate("link_drain_toggled",
         "1" in {row.get("pe1_link_drain") for row in rows}
         and "0" in {row.get("pe1_link_drain") for row in rows},
         "pe1 link-drain gauge observed both 1 and 0")
    gate("pe2_promoted_and_demoted",
         "1" in {row.get("pe2_df") for row in rows}
         and "0" in {row.get("pe2_df") for row in rows}
         and "1" in {row.get("pe2_nondf") for row in rows},
         "pe2 DF role transitioned during drain and recovered after")
    gate("operator_reason_never_set",
         all(row.get("pe1_operator_drain") in ("0", "") for row in rows),
         "link churn did not accidentally hold the operator drain reason")
    valid_blackouts = [sample for sample in blackout_samples if sample >= 0]
    unmeasured_blackouts = len(blackout_samples) - len(valid_blackouts)
    gate("blackout_measured",
         bool(blackout_samples) and unmeasured_blackouts == 0,
         f"{unmeasured_blackouts} unmeasured blackout sample(s) of "
         f"{len(blackout_samples)} (a -1 sentinel means the prober produced "
         f"<2 replies, so the blackout could not be measured)")
    gate("blackout_bounded",
         bool(valid_blackouts)
         and max(valid_blackouts) < args.blackout_bound_ms,
         f"max blackout={max(valid_blackouts) if valid_blackouts else None}ms cap={args.blackout_bound_ms}ms")
    gate("release_bounded",
         bool(release_samples)
         and min(release_samples) >= 0 and max(release_samples) < args.release_bound_ms,
         f"release range={min(release_samples, default=None)}..{max(release_samples, default=None)}ms "
         f"cap={args.release_bound_ms}ms")

    for node, slope in slopes.items():
        if slope_enforced:
            gate(f"{node}_rss_slope",
                 not math.isnan(slope) and slope < args.mem_slope_fail,
                 f"{slope:.3f} MB/h vs cap {args.mem_slope_fail} ({slope_window})")
        else:
            gate(f"{node}_rss_slope",
                 False,
                 f"fail-closed: slope unevaluated (runtime {runtime_sec}s < "
                 f"{args.min_slope_seconds}s or fewer than 5 post-warmup "
                 f"samples; {slope_window}; observed {slope:.3f} MB/h)")
    for node, value in peaks.items():
        gate(f"{node}_rss_peak",
             not math.isnan(value) and value < args.mem_peak_fail,
             f"{value:.1f} MB vs cap {args.mem_peak_fail}")

    verdict_pass = all(item["pass"] for item in gates)
    result = {
        "samples_csv": args.samples_csv,
        "row_count": len(rows),
        "runtime_sec": runtime_sec,
        "max_cycle": max_cycle,
        "phases": sorted(phases),
        "blackout_ms": {
            "max": max(valid_blackouts) if valid_blackouts else None,
            "unmeasured": unmeasured_blackouts,
            "samples": blackout_samples,
        },
        "release_ms": {
            "max": max(release_samples) if release_samples else None,
            "samples": release_samples,
        },
        "session_probe_transients": {
            "allowed_samples": args.session_transient_samples,
            "pe1": {
                "samples": pe1_session_stats[0],
                "runs": pe1_session_stats[1],
                "max_consecutive_samples": pe1_session_stats[2],
            },
            "pe2": {
                "samples": pe2_session_stats[0],
                "runs": pe2_session_stats[1],
                "max_consecutive_samples": pe2_session_stats[2],
            },
        },
        "rss_slope_mb_per_hour": slopes,
        "rss_peak_mb": peaks,
        "slope_window": slope_window,
        "slope_enforced": slope_enforced,
        "gates": gates,
        "verdict": "pass" if verdict_pass else "fail",
    }

    text = json.dumps(result, indent=2)
    print(text)
    if args.output:
        with open(args.output, "w") as handle:
            handle.write(text + "\n")

    sys.exit(0 if verdict_pass else 1)


if __name__ == "__main__":
    main()
