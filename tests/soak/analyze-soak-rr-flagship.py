#!/usr/bin/env python3
"""Post-hoc analyzer for the route-reflector flagship soak.

Reads samples.csv + cycles.log + run.json + rustbgpd.log emitted by
run-soak-rr-flagship.sh and emits a JSON verdict against the
precommitted gates in docs/soaks/soak-acceptance-gates.md (scenario 11):

  - minimum sample count (>= 0.9 x soak_seconds / sample_interval)
  - session floor: fully Established after warmup except one planned
    teardown inside a recovery window
  - flap budget exact: three per live round, otherwise zero
  - terminal reflected-delivery exact: expected_nonself routes (one
    source fewer for live non-clients), all sessions up, zero parse errors
  - churn-cycle floor: final churn_cycles >= run.json churn_cycle_floor
  - max-prefix flat: bgp_max_prefix_exceeded_total stays 0 (no bounds
    are configured; any latch is a spurious enforcement)
  - counter monotonicity: bgp_messages_sent_total never decreases
  - readyz availability, split at the terminal-refresh window (the
    engine's rr_terminal refresh marker in cycles.log): hold-window
    samples need 200 within 250 ms; terminal-window samples need any
    recorded HTTP response (the documented fail-closed 503 is the
    expected busy signal under the refresh avalanche; a timeout or
    refusal — code 0 — still fails); and the runner's
    terminal_readyz recovered_ms line must be present with
    recovered_ms <= 60000 (200 within 250 ms restored no later than
    60 s after the terminal receipt)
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
import json
import math
import re
import sys
from datetime import datetime, timezone
from typing import Optional

from flagship_daemon_log import analyze_daemon_log
from flagship_live import session_gates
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

RSS_PEAK_LIMIT_MB = 1024.0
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
READYZ_RECOVERY_LIMIT_MS = 60000

CYCLE_RE = re.compile(r"^\[(?P<ts>[0-9T:\-]+Z)\] (?P<body>.*)$")
HOLD_RE = re.compile(
    r"^rr_hold elapsed_s=(?P<elapsed>\d+) churn_cycles=(?P<cycles>\d+) "
    r"sessions_up=(?P<up>\d+) rss_mib=(?P<rss>\d+)$"
)
TERMINAL_START_RE = re.compile(r"^rr_terminal refresh wall_us=\d+$")
RECOVERY_RE = re.compile(r"^terminal_readyz recovered_ms=(?P<ms>\d+)$")
RECEIPT_RE = re.compile(r"^rr_terminal_receipt,(?P<fields>.+)$")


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


def parse_receipt(fields: str) -> dict[str, int]:
    """`key=value` pairs of the engine's rr_terminal_receipt line."""
    out: dict[str, int] = {}
    for pair in fields.split(","):
        key, _, value = pair.partition("=")
        parsed = safe_int(value)
        if parsed is not None:
            out[key.strip()] = parsed
    return out


def parse_cycles(lines: list[str]) -> dict:
    """Structured view of cycles.log: hold trace, terminal-window start
    marker, terminal receipt, readyz recovery record, abort records."""
    holds: list[dict[str, int]] = []
    live = []
    receipts: list[dict[str, int]] = []
    receipt_ts: Optional[float] = None
    aborts: list[str] = []
    sample_scrape_failures = 0
    terminal_start: Optional[float] = None
    recoveries: list[int] = []
    for raw in lines:
        m = CYCLE_RE.match(raw.strip())
        if not m:
            continue
        body = m.group("body")
        if body.startswith("live_"):
            live.append(body)
            continue
        if body.startswith("ABORT:"):
            aborts.append(body)
            continue
        if body.startswith("sample scrape failed"):
            sample_scrape_failures += 1
            continue
        h = HOLD_RE.match(body)
        if h:
            holds.append({k: int(v) for k, v in h.groupdict().items()})
            continue
        if terminal_start is None and TERMINAL_START_RE.match(body):
            terminal_start = parse_ts(m.group("ts"))
            continue
        rec = RECOVERY_RE.match(body)
        if rec:
            recoveries.append(int(rec.group("ms")))
            continue
        r = RECEIPT_RE.match(body)
        if r:
            receipt = parse_receipt(r.group("fields"))
            if receipt_ts is None:
                wall_us = receipt.get("wall_us")
                receipt_ts = (wall_us / 1_000_000 if wall_us is not None
                              else parse_ts(m.group("ts")))
            receipts.append(receipt)
    return {"holds": holds, "receipts": receipts, "receipt_ts": receipt_ts,
            "aborts": aborts, "live": live,
            "terminal_start": terminal_start, "recoveries": recoveries,
            "sample_scrape_failures": sample_scrape_failures}


def check_receipt(receipts: list[dict[str, int]], meta: dict) -> list[str]:
    """Defects in the terminal reflected-delivery receipt (empty = clean)."""
    if not receipts:
        return ["missing rr_terminal_receipt"]
    if len(receipts) > 1:
        return [f"{len(receipts)} terminal receipts (expected exactly 1)"]
    receipt = receipts[0]
    defects = []
    expected = meta["expected_nonself"]
    checks = {
        "peers": meta["peers"],
        "prefixes": meta["total_prefixes"],
        "per_peer": meta["routes_per_peer"],
        "expected": expected,
        "min_unique": expected - (meta["routes_per_peer"] if "live_rounds" in meta else 0),
        "max_unique": expected,
        "sessions_up": meta["peers"],
        "parse_errors": 0,
    }
    for key, want in checks.items():
        if receipt.get(key) != want:
            defects.append(f"{key}={receipt.get(key)} expected {want}")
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
    # Per-row series.
    elapsed = [float(r["elapsed_sec"]) for r in rows]
    rss = [float(r["rss_mb"]) for r in rows]
    intern = [int(r["intern_size"]) for r in rows]
    stamps = [parse_ts(r["timestamp"]) for r in rows]
    msgs = [int(r["msgs_sent_total"]) for r in rows]
    exceeded = [int(r["max_prefix_exceeded_total"]) for r in rows]
    readyz_code = [int(r["readyz_code"]) for r in rows]
    readyz_ms = [float(r["readyz_ms"]) for r in rows]

    receipt_defects = check_receipt(cycles["receipts"], meta)

    holds = cycles["holds"]
    final_churn = None
    if cycles["receipts"]:
        final_churn = cycles["receipts"][0].get("churn_cycles")
    elif holds:
        final_churn = holds[-1]["cycles"]
    churn_monotone_breaks = sum(
        1 for a, b in zip(holds, holds[1:]) if b["cycles"] < a["cycles"]
    )

    monotone_breaks = sum(1 for a, b in zip(msgs, msgs[1:]) if b < a)
    flat_intervals = [
        {
            "from_timestamp": previous["timestamp"],
            "to_timestamp": current["timestamp"],
            "value": int(previous["msgs_sent_total"]),
        }
        for previous, current, previous_value, current_value
        in zip(rows, rows[1:], msgs, msgs[1:])
        if current_value == previous_value
    ]

    grace = meta["sample_interval_sec"]
    sample_boundaries = [0.0, *elapsed, max(elapsed[-1], meta["soak_seconds"])]
    observation_gaps = [
        {"from_sec": a, "to_sec": b}
        for a, b in zip(sample_boundaries, sample_boundaries[1:])
        if b - a >= 2 * grace
    ]
    # Sampling continues through the terminal refresh until the receipt, when
    # the harness starts tearing down its own sessions. Cover that tail even
    # after the final row reaches the planned hold duration.
    if stamps and cycles["receipt_ts"] is not None:
        tail = cycles["receipt_ts"] - stamps[-1]
        if not 0 <= tail < 2 * grace:
            observation_gaps.append(
                {"from_sec": elapsed[-1], "to_sec": elapsed[-1] + tail})

    # readyz split (gates doc scenario 11): strict 200-within-250ms on
    # hold-window samples; samples inside the terminal-refresh window
    # (at/after the engine's rr_terminal refresh marker) only need a
    # recorded HTTP response — the fail-closed 503 is the documented
    # busy signal under the refresh avalanche, but a timeout/refusal
    # (code 0) still fails. Recovery (200 within 250ms again <= 60s
    # after the receipt) is evidenced by the runner's terminal_readyz
    # recovered_ms line.
    terminal_start = cycles["terminal_start"]
    in_terminal = [
        terminal_start is not None and stamp >= terminal_start for stamp in stamps
    ]
    readyz_hold_bad = sum(
        1 for i, (code, ms) in enumerate(zip(readyz_code, readyz_ms))
        if not in_terminal[i] and (code != 200 or ms > READYZ_MS_LIMIT)
    )
    readyz_terminal_no_response = sum(
        1 for i, code in enumerate(readyz_code)
        if in_terminal[i] and code == 0
    )
    recovered_ms = cycles["recoveries"][0] if cycles["recoveries"] else None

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
        **session_gates(meta, cycles["live"], rows, elapsed, stamps),
        "terminal_delivery_exact": {
            "value": {"receipt": cycles["receipts"][:1],
                      "defects": receipt_defects},
            "pass": not receipt_defects,
        },
        "churn_cycle_floor": {
            "value": {"final": final_churn,
                      "monotone_breaks": churn_monotone_breaks},
            "limit": meta["churn_cycle_floor"],
            "pass": (final_churn is not None
                     and final_churn >= meta["churn_cycle_floor"]
                     and churn_monotone_breaks == 0),
        },
        "max_prefix_flat": {
            "value": exceeded[-1] if exceeded else None,
            "limit": 0,
            "pass": bool(exceeded) and max(exceeded) == 0,
        },
        "msgs_sent_monotone": {
            "value": {
                "breaks": monotone_breaks,
                "flats": len(flat_intervals),
                "first_flat": flat_intervals[0] if flat_intervals else None,
            },
            "pass": monotone_breaks == 0 and not flat_intervals,
        },
        "readyz": {
            "value": {
                "hold_bad_samples": readyz_hold_bad,
                "terminal_window_samples": sum(in_terminal),
                "terminal_no_response": readyz_terminal_no_response,
                "recovered_ms": recovered_ms,
                "limit_ms": READYZ_MS_LIMIT,
                "recovery_limit_ms": READYZ_RECOVERY_LIMIT_MS,
                "sample_scrape_failures": cycles["sample_scrape_failures"],
                "observation_gaps": observation_gaps[:20],
                "observation_gap_count": len(observation_gaps),
            },
            "pass": (readyz_hold_bad == 0
                     and readyz_terminal_no_response == 0
                     and recovered_ms is not None
                     and recovered_ms <= READYZ_RECOVERY_LIMIT_MS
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

    all_pass = all(g["pass"] for g in gates.values())
    return {
        "verdict": "pass" if all_pass else "fail",
        "samples": len(rows),
        "hold_lines": len(holds),
        "final_churn_cycles": final_churn,
        "terminal_receipt_defects": receipt_defects,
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
        description="Analyze the route-reflector flagship soak")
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

    for key in ("peers", "routes_per_peer", "total_prefixes",
                "expected_nonself", "churn_cycle_floor", "warmup_sec",
                "sample_interval_sec", "soak_seconds"):
        if isinstance(meta.get(key), bool) or not isinstance(meta.get(key), int):
            print(f"error: run.json missing integer {key}", file=sys.stderr)
            return 2
    if meta["sample_interval_sec"] <= 0 or meta["soak_seconds"] <= 0:
        print("error: soak_seconds and sample_interval_sec must be positive",
              file=sys.stderr)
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
    result = analyze(rows, cycles, meta, args.min_slope_seconds)
    result["gates"]["daemon_log"] = analyze_daemon_log(args.run_dir, require_banner=True)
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
