#!/usr/bin/env python3
"""Fail-closed post-hoc analyzer for the Gate 9 slice 6 soak.

Reads `samples.csv` from `run-gate9-slice6-soak.sh` and enforces scenario 9 of
`docs/soaks/soak-acceptance-gates.md`:

  - nonempty rows with complete finite nonnegative numeric evidence (no NaN),
  - no duplicate CSV columns and strictly increasing elapsed times,
  - evidence covers the planned duration within one sample interval,
  - per-PE post-warmup RSS slope below the cap for runs of at least one hour,
  - per-PE peak RSS below the cap,
  - `bgp_established == 1` and `pe1_installed_routes == 1` on every post-warmup
    sample,
  - `tenant_present` and `pe1_observed_routes` agree within one sample,
  - `churn_cycles` never decreases and reaches the cycle floor,
  - no harness/churn command failures recorded.

Exit 0 on pass, 1 on gate failure, 2 on unreadable input.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys

from soak_evidence import (
    check_nonnegative,
    duplicate_columns,
    time_order_errors,
)

REQUIRED_FIELDS = [
    "ts_unix",
    "elapsed_sec",
    "pe1_rss_mb",
    "pe2_rss_mb",
    "pe1_installed_routes",
    "pe1_observed_routes",
    "bgp_established",
    "tenant_present",
    "churn_cycles",
]
INTEGER_FIELDS = {
    "ts_unix",
    "elapsed_sec",
    "pe1_installed_routes",
    "pe1_observed_routes",
    "bgp_established",
    "tenant_present",
    "churn_cycles",
}


def parse_value(field: str, raw: str | None) -> int | float | None:
    if raw is None:
        return None
    text = raw.strip()
    if text == "":
        return None
    try:
        value = float(text)
    except ValueError:
        return None
    if not math.isfinite(value):
        return None
    try:
        check_nonnegative(value, field)
    except ValueError:
        return None
    if field in INTEGER_FIELDS:
        if not value.is_integer():
            return None
        return int(value)
    return value


def linreg(xs: list[float], ys: list[float]) -> float | None:
    if len(xs) < 2:
        return None
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    numerator = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    denominator = sum((x - mean_x) ** 2 for x in xs)
    if denominator == 0:
        return None
    return numerator / denominator


def write_report(result: dict[str, object], output: str | None) -> None:
    text = json.dumps(result, indent=2)
    print(text)
    if output:
        with open(output, "w") as handle:
            handle.write(text + "\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("samples_csv")
    parser.add_argument("--output", help="optional path to write JSON verdict")
    parser.add_argument("--warmup-sec", type=int, default=120,
                        help="elapsed seconds discarded before steady gates")
    parser.add_argument("--slope-fail", type=float, default=1.0,
                        help="MB/hour above which post-warmup RSS slope fails")
    parser.add_argument("--peak-fail", type=float, default=400.0,
                        help="MB above which peak RSS fails")
    parser.add_argument("--min-cycles", type=int, default=1,
                        help="minimum churn_cycles value the run must reach")
    parser.add_argument("--harness-failures", type=int, default=0,
                        help="count of fail-closed harness/churn failures")
    parser.add_argument("--duration-sec", "--soak-seconds", dest="duration_sec",
                        type=int, default=None,
                        help="planned soak duration in seconds")
    parser.add_argument("--sample-interval-sec", "--sample-interval",
                        dest="sample_interval_sec", type=int, default=None,
                        help="planned sample interval in seconds")
    args = parser.parse_args()

    try:
        with open(args.samples_csv, newline="") as handle:
            reader = csv.DictReader(handle)
            fieldnames = reader.fieldnames or []
            raw_rows = list(reader)
    except OSError as exc:
        print(f"ERROR: cannot read {args.samples_csv}: {exc}", file=sys.stderr)
        sys.exit(2)

    gates: list[dict[str, object]] = []

    def gate(name: str, passed: bool | None, detail: str) -> None:
        gates.append({"name": name, "pass": passed, "detail": detail})

    missing_columns = [name for name in REQUIRED_FIELDS if name not in fieldnames]
    errors: list[str] = []
    duplicates = duplicate_columns(fieldnames)
    if duplicates:
        errors.append(f"duplicate CSV columns: {duplicates}")
    if not raw_rows:
        errors.append("no sample rows")
    if missing_columns:
        errors.append(f"missing CSV columns: {missing_columns}")

    parsed_rows: list[dict[str, int | float]] = []
    for index, raw_row in enumerate(raw_rows):
        if missing_columns:
            break
        parsed: dict[str, int | float] = {}
        row_errors = False
        for field in REQUIRED_FIELDS:
            value = parse_value(field, raw_row.get(field))
            if value is None:
                errors.append(
                    f"row {index + 1}: invalid or missing {field}="
                    f"{raw_row.get(field)!r}")
                row_errors = True
            else:
                parsed[field] = value
        if not row_errors:
            parsed_rows.append(parsed)

    if (not missing_columns and parsed_rows
            and len(parsed_rows) == len(raw_rows)):
        elapsed_values = [float(row["elapsed_sec"]) for row in parsed_rows]
        errors.extend(time_order_errors(
            elapsed_values, label="elapsed_sec", strict=True,
            nonnegative=True, start_line=2))
        if args.duration_sec is None:
            errors.append("planned duration --duration-sec not supplied")
        elif args.duration_sec <= 0:
            errors.append(
                f"planned duration must be positive: {args.duration_sec}")
        if args.sample_interval_sec is None:
            errors.append("sample interval --sample-interval-sec not supplied")
        elif args.sample_interval_sec <= 0:
            errors.append(
                "sample interval must be positive: "
                f"{args.sample_interval_sec}")
        if (args.duration_sec is not None and args.duration_sec > 0
                and args.sample_interval_sec is not None
                and args.sample_interval_sec > 0):
            first_elapsed = min(elapsed_values)
            last_elapsed = max(elapsed_values)
            if first_elapsed > args.warmup_sec + args.sample_interval_sec:
                errors.append(
                    f"first sample at {first_elapsed:.0f}s does not start "
                    f"within warmup+interval "
                    f"({args.warmup_sec + args.sample_interval_sec}s)")
            # Allow one interval of scheduling slack, as at the window edges.
            for start, stop in zip(elapsed_values, elapsed_values[1:]):
                if stop - start > 2 * args.sample_interval_sec:
                    errors.append(f"missing samples between {start:g}s and {stop:g}s")
                    break
            if (last_elapsed + args.sample_interval_sec
                    < args.duration_sec):
                errors.append(
                    f"evidence ends at {last_elapsed:.0f}s; planned duration "
                    f"{args.duration_sec}s requires last sample + interval "
                    f"to reach the planned stop")

    gate("nonempty_rows", len(raw_rows) > 0,
         f"{len(raw_rows)} sample row(s)")
    gate("evidence_complete", not errors,
         "all required CSV fields are finite numeric values"
         if not errors else "; ".join(errors[:10]))

    if errors:
        # Fail closed: every evidence-dependent gate is unevaluated and fails.
        for name in (
            "harness_failures",
            "churn_cycles_monotone",
            "minimum_churn_cycles",
            "pe1_rss_slope",
            "pe2_rss_slope",
            "pe1_rss_peak",
            "pe2_rss_peak",
            "bgp_established_post_warmup",
            "installed_routes_post_warmup",
            "tenant_observed_agreement",
        ):
            gate(name, False, "fail-closed: evidence incomplete")
        result = {
            "samples_csv": args.samples_csv,
            "row_count": len(raw_rows),
            "duration_sec": args.duration_sec,
            "sample_interval_sec": args.sample_interval_sec,
            "errors": errors,
            "gates": gates,
            "verdict": "fail",
        }
        write_report(result, args.output)
        sys.exit(1)

    rows = parsed_rows
    elapsed = [float(row["elapsed_sec"]) for row in rows]
    runtime_sec = max(elapsed) - min(elapsed)
    post_warmup_indices = [
        index for index, row in enumerate(rows)
        if float(row["elapsed_sec"]) >= args.warmup_sec
    ]
    post_warmup = [rows[index] for index in post_warmup_indices]

    gate("harness_failures", args.harness_failures == 0,
         f"recorded harness/churn failures={args.harness_failures}")

    churn_values = [int(row["churn_cycles"]) for row in rows]
    decreases = [
        f"row {index + 1}: {churn_values[index]} < {churn_values[index - 1]}"
        for index in range(1, len(churn_values))
        if churn_values[index] < churn_values[index - 1]
    ]
    gate("churn_cycles_monotone", not decreases,
         "churn_cycles never decreases"
         if not decreases else "; ".join(decreases[:5]))
    max_churn = max(churn_values) if churn_values else 0
    gate("minimum_churn_cycles", max_churn >= args.min_cycles,
         f"observed {max_churn} cycle(s), required {args.min_cycles}")

    slopes: dict[str, float | None] = {}
    peaks = {
        "pe1": max(float(row["pe1_rss_mb"]) for row in rows),
        "pe2": max(float(row["pe2_rss_mb"]) for row in rows),
    }
    for node, column in (("pe1", "pe1_rss_mb"), ("pe2", "pe2_rss_mb")):
        xs = [float(row["elapsed_sec"]) / 3600.0 for row in post_warmup]
        ys = [float(row[column]) for row in post_warmup]
        slope = linreg(xs, ys) if len(post_warmup) >= 5 else None
        slopes[node] = slope
        if args.duration_sec < 3600:
            gate(f"{node}_rss_slope", None,
                 f"not scored: planned duration {args.duration_sec}s is under one hour")
        elif slope is None:
            gate(f"{node}_rss_slope", False,
                 f"fail-closed: slope unevaluated (runtime {runtime_sec:.0f}s, "
                 f"post-warmup samples={len(post_warmup)}, need >=5 with "
                 f"distinct elapsed times; warmup={args.warmup_sec}s)")
        else:
            gate(f"{node}_rss_slope",
                 math.isfinite(slope) and slope < args.slope_fail,
                 f"{slope:.3f} MB/h vs cap {args.slope_fail} "
                 f"(post-{args.warmup_sec}s)")

    for node, value in peaks.items():
        gate(f"{node}_rss_peak", value < args.peak_fail,
             f"{value:.1f} MB vs cap {args.peak_fail}")

    gate("bgp_established_post_warmup",
         bool(post_warmup)
         and all(int(row["bgp_established"]) == 1 for row in post_warmup),
         f"{sum(1 for row in post_warmup if int(row['bgp_established']) != 1)} "
         f"non-established post-warmup sample(s) of {len(post_warmup)}")
    gate("installed_routes_post_warmup",
         bool(post_warmup)
         and all(int(row["pe1_installed_routes"]) == 1 for row in post_warmup),
         f"{sum(1 for row in post_warmup if int(row['pe1_installed_routes']) != 1)} "
         f"non-1 installed-route post-warmup sample(s) of {len(post_warmup)}")

    disagreeing: list[str] = []
    for index in post_warmup_indices:
        observed = int(rows[index]["pe1_observed_routes"])
        tenant = int(rows[index]["tenant_present"])
        previous_tenant = int(rows[index - 1]["tenant_present"]) if index > 0 else None
        if observed != tenant and observed != previous_tenant:
            disagreeing.append(
                f"row {index + 1}: observed={observed}, tenant={tenant}, "
                f"previous_tenant={previous_tenant}")
        # When the address toggles every sample, even a stuck gauge always
        # matches either this state or the previous one. Check the reverse
        # direction too: the new state must appear by the next sample.
        elif (observed != tenant and index + 1 < len(rows)
              and int(rows[index + 1]["pe1_observed_routes"]) != tenant):
            disagreeing.append(f"row {index + 1}: tenant={tenant} still missing at next sample")
    gate("tenant_observed_agreement",
         bool(post_warmup) and not disagreeing,
         "observed tracks tenant within one sample"
         if not disagreeing else "; ".join(disagreeing[:5]))

    verdict_pass = all(item["pass"] is not False for item in gates)
    result = {
        "samples_csv": args.samples_csv,
        "row_count": len(rows),
        "runtime_sec": runtime_sec,
        "duration_sec": args.duration_sec,
        "sample_interval_sec": args.sample_interval_sec,
        "warmup_sec": args.warmup_sec,
        "max_cycle": max_churn,
        "harness_failures": args.harness_failures,
        "rss_slope_mb_per_hour": slopes,
        "rss_peak_mb": peaks,
        "gates": gates,
        "verdict": "pass" if verdict_pass else "fail",
    }
    write_report(result, args.output)
    sys.exit(0 if verdict_pass else 1)


if __name__ == "__main__":
    main()
