#!/usr/bin/env python3
"""Post-hoc analyzer for the hot-reload soak: reloads, transactions and undo.

Reads run.json, events.jsonl, probe.jsonl, samples.csv, metrics.prom and
rustbgpd.log of one run and prints a JSON verdict. Scenario 2 of
docs/soaks/soak-acceptance-gates.md gives the reason for each limit.

Stdlib only. Exit code 0 on pass, 1 on any gate failure, 2 on
harness/input error.
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import math
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from hot_reload_soak import announced_loss  # noqa: E402
from flagship_daemon_log import analyze_daemon_log  # noqa: E402
from soak_evidence import (  # noqa: E402
    check_csv_columns,
    check_time_order,
    strict_json_loads,
)

spec = importlib.util.spec_from_file_location("evpn_rr", HERE / "analyze-soak-evpn-rr.py")
evpn_rr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evpn_rr)

QUIET_LIMIT_SEC = 60.0
READYZ_LIMIT_SEC = 1.0
WAIT_LIMIT_SEC = 1.0
WAIT_P99_LIMIT_SEC = 0.25
FALLBACK_SHARE_LIMIT = 0.10
GAP_LIMIT_SEC = 120.0  # a probe that stopped, not a host that was busy
RETAINED = "peer entered graceful restart"
REFUSED_RELOAD = "SIGHUP reload rejected without runtime effect"
MIN_SLOPE_SECONDS = 3600.0
OPERATIONS = {"sighup", "apply", "confirm", "abort", "timeout", "rollback", "dataset", "refused"}
FLIPPING = OPERATIONS - {"dataset", "refused"}
# Jobs whose fallback is a whole table in one turn. The other jobs try a shortcut first, and their fallback is normal.
PAGED_JOBS = ("first_group_build", "initial_replay", "per_client_best_build",
              "reload_build", "source_departure", "source_retirement")
# PacedFallbackCause::ALL in crates/telemetry/src/reason_labels.rs. The daemon
# initializes every job/cause series at zero, so the roster is evidence too.
PAGED_CAUSES = (
    "group_changed", "already_dirty", "scan_repair_limit", "cohort_lag", "change_outside_scan",
    "missing_proof", "peer_limit", "daemon_limit", "allocation_failure", "writer_unavailable",
    "commit_refused", "release_fanout", "forced_resync", "selection_release", "ineligible_shape",
    "ungrouped", "replay_cap", "unpublished_table", "prefix_limit", "retained_proof",
    "orf_pending", "proof_state", "proof_budget", "policy_evaluation", "source_changed",
    "lag", "slot_busy", "clean_transition", "owed_row_cap", "inventory_missing",
    "inventory_incomplete", "inventory_rejected", "rs_control_changed", "rs_control_member",
    "dirty_proof_retired", "exact_export", "small_departure", "outbound_credit", "probe_cache_cap",
)
KINDS = {"shared", "own", "addpath", "dataset", "vpn", "ownvpn", "flowspec", "evpn"}
# The kinds whose first table goes out in pages, and the family of that table.
PAGED = {"shared": "u", "own": "u", "addpath": "u", "dataset": "u", "flowspec": "u", "ownvpn": "v", "evpn": "e"}


def gate(value, passed, **rest) -> dict:
    return {"value": value, **rest, "pass": bool(passed)}


def read_lines(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        row = strict_json_loads(line)
        if not isinstance(row, dict):
            raise ValueError(f"{path.name}: record is not an object")
        rows.append(row)
    return rows


def percentile(values: list[float], share: float) -> float:
    return sorted(values)[min(len(values) - 1, int(share * len(values)))]


def during(ops: list[dict], start: float, end: float) -> list[str]:
    """The operations that ran in a span of time."""
    return [f"{o['op']} {o['done']}" for o in ops if o["start"] <= end and o["end"] >= start]


def longest_gap(times: list[float], start: float, end: float) -> float:
    """The longest part of a span without a record."""
    points = [start, *sorted(times), end]
    return round(max(b - a for a, b in zip(points, points[1:])), 1)


def waits(rows: list[dict], ops: list[dict], ends: list[dict], limit: float, p99_limit: float | None = None) -> dict:
    seconds = [r["seconds"] for r in rows]
    if not seconds or not ops:
        return gate(None, False, limit=limit)
    # A run without an end fails the gate `complete`.
    gap = longest_gap([r["t"] for r in rows], ops[0]["start"], ends[0]["t"] if ends else rows[-1]["t"])
    longest = [
        {"start": r["start"], "seconds": r["seconds"], "during": during(ops, r["start"], r["start"] + r["seconds"])}
        for r in sorted(rows, key=lambda r: -r["seconds"])[:10]
    ]
    p99 = percentile(seconds, 0.99)
    good = max(seconds) <= limit and (p99_limit is None or p99 <= p99_limit) and all(r.get("seen", True) for r in rows)
    return gate(max(seconds), good and gap <= GAP_LIMIT_SEC, limit=limit, p99=p99, p99_limit=p99_limit, count=len(rows),
                longest_gap=gap, gap_limit=GAP_LIMIT_SEC, longest=longest)


def session_losses(events: list[dict], probe: list[dict], ops: list[dict]) -> dict:
    """Each loss that the router did not start needs an operation that announced it."""
    losses = [e for e in events + probe if e["event"] == "loss"]
    unexplained = [loss for loss in losses if not announced_loss(loss, ops)]
    return gate(len(unexplained), not unexplained, limit=0, announced=len(losses) - len(unexplained), examples=unexplained[:10])


def retained_restarts(log: Path) -> list[tuple[str, float]]:
    """(peer, time) of each lost session whose routes the daemon kept as stale. The gate `daemon_log` reports broken records."""
    out = []
    with log.open(encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if RETAINED in line:
                try:
                    record = strict_json_loads(line)
                    out.append((record["fields"]["peer"], datetime.fromisoformat(record["timestamp"]).timestamp()))
                except (ValueError, KeyError, TypeError):
                    continue
    return out


class PlannedErrors:
    """The one ERROR record that a refused reload must log, and nothing else."""

    def __init__(self, ops: list[dict]):
        self.open = [(o["start"], o["end"]) for o in ops if o.get("door") == "sighup"]

    def __call__(self, message: str, stamp: float) -> bool:
        for span in self.open:
            if message == REFUSED_RELOAD and span[0] <= stamp <= span[1]:
                self.open.remove(span)
                return True
        return False


def absent(rounds: list[dict], events: list[dict], wanted: set, keys, window: int = 1) -> list:
    """(last round, key) wherever `window` completed rounds in a row have no event with a wanted key."""
    out, missed = [], Counter()
    for r in rounds:
        seen = {k for e in events if r["start"] <= e["start"] and e["t"] <= r["t"] for k in keys(e)}
        for k in sorted(wanted):
            missed[k] = 0 if k in seen else missed[k] + 1
            if missed[k] >= window:
                out.append((r["round"], k))
    return out


def policy_changes(ops: list[dict], slice_rows: dict) -> Counter:
    """(operation, kind of client, direction) of each export-policy change that moved rows on the wire."""
    out: Counter = Counter()
    for o in ops:
        for kind, directions in o.get("flips", {}).items():
            for direction in directions:
                if o["moved"][kind][direction == "deny"] >= slice_rows[kind] / 2:
                    out[o["op"], kind, direction] += 1
    return out


def counters(text: str, name: str) -> dict:
    return {labels: float(value) for labels, value in re.findall(rf"^{name}{{(.*)}} (\S+)$", text, re.M)}


def analyze(run: Path, meta: dict, events: list[dict], probe: list[dict], rows: list[dict], metrics: str) -> dict:
    by: dict[str, list[dict]] = {}
    for e in events:
        by.setdefault(e["event"], []).append(e)
    start, ops, quiet, rounds = (by.get(k, []) for k in ("start", "op", "quiet", "round"))
    clients = by.get("client", [])
    gates = {}

    end = by.get("end", [])
    wanted_samples = math.ceil(0.9 * meta["soak_seconds"] / meta["sample_interval_sec"])
    gap = longest_gap([float(r["elapsed_sec"]) for r in rows], 0, meta["soak_seconds"])
    gap_limit = max(GAP_LIMIT_SEC, 3 * meta["sample_interval_sec"])
    gates["complete"] = gate(
        {"starts": len(start), "ends": len(end), "aborts": [e["why"] for e in by.get("abort", [])], "samples": len(rows),
         "longest_sample_gap": gap, "seconds": end[0]["seconds"] if end else None, "exit_code": end[0]["exit_code"] if end else None},
        len(start) == len(end) == 1 and not by.get("abort") and end[0]["exit_code"] == 0
        and end[0]["seconds"] >= meta["soak_seconds"] and len(rows) >= wanted_samples > 0 and gap <= gap_limit,
        limit=f"one start, an end after {meta['soak_seconds']} s with exit code 0, {wanted_samples} samples, no gap over {gap_limit} s",
    )
    found = by.get("finding", [])
    for name in ("routes", "config", "sessions", "daemon", "driver", "evidence"):
        mine = [f["text"] for f in found if f["gate"] == name]
        gates[f"findings_{name}"] = gate(len(mine), not mine, limit=0, examples=mine[:5])

    slowest = max((q["seconds"] for q in quiet), default=None)
    unchecked = [q["round"] for q in quiet if not start or not start[0]["clients"].keys() <= q["clients"].keys()]
    # Both daemons can be wrong in the same way.
    rows_wrong = [{"round": q["round"], "client": a, "rows": n, "expected": want}
                  for q in quiet for a, (_, n, want) in q["clients"].items() if n != want or not n]
    gates["quiet_points"] = gate(
        {"count": len(quiet), "different": [q["round"] for q in quiet if not q["equal"]], "unchecked": unchecked,
         "unexpected_rows": rows_wrong[:10], "slowest": slowest},
        quiet and all(q["equal"] for q in quiet) and not unchecked and not rows_wrong and slowest <= QUIET_LIMIT_SEC and len(quiet) >= len(rounds),
        limit=f"equal within {QUIET_LIMIT_SEC} s, every client with the rows that the config lets through",
    )
    gates["session_losses"] = session_losses(events, probe, ops)
    gates["readyz"] = waits([p for p in probe if p["event"] == "readyz"], ops, end, READYZ_LIMIT_SEC)
    gates["unrelated_client"] = waits([p for p in probe if p["event"] == "wait"], ops, end, WAIT_LIMIT_SEC, WAIT_P99_LIMIT_SEC)
    gates["allocated_late_slope_per_hour"] = evpn_rr.allocated_slope_gate(rows, MIN_SLOPE_SECONDS)
    planned = PlannedErrors(ops)
    log = gates["daemon_log"] = analyze_daemon_log(run, planned, require_banner=True)
    lost = re.search(r"^bgp_log_lines_dropped_total (\S+)$", metrics, re.M)
    log["value"].update(refused_reloads_without_error=planned.open, dropped_lines=float(lost[1]) if lost else None)
    log["pass"] = log["pass"] and not planned.open and log["value"]["dropped_lines"] == 0

    # What the run did.
    least = math.ceil(meta["soak_seconds"] / meta["round_limit_sec"])
    gates["rounds"] = gate(len(rounds), len(rounds) >= least, limit=least)
    # Totals alone would pass a run that did its work early. A run without an end fails the gate `complete`.
    last = end[0]["t"] if end else max((e["t"] for e in events), default=0)
    gaps = {name: longest_gap(times, start[0]["t"], last) if start else None
            for name, times in (("operations", [o["end"] for o in ops]), ("clients", [c["t"] for c in clients]))}
    gates["progress"] = gate(gaps, start and max(gaps.values()) <= meta["round_limit_sec"], limit=meta["round_limit_sec"])
    finished = [o for o in ops if not o.get("skipped")]
    missing = [x for x in absent(rounds, finished, OPERATIONS, lambda o: [o["op"]]) if x != (1, "rollback")]
    done = Counter(o["op"] for o in finished)
    gates["operations"] = gate(dict(done), rounds and done.keys() >= OPERATIONS and not missing, missing=missing[:10],
                               limit="each in every completed round; the first one may have no config to roll back to")
    back = [c for c in clients if c["what"] == "return"]
    returned = Counter(c["kind"] for c in back)
    missing = absent(rounds, back, KINDS | {"source"}, lambda c: [c["kind"]])
    gates["clients_return"] = gate(dict(returned), rounds and not missing, missing=missing[:10], limit="each kind in every completed round")
    retained = retained_restarts(run / "rustbgpd.log")
    # The sources that the daemon ever kept the routes of. A source without graceful restart is not among them.
    losses = [c for c in back if c["kind"] == "source" and {*c["peers"]} & {peer for peer, _ in retained}]
    kept = [c for c in losses if any(peer in c["peers"] and c["start"] <= t <= c["t"] for peer, t in retained)]
    gates["restarts_retained"] = gate({"losses": len(losses), "retained": len(kept)}, kept and 2 * len(kept) >= len(losses),
                                      limit="one, and half of the losses of a source with graceful restart")
    held = [c for c in clients if c["what"] == "slow" and max(c["unread"], default=0) >= 4096]
    slow = Counter(c["kind"] for c in held)
    missing = absent(rounds, held, KINDS, lambda c: [c["kind"]], 2)
    gates["clients_slow"] = gate(dict(slow), rounds and slow.keys() >= KINDS and not missing, missing=missing[:10],
                                 limit="each kind with 4,096 unread bytes in any two completed rounds in a row")
    slice_rows = start[0]["slice_rows"] if start else {}
    changes = policy_changes(ops, slice_rows)
    cells = {f"{o} {k} {d}": changes[o, k, d] for o in sorted(FLIPPING) for k in sorted(KINDS) for d in ("deny", "permit")}
    by_kind = {f"{k} {d}": sum(n for (_, a, b), n in changes.items() if (a, b) == (k, d)) for k in sorted(KINDS) for d in ("deny", "permit")}
    each = math.ceil(len(rounds) / 8) if len(rounds) >= 8 else 0
    missing = absent(rounds, ops, {*by_kind}, lambda o: [f"{k} {d}" for _, k, d in policy_changes([o], slice_rows)], 4)
    gates["policy_changes"] = gate(
        {"by_kind": by_kind, "rarest": sorted(cells.items(), key=lambda x: x[1])[:8]},
        min(by_kind.values()) >= max(1, len(rounds)) and min(cells.values()) >= each and not missing, missing=missing[:10],
        limit=f"each direction for each kind as often as there are rounds, and in any four rounds in a row; "
        f"each operation, kind and direction {each} times",
    )

    # Paged work. A changed row can follow its old version before End-of-RIB only if the table went out in parts.
    # Several peers can return together. Count each kind once per completed
    # round, not once per table or during an unfinished final round.
    paged = Counter()
    for r in rounds:
        paged.update({c["kind"] for c in back if r["start"] <= c["start"] and c["t"] <= r["t"]
                      and c["kind"] in PAGED and any(table.get(PAGED[c["kind"]], [0, 0])[1]
                                                    for table in c["tables"])})
    work = counters(metrics, "bgp_rib_actor_work_duration_seconds_count")
    departures = {k: sum(v for labels, v in work.items() if k in labels) for k in ("source_departure_input", "source_departure_private")}
    prefixes = min((e["fewest_prefixes"] for e in quiet), default=0)  # not in the samples: a source may be away
    gates["paged_work"] = gate(
        {"returns_in_pages": dict(paged), **departures, "fewest_prefixes": prefixes},
        all(paged[k] >= max(1, len(rounds) / 4) for k in PAGED) and all(departures.values()) and prefixes >= 10000,
        limit="each paged kind of client in every fourth round, both kinds of departure pages, 10,000 prefixes at quiet points",
    )
    samples = counters(metrics, "bgp_rib_paced_fallback_total")
    # The daemon registers every cause for every job, even at zero.
    causes = {job: set() for job in PAGED_JOBS}
    counted = 0
    for labels, value in samples.items():
        fields = dict(re.findall(r'(\w+)="([^"]+)"', labels))
        job, cause = fields.get("job"), fields.get("cause")
        if job in causes and cause:
            causes[job].add(cause)
            if cause != "ineligible_shape":
                counted += value
    expected = set(PAGED_CAUSES)
    complete = all(seen == expected for seen in causes.values())
    fallbacks = {k: v for k, v in samples.items() if v}
    share = counted / max(1, len(ops) + sum(returned.values()))
    gates["paged_fallbacks"] = gate(round(share, 4), complete and share <= FALLBACK_SHARE_LIMIT,
                                    limit=FALLBACK_SHARE_LIMIT, by_cause=fallbacks)

    rss = [(float(r["elapsed_sec"]) / 3600, float(r["rss_mb"])) for r in rows]
    late = [p for p in rss if p[0] >= 0.75 * rss[-1][0]] if rss else []
    quarters: list[list[float]] = [[], [], [], []]
    span = float(rows[-1]["elapsed_sec"])
    for r in rows:
        quarter = min(3, int(4 * float(r["elapsed_sec"]) / span)) if span else 0
        quarters[quarter].append(float(r["allocated_mb"]))
    return {
        "verdict": "pass" if all(g["pass"] for g in gates.values()) else "fail",
        "rounds": len(rounds),
        "operations": len(ops),
        "peak_rss_mb": max((mb for _, mb in rss), default=None),
        "rss_late_slope_per_hour": evpn_rr.rs.linreg(*zip(*late)) if len(late) > 1 else None,
        # The slope gate sees the last quarter only.
        "allocated_mb_median_by_quarter": [percentile(q, 0.5) if q else None for q in quarters],
        "reported_only": ["peak_rss_mb", "rss_late_slope_per_hour", "allocated_mb_median_by_quarter"],
        "gates": gates,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze the hot-reload soak")
    parser.add_argument("run_dir")
    parser.add_argument("--output", help="Write verdict JSON to this path")
    args = parser.parse_args()
    run = Path(args.run_dir)
    try:
        meta = strict_json_loads((run / "run.json").read_text(encoding="utf-8"))
        if not isinstance(meta, dict):
            raise ValueError("run.json is not an object")
        for key in ("soak_seconds", "sample_interval_sec", "round_limit_sec"):
            if type(meta.get(key)) is not int or meta[key] <= 0:
                raise ValueError(f"run.json has no positive integer {key}")
        events, probe = read_lines(run / "events.jsonl"), read_lines(run / "probe.jsonl")
        with (run / "samples.csv").open(newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            check_csv_columns(reader.fieldnames or [])
            rows = list(reader)
        if not rows or not all(
                math.isfinite(float(r["allocated_mb"])) and float(r["allocated_mb"]) > 0
                and math.isfinite(float(r["rss_mb"])) and float(r["rss_mb"]) > 0
                for r in rows):
            raise ValueError("samples.csv has no rows or a row without memory values")
        elapsed_values = [float(r["elapsed_sec"]) for r in rows]
        check_time_order(elapsed_values, label="elapsed_sec", strict=True)
        result = analyze(run, meta, events, probe, rows, (run / "metrics.prom").read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"error: {run}: {e!r}", file=sys.stderr)
        return 2
    out = json.dumps(result, indent=2, allow_nan=False)
    print(out)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
    return 0 if result["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
