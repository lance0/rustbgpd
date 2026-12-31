#!/usr/bin/env python3
"""Post-hoc analyzer for the EVPN route-reflector soak.

Reads samples.csv + cycles.log + run.json + rustbgpd.log +
management-plane-load.jsonl + metrics-snapshots.txt.gz emitted by
run-soak-evpn-rr.sh and emits a JSON verdict against the precommitted gates
in docs/soaks/soak-acceptance-gates.md (scenario 12).

Reused unchanged from the route-server flagship analyzer: minimum sample
count, aggregate sent-counter monotonicity, readyz availability, the
outbound registration wait bound (max sampled oldest wait <= 300 s),
late-window intern slope, no ABORT record, the daemon-log gate and every
management-plane gate (with the EVPN operation set). Scenario-specific:

  - reflector_version 1: ordered exact checks, restarts and policy changes
    in every round, progress over the full sampled window, /livez, dropped
    logs, refresh cleanup, and the independent client's wait and /readyz
    streams in probe.jsonl. Only historical receipts without step or probe
    evidence may omit the version.

  - late-window slope of jemalloc-allocated memory (samples.csv allocated_mb)
    under the shared 10 MB/h limit; the RSS slope is reported, not gated. A
    run recorded without the allocated_mb column keeps the RSS slope gate.

  - RSS peak below this scenario's own ceiling (EVPN_RSS_PEAK_LIMIT_MB)

  - session floor: every post-warmup sample fully Established, except one
    client down inside a declared flap window
  - reload accounting exact: issued == complete == planned
  - flap accounting exact: executed == planned, numbered 1..planned, never
    client 0, each re-established within the reestablish cap
  - flap budget exact: daemon session-flap delta == executed flaps
  - max-prefix flat: bgp_max_prefix_exceeded_total stays 0
  - EVPN convergence: one line per planned epoch, each with every client
    receiving exactly the expected reflected set (min == max == expected,
    receivers == clients, no unexpected, self-reflected or unparseable
    route), within the
    convergence cap, with the planned churn/flap/reload schedule
  - EVPN terminal receipt: exactly one, matching the plan
  - per-series sent counters: every bgp_messages_sent_total series in the
    retained /metrics snapshots is present in each later snapshot and never
    decreases
  - deferred-update recovery: every "outbound channel full — EVPN update
    deferred" record in rustbgpd.log before the first received
    Cease/Administrative Shutdown (the final teardown) must be followed by
    an epoch whose exact check the driver started strictly later (its own
    check_wall_us, not the runner's copy time), and that epoch must be exact
    (full announced set present, every withdrawn route absent). The count,
    first and last timestamps and distinct peers are reported.

Missing evidence fails closed. Stdlib only. Exit code 0 on pass, 1 on any
gate failure, 2 on harness/input error.
"""

from __future__ import annotations

import argparse
import csv
import gzip
from datetime import datetime
import importlib.util
from itertools import zip_longest
import json
import math
import re
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
from flagship_daemon_log import analyze_daemon_log  # noqa: E402
from flagship_live import flap_budget
from soak_evidence import (  # noqa: E402
    check_csv_columns,
    check_nonnegative,
    check_time_order,
    strict_json_loads,
)

_SPEC = importlib.util.spec_from_file_location(
    "rs_soak_analyzer", HERE / "analyze-soak-rs-flagship.py")
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("could not load the route-server flagship analyzer")
rs = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(rs)

EVPN_OPERATIONS = ("metrics", "neighbor", "evpn_received", "evpn_advertised", "doctor")
EVPN_PEER = "127.1.0.1"
# Precommitted in soak-acceptance-gates.md scenario 12: 1.6x the 2,512 MB
# peak (initial table dump; 2.15 GB steady) measured at the default shape.
EVPN_RSS_PEAK_LIMIT_MB = 4096.0
# The current rounds peak at 1,043 MB at the default shape; the same margin.
REFLECTOR_RSS_PEAK_LIMIT_MB = 1700.0
REUSED_GATES = (
    "min_samples", "msgs_sent_monotone", "readyz",
    "rss_late_slope_per_hour", "intern_late_slope_per_hour", "no_abort",
    "outbound_registration_wait",
)
META_INTS = (
    "peers", "type2_per_client", "type5_per_client", "shift2_per_epoch",
    "shift5_per_epoch", "expected_per_client", "soak_seconds", "epoch_sec",
    "converge_cap_sec", "reestablish_cap_sec", "planned_epochs", "flap_every",
    "reload_every", "planned_flaps", "planned_reloads", "sample_interval_sec",
    "warmup_sec",
)
REFLECTOR_COLUMNS = {"allocated_mb", "livez_code", "livez_ms", "log_drops", "refresh_stale"}
STEPS = (
    "churn", "late", "home", "away", "back", "sticky", "rtc_off", "rtc_return",
    "rtc_on", "deny", "permit", "pending", "expired", "clear", "gr_replay", "gr_restore",
    "llgr_replay", "llgr_restore",
)
FLAP_CLIENTS = (11, 6, 1, 2)
# The rest of a round, in the order of its own log lines: a client leaves and
# returns, or a reload runs, just before the step that checks the result.
FLAP_STEPS = ("late", "rtc_return", "gr_replay", "llgr_replay")
RELOAD_STEPS = ("deny", "permit")
# A table normally settles in well under a second. Churn also waits this long
# at most, from its resume, for the stopped reader to take its whole table.
STEP_LIMIT_MS = 10_000
# From the confirmed apply: its 10 s timer, less 1 s for the driver's start
# of the clock after the daemon's, and 10 s for the undo and its checks.
EXPIRED_MS = (9_000, 20_000)
# Same wait bounds and percentile convention as the hot-reload soak. Its analyzer
# imports allocated_slope_gate from here, so don't import it back.
# A wait is recorded about once a second and may not exceed one, so a
# longer silence means that the probe itself stopped measuring.
PROBE_GAP_SEC = 10
WAIT_LIMIT_SEC = 1.0
WAIT_P99_SEC = 0.25
DEFERRED_MESSAGE = "outbound channel full \u2014 EVPN update deferred"
KV_RE = re.compile(r"(\w+)=(-?\d+)")
SENT_RE = re.compile(r"^bgp_messages_sent_total\{(?P<labels>[^}]*)\} (?P<value>\S+)$")


def kv(body: str, current: bool) -> dict:
    if not current:
        return {key: int(value) for key, value in KV_RE.findall(body)}
    # Don't turn a truncated value like "1.5" into 1 or let a second
    # occurrence of a field hide a failure.
    kind, *tokens = body.split()
    fields = {}
    for token in tokens:
        key, _, value = token.partition("=")
        if kind == "evpn_flap" and token in ("down", "up"):
            key, value = "state", token
        elif kind != "evpn_step" or key != "step":
            if not KV_RE.fullmatch(token):
                raise ValueError(f"{kind}: invalid field {token!r}")
            value = int(value)
        if key in fields:
            raise ValueError(f"{kind}: duplicate {key}")
        fields[key] = value
    return fields


def parse_evpn_cycles(lines: list[str], current: bool) -> dict:
    epochs: list[dict] = []
    receipts: list[dict] = []
    flaps: dict[int, dict] = {}
    lost: list[str] = []
    steps, order = [], []
    previous = 0
    for line, raw in enumerate(lines, 1):
        m = rs.CYCLE_RE.match(raw.strip())
        if not m:
            if current:
                raise ValueError(f"cycles.log:{line}: missing timestamp")
            continue
        ts = rs.parse_ts(m.group("ts"))
        body = m.group("body")
        if current and ts < previous:
            raise ValueError(f"cycles.log:{line}: timestamp went backwards")
        previous = ts
        if current and receipts and body.startswith(("evpn_step ", "evpn_epoch ", "evpn_flap ", "reload ")):
            raise ValueError(f"cycles.log:{line}: workload after terminal receipt")
        if body.startswith("evpn_epoch "):
            epoch = kv(body, current)
            epoch["_ts"] = ts
            if current:
                # Keep multiplicity and order: the maps below collapse duplicate events.
                epoch.update(_steps=steps, _order=order)
                steps, order = [], []
            epochs.append(epoch)
        elif current and body.startswith("evpn_step "):
            steps.append({**kv(body, current), "_ts": ts})
            order.append(f"step {steps[-1].get('step')}")
        elif current and body.startswith("reload "):
            order.append(body)
        elif body.startswith("evpn_receipt "):
            receipts.append(kv(body, current))
        elif body.startswith("evpn_session_lost "):
            lost.append(body)
        elif body.startswith("evpn_flap "):
            fields = kv(body, current)
            n = fields.get("n")
            if current:
                state = fields.get("state")
                order.append(f"flap {n} client {fields.get('client')} {state}")
            else:
                state = "up" if " up " in body else "down" if " down " in body else None
            if n is None or state is None:
                continue
            flap = flaps.setdefault(n, {})
            flap.setdefault("client", fields.get("client"))
            if flap["client"] != fields.get("client"):
                flap["client_mismatch"] = True
            if current:
                # The runner can copy several events together after recovery.
                # Allow one copied second for a small backward clock step that
                # puts the log line before the driver's event second.
                wall_us = fields.get("wall_us", 0)
                if not 0 < wall_us < (ts + 2) * 1_000_000:
                    raise ValueError(f"cycles.log:{line}: invalid flap wall_us={wall_us}")
                flap[state] = wall_us / 1_000_000
            else:
                flap[state] = ts
            if state == "up":
                flap["reestablish_ms"] = fields.get("reestablish_ms")
        elif current and body.startswith("evpn_"):
            raise ValueError(f"cycles.log:{line}: unknown or incomplete EVPN record")
    if current and order:
        raise ValueError("cycles.log: workload without closing epoch")
    return {"epochs": epochs, "receipts": receipts, "flaps": flaps, "lost": lost}


def epoch_defects(e: dict, meta: dict) -> list[str]:
    """Why one epoch line is not an exact, on-schedule convergence."""
    expected = meta["expected_per_client"]
    clients = meta["peers"]
    per_client = 2 * (meta["shift2_per_epoch"] + meta["shift5_per_epoch"])
    n = e.get("n")
    flap_due = isinstance(n, int) and n % meta["flap_every"] == 0
    reload_due = isinstance(n, int) and n % meta["reload_every"] == 0
    want = {
        "receivers": clients, "expected": expected, "min_live": expected,
        "max_live": expected, "converged": 1, "invalid": 0, "parse_errors": 0,
        "self_reflected": 0,
        "churn_events": per_client * (clients - 1 if flap_due else clients),
    }
    if "reflector_version" in meta:
        want.update(churn_events=per_client * clients, flap_client=11, reload=2 * (n or 0))
    bad = [f"{k}={e.get(k)} expected {v}" for k, v in want.items() if e.get(k) != v]
    if (e.get("flap_client", -1) != -1) != flap_due or e.get("flap_client") == 0:
        bad.append(f"flap_client={e.get('flap_client')} (flap due: {flap_due})")
    if (e.get("reload", 0) != 0) != reload_due:
        bad.append(f"reload={e.get('reload')} (reload due: {reload_due})")
    if not isinstance(e.get("check_wall_us"), int) or e["check_wall_us"] <= 0:
        bad.append(f"check_wall_us={e.get('check_wall_us')} (driver check time missing)")
    ms = e.get("converge_ms")
    cap_ms = meta["converge_cap_sec"] * 1000
    if "reflector_version" in meta:
        cap_ms = min(cap_ms, STEP_LIMIT_MS)
    if ms is None or not 0 <= ms <= cap_ms:
        bad.append(f"converge_ms={ms} outside 0..{cap_ms}")
    return bad


def check_epochs(epochs: list[dict], meta: dict) -> dict:
    planned = meta["planned_epochs"]
    expected = meta["expected_per_client"]
    cap_ms = meta["converge_cap_sec"] * 1000
    defects: list[str] = []
    numbers = [e.get("n") for e in epochs]
    if numbers != list(range(1, planned + 1)):
        defects.append(f"epoch numbers {numbers[:5]}... != 1..{planned} ({len(numbers)} lines)")
    converge_ms = []
    for e in epochs:
        n = e.get("n")
        bad = epoch_defects(e, meta)
        ms = e.get("converge_ms")
        if ms is not None and ms <= cap_ms:
            converge_ms.append(ms)
        if bad and len(defects) < 20:
            defects.append(f"epoch {n}: " + "; ".join(bad))
    converge_ms.sort()
    return {
        "value": {
            "epochs": len(epochs), "planned": planned, "expected_per_client": expected,
            "converge_ms_p50": converge_ms[len(converge_ms) // 2] if converge_ms else None,
            "converge_ms_max": converge_ms[-1] if converge_ms else None,
            "defects": defects,
        },
        "pass": bool(epochs) and not defects,
    }


def check_receipt(receipts: list[dict], meta: dict) -> dict:
    if len(receipts) != 1:
        defects = [f"{len(receipts)} evpn_receipt lines (expected exactly 1)"]
    else:
        r = receipts[0]
        want = {
            "clients": meta["peers"], "expected": meta["expected_per_client"],
            "epochs": meta["planned_epochs"], "converged_epochs": meta["planned_epochs"],
            "flaps": meta["planned_flaps"], "reloads": meta["planned_reloads"],
            "receivers": meta["peers"], "min_live": meta["expected_per_client"],
            "max_live": meta["expected_per_client"], "invalid": 0, "parse_errors": 0,
            "self_reflected": 0,
        }
        defects = [f"{k}={r.get(k)} expected {v}" for k, v in want.items() if r.get(k) != v]
    return {"value": {"receipt": receipts[:1], "defects": defects}, "pass": not defects}


def check_flaps(flaps: dict[int, dict], meta: dict) -> dict:
    planned = meta["planned_flaps"]
    bound_ms = meta["reestablish_cap_sec"] * 1000
    defects = []
    if sorted(flaps) != list(range(1, planned + 1)):
        defects.append(f"flap numbers {sorted(flaps)[:5]}... != 1..{planned}")
    for n, flap in sorted(flaps.items()):
        bad = [k for k in ("down", "up") if k not in flap]
        if flap.get("client_mismatch") or not isinstance(flap.get("client"), int) \
                or not 0 < flap["client"] < meta["peers"]:
            bad.append(f"client={flap.get('client')}")
        ms = flap.get("reestablish_ms")
        if ms is None or not 0 <= ms <= bound_ms:
            bad.append(f"reestablish_ms={ms} outside 0..{bound_ms}")
        if "down" in flap and "up" in flap:
            if flap["up"] < flap["down"]:
                bad.append("up precedes down")
            elif flap["up"] - flap["down"] > meta["reestablish_cap_sec"]:
                bad.append(
                    f"recovery interval {flap['up'] - flap['down']:.3f}s "
                    f"exceeds {meta['reestablish_cap_sec']}s")
        if bad and len(defects) < 20:
            defects.append(f"flap {n}: " + ", ".join(bad))
    executed = sum(1 for f in flaps.values() if "down" in f and "up" in f)
    return {
        "value": {"executed": executed, "planned": planned, "defects": defects},
        "pass": executed == planned and not defects,
    }


def session_floor(rows: list[dict], flaps: dict[int, dict], meta: dict) -> dict:
    grace = meta["sample_interval_sec"]
    windows = [(f["down"] - grace, f["up"] + grace)
               for f in flaps.values() if "down" in f and "up" in f]
    violations = []
    for row in rows:
        elapsed = float(row["elapsed_sec"])
        established = int(row["established"])
        if established == meta["peers"] or ("reflector_version" not in meta and elapsed < meta["warmup_sec"]):
            continue
        stamp = rs.parse_ts(row["timestamp"])
        if established == meta["peers"] - 1 and any(lo <= stamp <= hi for lo, hi in windows):
            continue
        violations.append({"elapsed_sec": elapsed, "established": established})
    return {"value": {"violations": len(violations), "first": violations[:5]},
            "pass": not violations}


def sent_series_monotone(path: Path) -> dict:
    """Per-series bgp_messages_sent_total across the retained snapshots."""
    snapshots: list[dict[str, float]] = []
    error = None
    try:
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            for line in stream:
                if line.startswith("# snapshot "):
                    snapshots.append({})
                    continue
                m = SENT_RE.match(line.rstrip("\n"))
                if m and snapshots:
                    value = rs.safe_float(m.group("value"))
                    if value is None or value < 0:
                        raise ValueError(f"invalid sent counter: {line.rstrip()}")
                    if m.group("labels") in snapshots[-1]:
                        raise ValueError(f"duplicate sent counter: {line.rstrip()}")
                    snapshots[-1][m.group("labels")] = value
    except (OSError, EOFError, zlib.error, UnicodeDecodeError, ValueError) as exc:
        error = f"{type(exc).__name__}: {exc}"
    decreases, vanished = [], []
    for index, (before, after) in enumerate(zip(snapshots, snapshots[1:]), 1):
        for labels, value in before.items():
            if labels not in after:
                vanished.append({"snapshot": index, "series": labels})
            elif after[labels] < value:
                decreases.append({"snapshot": index, "series": labels,
                                  "from": value, "to": after[labels]})
    series = len(snapshots[-1]) if snapshots else 0
    return {
        "value": {"snapshots": len(snapshots), "series": series,
                  "decreases": decreases[:20], "vanished": vanished[:20],
                  "error": error},
        "pass": (error is None and len(snapshots) >= 2 and series > 0
                 and all(snapshots) and not decreases and not vanished),
    }


def deferral_events(run_dir: str) -> tuple[list[tuple[float, str]], str | None]:
    """(unix time, peer) of every deferred-EVPN-update record in rustbgpd.log."""
    events = []
    try:
        with (Path(run_dir) / "rustbgpd.log").open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                # Cheap prefilter; JSON may escape the dash, so match the tail.
                if "EVPN update deferred" not in line:
                    continue
                try:
                    record = strict_json_loads(line)
                    fields = record["fields"]
                    if fields["message"] != DEFERRED_MESSAGE:
                        continue
                    stamp = datetime.fromisoformat(
                        record["timestamp"].replace("Z", "+00:00")).timestamp()
                    events.append((stamp, str(fields.get("peer"))))
                except (ValueError, TypeError, KeyError) as exc:
                    return events, f"line {number}: unreadable deferral record: {exc}"
    except (OSError, UnicodeError) as exc:
        return events, f"cannot read rustbgpd.log: {exc}"
    return events, None


def deferral_recovery(run_dir: str, epochs: list[dict], meta: dict,
                      daemon_log: dict) -> dict:
    """Every in-window deferral must be followed by an exact epoch check."""
    events, error = deferral_events(run_dir)
    if error is None and not daemon_log["pass"]:
        error = "daemon log evidence is incomplete (see daemon_log)"
    teardown = daemon_log["value"]["first_administrative_shutdown_unix"]
    gated = [(t, p) for t, p in events if teardown is None or t < teardown]
    unrecovered, checked = [], set()
    for stamp, peer in gated:
        # Compare against the driver's own check time, never the runner's
        # cycles.log stamp (log polling can copy an earlier check into a
        # later second). Equal or unknown is not proof.
        stamp_us = round(stamp * 1_000_000)
        later = next(
            (e for e in epochs
             if isinstance(e.get("check_wall_us"), int) and e["check_wall_us"] > stamp_us),
            None,
        )
        if later is None:
            reason = "no later epoch check"
        else:
            bad = epoch_defects(later, meta)
            checked.add(later.get("n"))
            reason = f"epoch {later.get('n')}: " + "; ".join(bad) if bad else None
        if reason and len(unrecovered) < 20:
            unrecovered.append({"deferred_at": iso(stamp), "peer": peer, "reason": reason})
    return {
        "value": {
            "count": len(gated),
            "first": iso(gated[0][0]) if gated else None,
            "last": iso(gated[-1][0]) if gated else None,
            "peers": len({p for _, p in gated}),
            "checked_by_epochs": sorted(checked),
            "teardown_excluded": len(events) - len(gated),
            "unrecovered": unrecovered,
            "error": error,
        },
        "pass": error is None and not unrecovered,
    }


def iso(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, tz=rs.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def allocated_slope_gate(rows: list[dict], min_slope_seconds: float) -> dict:
    """The shared late-window slope limit, on allocated memory instead of RSS.

    A client flap can start threads that keep free pages in more allocator
    arenas, so one late burst moves RSS without any growth in live data.
    """
    points = [(float(r["elapsed_sec"]), float(r["allocated_mb"])) for r in rows]
    late = [p for p in points if p[0] >= 0.75 * points[-1][0]] if points else []
    span = late[-1][0] - late[0][0] if len(late) >= 2 else 0.0
    slope_window = len(late) >= 2 and span >= min_slope_seconds
    slope = (rs.linreg([t / 3600 for t, _ in late], [mb for _, mb in late])
             if slope_window else None)
    evaluated = slope_window and slope is not None and math.isfinite(slope)
    note = (f"late window {span:.0f}s < {min_slope_seconds:.0f}s: not evaluated"
            if not slope_window else "late-window slope is not finite: not evaluated")
    return {
        "value": slope, "limit": rs.RSS_LATE_SLOPE_LIMIT,
        "pass": evaluated and slope < rs.RSS_LATE_SLOPE_LIMIT,
        "note": None if evaluated else note,
    }


def round_order(n: int) -> list[str]:
    order = []
    for step in STEPS:
        if step in FLAP_STEPS:
            i = FLAP_STEPS.index(step)
            flap = f"flap {len(FLAP_STEPS) * (n - 1) + i + 1} client {FLAP_CLIENTS[i]}"
            order += [f"{flap} down", f"{flap} up"]
        elif step in RELOAD_STEPS:
            reload = f"reload {2 * n - 1 + RELOAD_STEPS.index(step)}"
            order += [f"{reload} issued", f"{reload} complete"]
        order.append(f"step {step}")
    return order


def check_rounds(epochs: list[dict], meta: dict, start: float, end: float) -> dict:
    """Every step belongs to the round it precedes, not just to the run."""
    defects = []
    slowest = {}
    total = meta["type2_per_client"] + meta["type5_per_client"]
    previous = int(start) * 1_000_000
    for n, epoch in enumerate(epochs, 1):
        order = round_order(n)
        if epoch["_order"] != order:
            at, found, expected = next(
                (i, a, b) for i, (a, b) in enumerate(zip_longest(epoch["_order"], order)) if a != b)
            defects.append(f"epoch {n}: record {at + 1} is {found!r}, expected {expected!r}")
        replay = (total, meta["type2_per_client"], 0)[(n - 1) % 3]
        for step in epoch["_steps"]:
            name = step.get("step")
            want = {"n": n, "receivers": meta["peers"]}
            if name == "churn":
                want.update(plain=1, enhanced=1)
                if step.get("paused_ms", 0) < 1000 or step.get("slow_cycles", 0) < 2:
                    defects.append(f"epoch {n}: insufficient pause or slow reads")
                if step.get("writer_bytes", 0) < 1:
                    defects.append(f"epoch {n}: the stopped reader never held up the daemon's writer")
                # The table's own time starts at the same resume, so it can't be shorter.
                if not 0 <= step.get("refreshed_ms", -1) <= min(step.get("converge_ms", -1), STEP_LIMIT_MS):
                    defects.append(f"epoch {n}: invalid refreshed_ms={step.get('refreshed_ms')}")
            elif name in ("late", "rtc_return"):
                want.update(eor=1)
            elif name in ("gr_replay", "llgr_replay"):
                want.update(stale=total, replay=replay, eor=1)
            for key, expected in want.items():
                if step.get(key) != expected:
                    defects.append(f"epoch {n} {name}: {key}={step.get(key)} expected {expected}")
            ms = step.get("converge_ms", -1)
            low, high = EXPIRED_MS if name == "expired" else (0, STEP_LIMIT_MS)
            if not low <= ms <= min(meta["converge_cap_sec"] * 1000, high):
                defects.append(f"epoch {n} {name}: invalid converge_ms={ms}")
            elif name in STEPS:
                slowest[name] = max(slowest.get(name, 0), ms)
        # The runner stamps whole seconds when it copies a line. Its stamp
        # may be later than the check, never an earlier second.
        for record in (*epoch["_steps"], epoch):
            checked = record.get("check_wall_us", 0)
            if not previous <= checked < (min(end, record["_ts"]) + 1) * 1_000_000:
                defects.append(f"epoch {n} {record.get('step', 'final')}: invalid check_wall_us={checked}")
            previous = checked
        if len(defects) >= 20:
            break
    return {
        "value": {"rounds": len(epochs), "max_converge_ms": slowest, "defects": defects[:20]},
        "pass": len(epochs) == meta["planned_epochs"] >= 3 and not defects,
    }


def progress(rows: list[dict], epochs: list[dict], meta: dict, start: float, end: float) -> dict:
    # The log copier can drain a backlog in one second. Count only checks
    # timed by the driver itself, including the gaps at both ends.
    times = [e.get("check_wall_us", 0) for e in epochs]
    points = [int(start) * 1_000_000, *times, int(end) * 1_000_000]
    gap = max(b - a for a, b in zip(points, points[1:])) / 1_000_000
    elapsed = float(rows[-1]["elapsed_sec"]) - float(rows[0]["elapsed_sec"])
    began = rs.finite_number(meta.get("measured_start_monotonic"))
    finished = rs.finite_number(meta.get("measured_end_monotonic"))
    duration = meta["soak_seconds"]
    max_elapsed = duration + meta["epoch_sec"]
    limit = meta["epoch_sec"] + 60
    return {
        "value": {"elapsed_sec": elapsed, "wall_sec": end - start, "longest_gap_sec": gap},
        "limit": {"elapsed_at_least": duration, "elapsed_at_most": max_elapsed,
                  "longest_gap_sec": limit},
        "pass": bool(times) and duration <= elapsed <= max_elapsed
        and duration <= end - start <= max_elapsed
        and began is not None and finished is not None
        and began + duration <= finished <= began + max_elapsed
        and gap <= limit and all(a < b for a, b in zip(times, times[1:])),
    }


def probe_gates(path: Path, start: float, end: float) -> dict:
    """Stream the two probe series. Only update waits need a percentile."""
    counts = {"wait": 0, "readyz": 0}
    last = dict.fromkeys(counts, start)
    gaps = dict.fromkeys(counts, 0.0)
    maxima = dict.fromkeys(counts, 0.0)
    waits = []
    problems = []
    unseen = 0
    try:
        with path.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                row = strict_json_loads(line)
                if not line.endswith("\n") or not isinstance(row, dict):
                    raise ValueError(f"line {number}: incomplete probe record")
                event = row.get("event")
                if event in ("loss", "finding"):
                    if len(problems) < 10:
                        problems.append(row)
                    continue
                t = rs.finite_number(row.get("t"))
                began = rs.finite_number(row.get("start"))
                seconds = rs.finite_number(row.get("seconds"))
                if (event not in counts or t is None or began is None or not 0 < began <= t
                        or seconds is None or seconds < 0):
                    raise ValueError(f"line {number}: invalid probe record")
                maxima[event] = max(maxima[event], seconds)
                if event == "wait" and row.get("seen") is not True:
                    unseen += 1
                # The probe can start before the baseline and stop after the
                # final sample. Neither tail can prove coverage of this run.
                if t < start or t >= end + 1:
                    continue
                if t < last[event]:
                    raise ValueError(f"line {number}: {event} went backwards")
                counts[event] += 1
                gaps[event] = max(gaps[event], t - last[event])
                last[event] = t
                if event == "wait":
                    waits.append(seconds)
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        problems.append(str(exc))

    gates = {"probe_evidence": {"value": problems, "pass": not problems}}
    waits.sort()
    for event, name in (("readyz", "probe_readyz"), ("wait", "unrelated_client")):
        gap = max(gaps[event], end - last[event])
        gate = gates[name] = {
            "value": maxima[event] if counts[event] else None,
            "count": counts[event], "limit": WAIT_LIMIT_SEC,
            "longest_gap": gap, "gap_limit": PROBE_GAP_SEC,
            "pass": counts[event] > 0 and maxima[event] <= WAIT_LIMIT_SEC and gap <= PROBE_GAP_SEC,
        }
        if event == "wait":
            p99 = waits[int(0.99 * len(waits))] if waits else None
            gate.update(p99=p99, p99_limit=WAIT_P99_SEC, unseen=unseen)
            gate["pass"] = gate["pass"] and unseen == 0 and p99 <= WAIT_P99_SEC
    return gates


def reflector_gates(run: Path, rows: list[dict], epochs: list[dict], meta: dict) -> dict:
    start, end = rs.parse_ts(rows[0]["timestamp"]), rs.parse_ts(rows[-1]["timestamp"])
    livez = max(float(r["livez_ms"]) for r in rows)
    misses = sum(int(r["livez_code"]) != 200 for r in rows)
    drops = max(int(r["log_drops"]) for r in rows)
    stale = int(rows[-1]["refresh_stale"])
    return {
        "evpn_steps": check_rounds(epochs, meta, start, end),
        "progress": progress(rows, epochs, meta, start, end),
        "livez": {"value": {"max_ms": livez, "bad_status": misses}, "limit": 1000,
                  "pass": not misses and livez <= 1000},
        "log_drops": {"value": drops, "limit": 0, "pass": drops == 0},
        "refresh_stale": {"value": stale, "limit": 0, "pass": stale == 0},
        **probe_gates(run / "probe.jsonl", start, end),
    }


def evpn_identity(meta: dict) -> tuple[dict, list[str]]:
    peer = meta.get("management_evpn_peer")
    errors = [] if peer == EVPN_PEER else [
        f"run metadata management_evpn_peer {peer!r} is not client 0 ({EVPN_PEER})"]
    return {"evpn_peer": peer}, errors


def analyze(run_dir: str, rows: list[dict], cycle_lines: list[str], meta: dict,
            management_raw: bytes, min_slope_seconds: float) -> dict:
    cycles = rs.parse_cycles(cycle_lines)
    current = "reflector_version" in meta
    evpn = parse_evpn_cycles(cycle_lines, current)
    if current:
        measured_start = rs.parse_ts(rows[0]["timestamp"])
        measured_end = rs.parse_ts(rows[-1]["timestamp"])
        for n, flap in evpn["flaps"].items():
            for state in ("down", "up"):
                if state in flap and not (
                        measured_start - 2 <= flap[state] <= measured_end + 2):
                    raise ValueError(
                        f"flap {n} {state} time {flap[state]} outside measured run")
    wire_meta = {**meta, "peers": meta["peers"] + 2} if current else meta
    daemon_log = analyze_daemon_log(run_dir, require_banner=True)
    cycles["sighup_settled"] = daemon_log["value"]["sighup_settlements_unix"]
    base = rs.analyze(rows, cycles, {**wire_meta, "planned_trips": 0}, min_slope_seconds)
    gates = {name: base["gates"][name] for name in REUSED_GATES}
    if current:
        gates.update(reflector_gates(Path(run_dir), rows, evpn["epochs"], meta))
    if "allocated_mb" in rows[0]:
        del gates["rss_late_slope_per_hour"]
        gates["allocated_late_slope_per_hour"] = allocated_slope_gate(rows, min_slope_seconds)
    peak = base["peak_rss_mb"]
    peak_limit = REFLECTOR_RSS_PEAK_LIMIT_MB if current else EVPN_RSS_PEAK_LIMIT_MB
    gates["rss_peak_mb"] = {
        "value": peak, "limit": peak_limit,
        "pass": peak is not None and peak < peak_limit,
    }

    issued, complete = len(cycles["reload_issued"]), len(cycles["reload_complete"])
    planned_reloads = meta["planned_reloads"]
    gates["reload_accounting"] = {
        "value": {"issued": issued, "complete": complete, "planned": planned_reloads},
        "pass": planned_reloads > 0 and issued == complete == planned_reloads
        and sorted(cycles["reload_complete"]) == list(range(1, planned_reloads + 1)),
    }
    gates["session_floor"] = session_floor(rows, evpn["flaps"], wire_meta)
    gates["flap_accounting"] = check_flaps(evpn["flaps"], meta)
    executed = gates["flap_accounting"]["value"]["executed"]
    gates["flap_budget"] = flap_budget(rows, executed)
    exceeded = [int(r["max_prefix_exceeded_total"]) for r in rows]
    gates["max_prefix_flat"] = {
        "value": max(exceeded) if exceeded else None, "limit": 0,
        "pass": bool(exceeded) and max(exceeded) == 0,
    }
    gates["evpn_convergence"] = check_epochs(evpn["epochs"], meta)
    gates["evpn_terminal_receipt"] = check_receipt(evpn["receipts"], meta)
    gates["evpn_sessions_not_lost"] = {"value": evpn["lost"][:20], "pass": not evpn["lost"]}
    gates["sent_counters_monotone"] = sent_series_monotone(
        Path(run_dir) / "metrics-snapshots.txt.gz")
    gates["daemon_log"] = daemon_log
    gates["evpn_deferral_recovery"] = deferral_recovery(
        run_dir, evpn["epochs"], meta, gates["daemon_log"])
    gates.update(rs.analyze_management_load(
        management_raw, wire_meta,
        gates["daemon_log"]["value"]["first_administrative_shutdown_unix"],
        cycles, EVPN_OPERATIONS, evpn_identity, run_dir,
    ))
    return {
        "verdict": "pass" if all(g["pass"] for g in gates.values()) else "fail",
        "samples": len(rows),
        "epochs": len(evpn["epochs"]),
        "flaps_executed": executed,
        "reloads_complete": complete,
        "peak_rss_mb": base["peak_rss_mb"],
        "rss_late_slope_per_hour": base["rss_late_slope_per_hour"],
        "intern_late_slope_per_hour": base["intern_late_slope_per_hour"],
        "slope_window_evaluated": base["slope_window_evaluated"],
        "gates": gates,
    }


def validate_plan(meta: dict) -> None:
    if type(meta["reflector_version"]) is not int or meta["reflector_version"] != 1:
        raise ValueError("unsupported reflector_version")
    epochs = meta["planned_epochs"]
    if meta["peers"] < 12 or epochs < 3:
        raise ValueError("reflector soak needs at least 12 EVPN clients and 3 epochs")
    if (meta["shift2_per_epoch"] > meta["type2_per_client"]
            or meta["shift5_per_epoch"] > meta["type5_per_client"]):
        raise ValueError("churn exceeds the route window")
    want = {
        "soak_seconds": epochs * meta["epoch_sec"],
        "expected_per_client": (meta["peers"] - 1) * (meta["type2_per_client"] + meta["type5_per_client"]),
        "flap_every": 1, "reload_every": 1,
        "planned_flaps": len(FLAP_CLIENTS) * epochs, "planned_reloads": 2 * epochs,
    }
    for key, expected in want.items():
        if meta[key] != expected:
            raise ValueError(f"run.json: {key}={meta[key]} expected {expected}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze the EVPN route-reflector soak")
    parser.add_argument("run_dir")
    parser.add_argument("--output", help="Write verdict JSON to this path")
    parser.add_argument("--min-slope-seconds", type=float, default=3600.0)
    args = parser.parse_args()
    run = Path(args.run_dir)
    try:
        meta = strict_json_loads((run / "run.json").read_text(encoding="utf-8"))
        if not isinstance(meta, dict):
            raise ValueError("run.json is not an object")
        current = "reflector_version" in meta
        required = rs.REQUIRED | REFLECTOR_COLUMNS if current else rs.REQUIRED
        with (run / "samples.csv").open(newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            columns = check_csv_columns(reader.fieldnames or [])
            missing = required - set(columns)
            if missing:
                print("error: missing required columns: " + ", ".join(sorted(missing)),
                      file=sys.stderr)
                return 2
            rows = list(reader)
        cycle_lines = (run / "cycles.log").read_text(encoding="utf-8").splitlines()
        if not current and ((run / "probe.jsonl").exists() or any("evpn_step" in line for line in cycle_lines)):
            raise ValueError("run.json missing reflector_version for step or probe evidence")
        management_raw = (run / "management-plane-load.jsonl").read_bytes()
    except (OSError, ValueError) as e:
        print(f"error reading run dir: {e}", file=sys.stderr)
        return 2
    for key in META_INTS:
        if isinstance(meta.get(key), bool) or not isinstance(meta.get(key), int) \
                or meta[key] <= 0:
            print(f"error: run.json missing positive integer {key}", file=sys.stderr)
            return 2
    if meta.get("management_load_file") != "management-plane-load.jsonl":
        print("error: run.json has invalid management_load_file", file=sys.stderr)
        return 2
    if not rows:
        print("error: samples.csv is empty", file=sys.stderr)
        return 2
    counters = rs.COUNTERS | {"livez_code", "log_drops", "refresh_stale"}
    previous_stamp = None
    for line, row in enumerate(rows, 2):
        for column in required - {"timestamp"}:
            value = rs.safe_float(row.get(column))
            if value is None:
                print(f"error: row {line}: invalid {column}", file=sys.stderr)
                return 2
            try:
                check_nonnegative(value, column, line=line)
            except ValueError:
                print(f"error: row {line}: invalid {column}", file=sys.stderr)
                return 2
            if column in counters and not value.is_integer():
                print(f"error: row {line}: invalid {column}", file=sys.stderr)
                return 2
        if "allocated_mb" in row and not (rs.safe_float(row["allocated_mb"]) or 0) > 0:
            print(f"error: row {line}: invalid allocated_mb", file=sys.stderr)
            return 2
        try:
            stamp = rs.parse_ts(row["timestamp"])
            if current and previous_stamp is not None and stamp < previous_stamp:
                raise ValueError("timestamp went backwards")
            previous_stamp = stamp
        except (ValueError, TypeError):
            print(f"error: row {line}: invalid timestamp", file=sys.stderr)
            return 2
    try:
        check_time_order([float(r["elapsed_sec"]) for r in rows],
                         label="elapsed_sec", strict=True)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    try:
        if current:
            validate_plan(meta)
            if not 0 <= args.min_slope_seconds <= 3600:
                raise ValueError("reflector --min-slope-seconds must be in 0..3600")
        result = analyze(args.run_dir, rows, cycle_lines, meta, management_raw,
                         args.min_slope_seconds)
        out = json.dumps(result, indent=2, allow_nan=False)
    except (ValueError, TypeError, OverflowError) as exc:
        print(f"error analyzing run: {exc}", file=sys.stderr)
        return 2
    print(out)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    return 0 if result["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
