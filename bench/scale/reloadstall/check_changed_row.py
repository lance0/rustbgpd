#!/usr/bin/env python3
"""Report one `one-changed-row-per-reply` reload campaign: legs S, X, X, S.

This is a report-only stress case. It never passes or fails anything, so its
only outcomes are a report (exit 0) or INVALID (exit 2). It reads one folder
holding exactly the four legs. It never pools reloads, and it refuses results
from any other mode. With two legs per arm, it makes no claim about statistical
significance.
"""
import argparse
from bisect import bisect_left
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import check_pacing_window as pacing
from check_pacing_window import integer, require

SCHEMA = "reloadstall-changed-row-v1"
MODE = "one-changed-row-per-reply"
LEGS = (("changed-row-1-S", "S"), ("changed-row-2-X", "X"),
        ("changed-row-3-X", "X"), ("changed-row-4-S", "S"))
RELOADS = ("reload_b", "reload_a")

PEERS, PREFIXES, FIRST_SOURCE_ROWS = 700, 400_400, 200_000
PRODUCERS = PEERS - 1
PROBES = 500
SCRAPES = 19  # After window probes 25, 50 ... 475.
FIRST_MED = 1_000
# Each producer sends its first row alone, then up to 900 rows per UPDATE.
QUOTIENT, EXTRA = divmod(PREFIXES - FIRST_SOURCE_ROWS, PRODUCERS - 1)
SLICES = [FIRST_SOURCE_ROWS] + [QUOTIENT + (i < EXTRA) for i in range(PRODUCERS - 1)]
UPDATES = sum(1 + -(-(rows - 1) // 900) for rows in SLICES)
# 43 bytes of header and shared attributes per UPDATE, 4 per /24 and 7 per MED.
INITIAL = dict(initial_rows=PREFIXES, initial_messages=UPDATES,
               initial_bytes=43 * UPDATES + 4 * PREFIXES + 7 * PRODUCERS)
# Every reply also ends with one 23-byte test-added End-of-RIB.
REPLIES = dict(refresh_requests=PEERS, refresh_replies=PEERS, reply_rows=PREFIXES,
               reply_markers=PEERS, rib_eor_turns=PEERS)
REPLY_LOAD = dict(reply_messages=UPDATES + PEERS,
                  reply_bytes=INITIAL["initial_bytes"] + 23 * PEERS)

# Every GEN_* and RELOADSTALL_* setting is recorded, so an exact match also
# rules out denials, extra policy, filters, flaps, joins and bulk work.
INPUTS = dict(N_PEERS=str(PEERS), TOTAL_PREFIXES=str(PREFIXES), RELOADS="2", CHANGED_PEERS="",
              FLAPSTORM="", PROBE_PREFIXES="", GEN_UPDATE_WAIT="1", RELOADSTALL_UPDATE_WAIT="1",
              RELOADSTALL_PACING_FIRST_SOURCE_ROWS=str(FIRST_SOURCE_ROWS))
FREE_INPUTS = {"PORT", "CONTROL_SECS", "BIRD_THREADS"}  # Equal on all four legs.
CONFIG = ("config.toml", "gen-a.rpol", "gen-b.rpol")
LABELS = {f"changed_row_{name}" for name in
          ("shape", "pair", "reload", "retirement", "sample", "summary", "lifetime")}


def exact(record, expected, reason):
    for key, value in expected.items():
        require(integer(record, key) == value, f"{reason}: {key} is {record[key]}, expected {value}")


def read_records(path):
    rows = {label: [] for label in LABELS}
    with path.open() as handle:
        for line in handle:
            name, _, raw = line.partition(" ")
            if name in rows:
                rows[name].append(json.loads(raw))
            else:
                require(not name.startswith(("pacing_", "update_wait", "changed_row")),
                        f"record from another mode: {name}")
    return rows


def one(rows, name):
    require(len(rows[f"changed_row_{name}"]) == 1, f"missing or duplicate changed_row_{name}")
    return rows[f"changed_row_{name}"][0]


def load_identity(leg, arm):
    """Everything that must be equal on all four legs, except the arm."""
    cell = leg / "rustbgpd"
    require((cell / "status").read_text().strip() == "pass", "unsuccessful matrix cell")
    require(not (leg / "INVALID").exists(), "leg marked INVALID")
    with (cell / "quiet.tsv").open() as handle:
        quiet = list(csv.DictReader(handle, delimiter="\t"))
    require(len(quiet) == 2 and all(row["quiet"] == "true" for row in quiet), "host not quiet")
    provenance = cell / "provenance.json"
    subprocess.run([sys.executable, str(pacing.MATRIX), str(provenance), "rustbgpd"], check=True)
    identity = json.loads(provenance.read_text())
    inputs = identity["workload"]["inputs"]
    require(inputs.pop("RELOADSTALL_CHANGED_ROW") == arm, "wrong arm in provenance")
    require({k: v for k, v in inputs.items() if k not in FREE_INPUTS} == INPUTS, "wrong workload inputs")
    identity["config"] = {name: hashlib.sha256((cell / "scenario" / name).read_bytes()).hexdigest()
                          for name in CONFIG}
    return identity


def load_memory(cell):
    memory = pacing.measurements(cell / "vmhwm", {"VmHWM": " kB", "VmRSS": " kB"})
    memory.update(pacing.measurements(
        cell / "cgroup-memory", {"cg_peak": " kB", "cg_current": " kB", "cg_swap_max": ""}))
    require(memory["VmHWM"] >= memory["VmRSS"] > 0 and memory["cg_peak"] >= memory["cg_current"] > 0,
            "invalid daemon memory")
    require(memory["cg_swap_max"] == 0, "swap enabled")
    return memory


def probe_window(record, samples, stamps):
    start = integer(record, "start_us")
    left = bisect_left(stamps, start)
    right = left + PROBES
    require(0 < left and right < len(samples), "the probe train doesn't cover 500 probes from SIGHUP")
    window = samples[left:right]
    require(integer(record, "probes") == PROBES, "wrong probe count")
    require((integer(record, "first_seq"), integer(record, "last_seq"), integer(record, "window_end_us"))
            == (window[0]["seq"], window[-1]["seq"], window[-1]["sent_us"]), "wrong grading window")
    gap = max(stamps[i] - stamps[i - 1] for i in range(left, right + 1))
    require(gap <= 40_000, "probe source missed the 40 ms cadence guard")
    pending = sum(sample["arrived_us"] >= start for sample in samples[:left])
    return window, gap, pending


def reload_times(record, receipt, groups, events):
    """When the one clean batch committed and when the last daemon event happened."""
    start, end = integer(record, "start_us"), integer(record, "window_end_us")
    applied, wire = integer(record, "applied_us"), integer(record, "wire_end_us")
    require(start <= applied <= end and start <= wire <= end, "work finished outside the window")
    # The shared retirement check also needs when the harness saw the daemon's
    # last event. That's after the window, so it isn't when the work finished.
    observed = integer(receipt, "observed_us")
    phase = dict(phase=record["phase"], start_us=start, end_us=max(applied, wire, observed),
                 reload=dict(wire_end_us=wire, refresh_settled_us=max(applied, wire)))
    proof = pacing.reload_retirement(phase, receipt, groups, events)
    path = [(batch["kind"], batch["outcome"]) for batch in proof["path"]]
    require(path == [("clean", "committed")], "expected exactly one clean committed batch")
    # Use the latest monotonic time each daemon timestamp could mean.
    _, offset, high = pacing.clock_offsets(receipt)
    mine = [(kind, stamp - offset) for kind, stamp, _ in events if start + offset <= stamp <= observed + high]
    require(all(at <= end for _, at in mine), "daemon work finished outside the window")
    commit, = (at for kind, at in mine if kind == pacing.BATCH)
    return commit, max(at for _, at in mine), len(mine)


def summarize(window, start, commit):
    waits = sorted(sample["arrived_us"] - sample["sent_us"] for sample in window)
    later = [sample["arrived_us"] - sample["sent_us"] for sample in window
             if 260_000 <= sample["sent_us"] - commit <= 560_000]
    return dict(
        probes=len(window), direct=sum(sample["direct"] for sample in window),
        max_us=waits[-1], p99_us=waits[((len(waits) - 1) * 99 + 50) // 100],
        waits_of_50_ms_or_more=[
            dict(seq=sample["seq"], wait_us=sample["arrived_us"] - sample["sent_us"],
                 sent_after_sighup_us=sample["sent_us"] - start, sent_after_commit_us=sample["sent_us"] - commit)
            for sample in window if sample["arrived_us"] - sample["sent_us"] >= 50_000],
        sent_260_to_560_ms_after_commit=dict(probes=len(later), max_us=max(later, default=None)))


def reload_result(arm, round_number, record, receipt, groups, samples, stamps, events):
    window, gap, pending = probe_window(record, samples, stamps)
    commit, last_event, counted = reload_times(record, receipt, groups, events)
    start, end = record["start_us"], record["window_end_us"]
    exact(record, dict(scrapes=SCRAPES) | REPLY_LOAD, "wrong load")
    exact(record, REPLIES, "wrong replies")
    rows = PREFIXES * PRODUCERS
    exact(record, dict(receivers=PEERS, expected_rows=rows, wire_rows=rows), "wrong inventory")
    med = FIRST_MED + (round_number if arm == "X" else 0)
    require(record["first_row_meds"] == {str(med): PRODUCERS * PRODUCERS}, "wrong first-row MEDs")
    require(record["fallbacks"].keys() == pacing.LABELS["fallbacks"]
            and record["transitions"].keys() == pacing.LABELS["transitions"], "wrong counter roster")
    fallbacks, transitions = (pacing.counter_delta(record, key) for key in ("fallbacks", "transitions"))
    require(not any(fallbacks.values()), "fallback")
    exact(record, dict(sighup_applied=1), "wrong reload")
    require({k: v for k, v in transitions.items() if v} == {"committed": 1}, "expected exactly one commit")
    exact(record, dict(established=PEERS, session_transitions=0), "session change")
    result = dict(start_us=start, window_end_us=end, commit_after_sighup_us=commit - start,
                  wire_end_after_sighup_us=record["wire_end_us"] - start,
                  last_daemon_event_after_sighup_us=last_event - start,
                  applied_seen_after_sighup_us=record["applied_us"] - start,
                  max_send_gap_us=gap, pending_at_sighup=pending, med=med,
                  **summarize(window, start, commit))
    return result, counted


def load_leg(root, name, arm):
    cell = root / name / "rustbgpd"
    identity = load_identity(root / name, arm)
    memory = load_memory(cell)
    rows = read_records(cell / "reloadstall.log")
    shape = one(rows, "shape")
    require((shape["schema"], shape["mode"], shape["arm"]) == (SCHEMA, MODE, arm), "wrong schema, mode or arm")
    exact(shape, dict(peers=PEERS, prefixes=PREFIXES, first_source_rows=FIRST_SOURCE_ROWS), "wrong shape")
    exact(shape, INITIAL, "wrong initial load")
    pair, summary, samples = one(rows, "pair"), one(rows, "summary"), rows["changed_row_sample"]
    require(pair["train_enabled"] is True, "probe train disabled")
    exact(pair, dict(established=2, eor=2, source=PEERS, witness=PEERS + 1), "wrong source/witness pair")
    pacing.check_train(samples, summary, PEERS)

    records, receipts = rows["changed_row_reload"], rows["changed_row_retirement"]
    for kind in (records, receipts):
        require([r["phase"] for r in kind] == list(RELOADS), "missing, duplicate or unordered reload")
    require(len({integer(r, "operation_id", 1) for r in receipts}) == 2, "ambiguous reload operation")
    groups = [dict(phase=r["phase"], before=r["groups_before"], after=r["groups_after"]) for r in records]
    pacing.reload_groups(groups, PEERS)
    require(integer(records[0], "window_end_us") < integer(records[1], "start_us"), "overlapping windows")
    windows = [dict(start_us=r["start_us"], end_us=integer(r, "window_end_us")) for r in records]
    compiler = pacing.compiler_coverage(cell / "compiler-watch.json", rows["changed_row_lifetime"], windows,
                                        True, integer(samples[-1], "arrived_us"))
    events = pacing.retirement_events(cell / "daemon.log")
    stamps = [sample["sent_us"] for sample in samples]
    results, counted = {}, 0
    for number, (record, receipt, group) in enumerate(zip(records, receipts, groups, strict=True), 1):
        try:
            results[record["phase"]], seen = reload_result(
                arm, number, record, receipt, group, samples, stamps, events)
        except ValueError as error:
            raise ValueError(f"{record['phase']}: {error}") from error
        counted += seen
    require(counted == len(events), "daemon reload work outside both windows")
    return identity, dict(leg=name, arm=arm, reloads=results, memory=memory, compiler_watch=compiler)


def compare(legs, phase):
    """Compare the two S maxima with the two X maxima for one reload."""
    values = {arm: [leg["reloads"][phase]["max_us"] for leg in legs if leg["arm"] == arm] for arm in "SX"}
    ranges = {arm: [min(v), max(v)] for arm, v in values.items()}
    if ranges["X"][0] > ranges["S"][1]:
        result = "X_ABOVE_S"
    elif ranges["X"][1] < ranges["S"][0]:
        result = "X_BELOW_S"
    else:
        result = "UNDECIDED"
    return dict(metric="max_us", ranges=ranges, result=result)


def report(root):
    folders = sorted(path.name for path in root.iterdir() if path.is_dir())
    require(folders == [name for name, _ in LEGS],
            f"expected exactly the four leg folders, found {folders}")
    identity, legs, finished = None, [], 0
    for name, arm in LEGS:
        try:
            current, leg = load_leg(root, name, arm)
            require(identity in (None, current),
                    "hashes, source, toolchain, host, config or workload differs from leg 1")
            require(finished < leg["compiler_watch"]["start_unix_us"], "legs ran out of S, X, X, S order")
        except (ValueError, KeyError, TypeError, AttributeError, IndexError,
                OSError, subprocess.CalledProcessError) as error:
            raise ValueError(f"{name}: {type(error).__name__}: {error}") from error
        identity, finished = current, leg["compiler_watch"]["end_unix_us"]
        legs.append(leg)
    return dict(
        status="REPORT_ONLY",
        limits="Stress case, not a typical client mix. It can't pass or fail the pacing finish line. "
               "With two legs per arm, it can't show statistical significance.",
        daemon_sha256=identity["workload"]["sha256"],
        observer_sha256=identity["sources"]["reloadstall"]["sha256"],
        legs=legs, comparisons={phase: compare(legs, phase) for phase in RELOADS})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="folder holding exactly changed-row-{1-S,2-X,3-X,4-S}")
    args = parser.parse_args()
    try:
        result = report(args.root)
    except (OSError, ValueError) as error:
        result = dict(status="INVALID", reason=str(error))
    print(json.dumps(dict(schema=SCHEMA, mode=MODE) | result, indent=2))
    return 0 if result["status"] == "REPORT_ONLY" else 2


if __name__ == "__main__":
    sys.exit(main())
