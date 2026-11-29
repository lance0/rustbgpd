#!/usr/bin/env python3
"""Grade paired reloadstall pacing-window matrix cells from their saved wire receipts."""
import argparse
from bisect import bisect_left, bisect_right
import csv
import json
from pathlib import Path
import re
import subprocess
import sys

PHASES = ("join", "reload_b", "reload_a", "flap", "bulk_announce", "bulk_withdraw", "bulk", "departure")
# Telemetry initializes every PacedJob × PacedFallbackCause, including zero series.
JOBS = ("first_group_build", "per_client_best_build", "reload_build", "initial_replay",
        "source_departure", "release_fanout", "grouped_resync", "source_retirement")
CAUSES = ("group_changed", "already_dirty", "scan_repair_limit", "cohort_lag", "change_outside_scan",
          "missing_proof", "peer_limit", "daemon_limit", "allocation_failure", "writer_unavailable",
          "commit_refused", "release_fanout", "forced_resync", "selection_release", "ineligible_shape",
          "ungrouped", "replay_cap", "unpublished_table", "prefix_limit", "retained_proof", "orf_pending",
          "proof_state", "proof_budget", "policy_evaluation", "source_changed", "lag", "slot_busy",
          "clean_transition", "owed_row_cap")
LABELS = {"fallbacks": {f"{job}/{cause}" for job in JOBS for cause in CAUSES},
          "transitions": {"committed", "fallback_handoff", "fallback_cleanup_error"}}
MATRIX = Path(__file__).resolve().parent.parent / "matrix" / "verify-provenance.py"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def integer(obj, key, minimum=0):
    value = obj[key]
    require(type(value) is int and value >= minimum, f"invalid {key}: {value!r}")
    return value


def measurements(path, units):
    data = path.read_text()
    result = {}
    for key, unit in units.items():
        matches = re.findall(rf"^{key}:[ \t]+(\d+){unit}$", data, re.MULTILINE)
        require(len(matches) == 1, f"{path.name}: missing or duplicate {key}")
        result[key] = int(matches[0])
    return result


def compiler_coverage(path, lifetimes, windows, required):
    if not required and not path.is_file():
        return {"status": "not_recorded"}
    require(len(lifetimes) == 1, "missing or duplicate pacing_lifetime")
    start = integer(lifetimes[0], "start_unix_us", 1)
    end = integer(lifetimes[0], "end_unix_us", start + 1)
    duration = integer(windows[-1], "end_us") - integer(windows[0], "start_us")
    require(end - start >= duration > 0, "pacing lifetime too short for measured windows")
    watch = json.loads(path.read_text())
    require(integer(watch, "observed") == 0 and watch["first_compiler"] is None,
            f"compiler sighting: {watch.get('first_compiler')}")
    stamps = watch["samples_unix_us"]
    require(isinstance(stamps, list) and all(type(t) is int and t > 0 for t in stamps)
            and all(a < b for a, b in zip(stamps, stamps[1:])), "invalid compiler sample timestamps")
    pre = bisect_left(stamps, start) - 1
    post = bisect_right(stamps, end)
    require(pre >= 0 and post < len(stamps), "compiler watch did not bracket measured lifetime")
    inside = bisect_left(stamps, end) - bisect_right(stamps, start)
    require(inside > 0, "no compiler sample within measured lifetime")
    max_gap = max(stamps[i + 1] - stamps[i] for i in range(pre, post))
    require(max_gap <= 2_000_000, "gap over 2 seconds in compiler watch")
    return dict(status="observed", start_unix_us=start, end_unix_us=end, samples_in_window=inside,
                preceding_unix_us=stamps[pre], following_unix_us=stamps[post], max_gap_us=max_gap)


def load_leg(cell, probe, peers, prefixes, stable_denial, first_source_rows):
    require((cell / "status").read_text().strip() == "pass", f"{cell}: unsuccessful matrix cell")
    require(not (cell.parent / "INVALID").exists(), f"{cell}: invalidated matrix cell")
    with (cell / "quiet.tsv").open() as handle:
        quiet = list(csv.DictReader(handle, delimiter="\t"))
    require(len(quiet) == 2 and all(row["quiet"] == "true" for row in quiet), f"{cell}: host quiet")
    provenance_file = cell / "provenance.json"
    subprocess.run([sys.executable, str(MATRIX), str(provenance_file), "rustbgpd"], check=True)
    provenance = json.loads(provenance_file.read_text())
    inputs = provenance["workload"]["inputs"]
    require(inputs.pop("RELOADSTALL_UPDATE_WAIT") == str(int(probe)), "wrong probe setting")
    require(inputs.get("RELOADSTALL_PACING_WINDOWS") == "1" and inputs.get("GEN_UPDATE_WAIT") == "1",
            "expected pacing workload and identical configured witness pair")
    require(inputs.get("RELOADSTALL_PACING_DENY", "0") == str(int(stable_denial)), "wrong stable-denial shape")
    require(inputs.get("RELOADSTALL_PACING_FIRST_SOURCE_ROWS", "0") == str(first_source_rows),
            "wrong source-zero assignment in provenance")
    require(inputs["CHANGED_PEERS"] == "" and inputs["FLAPSTORM"] == "" and inputs["RELOADS"] == "2",
            "expected native two-reload fixture with full import/export policy changes")
    require(int(inputs["N_PEERS"]) == peers and int(inputs["TOTAL_PREFIXES"]) == prefixes, "wrong shape")

    mem = measurements(cell / "vmhwm", {"VmHWM": " kB", "VmRSS": " kB"})
    mem.update(measurements(cell / "cgroup-memory", {"cg_peak": " kB", "cg_current": " kB", "cg_swap_max": ""}))
    require(mem["VmHWM"] >= mem["VmRSS"] > 0 and mem["cg_peak"] >= mem["cg_current"] > 0
            and mem["cg_swap_max"] == 0, "missing memory peak or settled reading, or swap enabled")

    phases, samples, summaries, lifetimes = read_log(cell / "reloadstall.log", probe, peers, prefixes, first_source_rows)
    compiler = compiler_coverage(cell / "compiler-watch.json", lifetimes, phases, (peers, prefixes) == (700, 400400))
    return provenance, phases, samples, summaries, mem, compiler


def departure_terminal(phase, receipts, daemon_log):
    require(len(receipts) == 1, "missing or duplicate pacing_departure")
    receipt = receipts[0]
    require(receipt["peer"] == "127.1.0.1", "wrong departure peer")
    anchors = [receipt[key] for key in ("before", "after")]
    for anchor in anchors:
        require(isinstance(anchor, list) and len(anchor) == 3
                and all(type(t) is int and t >= 0 for t in anchor), "invalid departure clock sample")
        lo, epoch, hi = anchor
        require(lo <= hi <= lo + 100, "reversed or wide departure clock sample")
    offset_lo = max(0, *(epoch - hi - 1 for lo, epoch, hi in anchors))
    offset_hi = min(epoch - lo + 1 for lo, epoch, hi in anchors)
    require(offset_lo <= offset_hi, "departure clock samples disagree")
    start, end = integer(phase, "start_us"), integer(phase, "end_us")
    wire = integer(receipt, "wire_end_us", start)
    finish_epoch = integer(receipt, "finish_epoch_us")
    finish = integer(receipt, "finish_us")
    require(anchors[0][2] <= start <= wire <= anchors[1][0] and finish_epoch <= anchors[1][1],
            "clock samples did not bracket wire and departure finish")
    require(finish == finish_epoch - offset_lo and end == max(wire, finish), "wrong departure window end")
    start_epoch, end_epoch = integer(receipt, "start_epoch_us"), integer(receipt, "end_epoch_us")
    require(start_epoch == start + offset_lo and end_epoch == end + offset_hi
            and start_epoch <= finish_epoch <= end_epoch, "wrong departure wall-clock bounds")

    matches = []
    with daemon_log.open() as handle:
        for line in handle:
            if "physical source departure setup poll" not in line:
                continue
            fields = json.loads(line)["fields"]
            require(isinstance(fields, dict), "invalid daemon departure log fields")
            if (fields.get("message") == "physical source departure setup poll"
                    and fields.get("phase") == "finish" and fields.get("peer") == receipt["peer"]):
                stamp = integer(fields, "end_epoch_us")
                if start_epoch <= stamp <= end_epoch:
                    matches.append(stamp)
    require(matches == [finish_epoch], "expected exactly one matching daemon departure finish")
    return receipt


def read_log(path, probe, peers, prefixes, first_source_rows=0):
    rows = {label: [] for label in ("pacing_shape", "pacing_pair", "pacing_reload", "pacing_departure", "pacing_window", "pacing_sample", "update_wait_summary", "pacing_lifetime")}
    with path.open() as handle:
        for line in handle:
            name, _, raw = line.partition(" ")
            if name in rows:
                rows[name].append(json.loads(raw))
    require(len(rows["pacing_shape"]) == 1 and rows["pacing_shape"][0]["peers"] == peers
            and rows["pacing_shape"][0]["prefixes"] == prefixes, "missing or wrong wire-observed shape")
    require(integer(rows["pacing_shape"][0], "first_source_rows") == source_zero(peers, prefixes, first_source_rows),
            "wrong observed source-zero assignment")
    require(len(rows["pacing_pair"]) == 1, "missing or duplicate source/witness establishment receipt")
    pair = rows["pacing_pair"][0]
    require(pair["train_enabled"] is probe and integer(pair, "established") == integer(pair, "eor") == 2
            and integer(pair, "source") == peers and integer(pair, "witness") == peers + 1,
            "wrong source/witness pair, establishment, or EoR")
    phases = rows["pacing_window"]
    require(tuple(r["phase"] for r in phases) == PHASES, "missing, duplicated or out-of-order event")
    departure = phases[-1]
    departure["terminal"] = departure["terminal_error"] = None
    if rows["pacing_departure"] or (peers, prefixes, first_source_rows) == (700, 400400, 200000):
        try:
            departure["terminal"] = departure_terminal(departure, rows["pacing_departure"], path.with_name("daemon.log"))
        except (OSError, ValueError, KeyError, TypeError) as error:
            departure["terminal_error"] = str(error)
    reloads = rows["pacing_reload"]
    require([r["phase"] for r in reloads] == ["reload_b", "reload_a"], "missing, duplicated or unordered reload settlement")
    for phase, reload in zip((r for r in phases if r["phase"].startswith("reload_")), reloads, strict=True):
        phase["reload"] = reload
    require(len(rows["update_wait_summary"]) == int(probe), "unexpected probe summary count")
    require(bool(rows["pacing_sample"]) == probe, "unexpected raw probe train")
    return phases, rows["pacing_sample"], rows["update_wait_summary"], rows["pacing_lifetime"]



def check_train(samples, summary, peers):
    require(integer(summary, "source") == peers and integer(summary, "witness") == peers + 1
            and integer(summary, "interval_ms") == 20, "wrong marker train")
    require(integer(summary, "unarrived") == integer(summary, "invalid")
            == integer(summary, "witness_other_updates") == 0, "missing, invalid or unisolated witness receipt")
    require(integer(summary, "sent", 1) == integer(summary, "arrived", 1) == len(samples), "incomplete raw train")
    last_sent = last_arrival = -1
    coalesced = 0
    for seq, s in enumerate(samples, 1):
        sent, arrived = integer(s, "sent_us"), integer(s, "arrived_us")
        require(integer(s, "seq") == seq and last_sent < sent <= arrived and last_arrival <= arrived,
                f"invalid sequence or timestamp at sample {seq}")
        require(type(s["direct"]) is bool, f"invalid direct flag at sample {seq}")
        if not s["direct"]:
            coalesced += 1
            require(seq < len(samples) and samples[seq]["arrived_us"] == arrived,
                    f"coalesced sample {seq} lacks a later witnessed sequence at its receipt time")
        last_sent, last_arrival = sent, arrived
    require(integer(summary, "coalesced") == coalesced, "raw coalescing disagrees with witness summary")


def wait_result(samples, stamps, start, end):
    left, right = bisect_left(stamps, start), bisect_right(stamps, end)
    inside = samples[left:right]
    require(left > 0 and right < len(samples), "missing marker before or after event")
    max_gap = max(stamps[i] - stamps[i - 1] for i in range(left, right + 1))
    # Include outstanding writes when the action starts, even if several were
    # coalesced. They could be the only witnesses of the start of a stall.
    first_exposed = left
    while first_exposed > 0 and samples[first_exposed - 1]["arrived_us"] >= start:
        first_exposed -= 1
    exposed = samples[first_exposed:right]
    waits = sorted(s["arrived_us"] - s["sent_us"] for s in exposed)
    # Match the percentile index in update_wait.rs using integer arithmetic.
    p99_index = ((len(waits) - 1) * 99 + 50) // 100
    return dict(first_send_us=exposed[0]["sent_us"] if exposed else None,
                 last_send_us=exposed[-1]["sent_us"] if exposed else None,
                 preceding_send_us=stamps[left - 1], following_send_us=stamps[right],
                 samples=len(exposed), sent_during=len(inside), pending_at_start=left - first_exposed,
                 direct=sum(s["direct"] for s in exposed), coalesced=sum(not s["direct"] for s in exposed),
                 missing=0, max_send_gap_us=max_gap, max_us=waits[-1] if waits else None,
                 p99_us=waits[p99_index] if waits else None)


def counter_delta(row, key):
    values = row[key]
    require(isinstance(values, dict) and values.keys() == LABELS[key], f"wrong {key} label roster")
    for label in values:
        integer(values, label)
    return values


def source_zero(peers, prefixes, first_source_rows):
    require(4 <= peers <= prefixes <= 1_000_000, "unsupported fleet shape")
    require(0 <= first_source_rows <= prefixes - (peers - 2), "invalid source-zero assignment")
    if (peers, prefixes) == (700, 400400):
        require(first_source_rows in (0, 200000), "full-shape departure requires uniform or 200000 first-source rows")
    return first_source_rows or (prefixes + peers - 2) // (peers - 1)


def workload(peers, prefixes, stable_denial, first_source_rows=0):
    """Terminal wire inventory sums, with each sourcing member excluded from its own export."""
    source_zero_rows = source_zero(peers, prefixes, first_source_rows)
    sources = peers - 1
    permitted = prefixes - int(stable_denial)
    table = (0, sources, prefixes, peers, sources * permitted)
    cohort = min(50, sources - 1)
    # After the first producer, both fixtures distribute the remainder evenly.
    base, extra = divmod(prefixes - source_zero_rows, sources - 1)
    flap_rows = source_zero_rows + (cohort - 1) * base + min(extra, cohort - 1)
    departed, removed = (1, source_zero_rows) if first_source_rows else (cohort, flap_rows)
    bulk_sources = min(16, sources)
    bulk = bulk_sources * min(16_373, prefixes // bulk_sources)
    survivors = peers - departed
    return {
        "join": (0, sources, prefixes, 1, permitted),
        "reload_b": table,
        "reload_a": table,
        "flap": (0, cohort, flap_rows, peers, sources * permitted),
        "bulk_announce": (0, bulk_sources, bulk, peers, sources * (permitted + bulk)),
        "bulk_withdraw": (0, bulk_sources, bulk, peers, sources * permitted),
        "bulk": (0, bulk_sources, bulk, peers, sources * permitted),
        "departure": (0, departed, removed, survivors, (survivors - 1) * (prefixes - removed)),
    }


def grade(on, off, peers, prefixes, stable_denial=False, first_source_rows=0):
    on_id, on_windows, samples, summaries, on_mem, on_watch = load_leg(on, True, peers, prefixes, stable_denial, first_source_rows)
    off_id, off_windows, _, _, off_mem, off_watch = load_leg(off, False, peers, prefixes, stable_denial, first_source_rows)
    require(on_id == off_id, "probe-on/off daemon, observer, source, host or workload differs")
    verdict, results = grade_windows(on_windows, off_windows, samples, summaries[0], peers, prefixes, stable_denial, first_source_rows)
    return dict(verdict=verdict, peers=peers, prefixes=prefixes, stable_denial=stable_denial,
                first_source_rows=source_zero(peers, prefixes, first_source_rows),
                scope="full_shape" if (peers, prefixes) == (700, 400400) else "smoke",
                quiet_tsv_scope="pre_cell_only", compiler_watch={"on": on_watch, "off": off_watch},
                daemon_sha256=on_id["workload"]["sha256"], observer_sha256=on_id["sources"]["reloadstall"]["sha256"],
                memory={"on": on_mem, "off": off_mem}, windows=results)


def grade_windows(on_windows, off_windows, samples, summary, peers, prefixes, stable_denial, first_source_rows=0):
    expected = workload(peers, prefixes, stable_denial, first_source_rows)
    check_train(samples, summary, peers)
    stamps = [s["sent_us"] for s in samples]
    results = {}
    observed_bounds = [{}, {}]
    for phase, a, b in zip(PHASES, on_windows, off_windows, strict=True):
        row = results[phase] = {"timing_verdict": "INVALID", "path_verdict": "INVALID"}
        try:
            for i, (label, event) in enumerate((("on", a), ("off", b))):
                start, end = integer(event, "start_us"), integer(event, "end_us")
                bounds = observed_bounds[i]
                require(start < end, f"{label}: empty or reversed window")
                if phase == "bulk":
                    require(bounds["flap"][1] <= start <= bounds["bulk_announce"][0]
                            and bounds["bulk_withdraw"][1] <= end, f"{label}: incomplete bulk bracket")
                elif bounds:
                    require(next(reversed(bounds.values()))[1] <= start, f"{label}: overlapping windows")
                bounds[phase] = (start, end)
                require(event["exact"] is True and integer(event, "wire_rows") == integer(event, "expected_rows"),
                        f"{label}: wrong receiver inventory")
                require(integer(event, "hwm_kib") >= integer(event, "rss_kib", 1),
                        f"{label}: invalid daemon memory at convergence")
                row[label] = dict(start_us=start, end_us=end, completion_us=end-start, wire_rows=event["wire_rows"],
                                  rss_kib=event["rss_kib"], hwm_kib=event["hwm_kib"],
                                  departure_input_pages=event.get("departure_input_pages"))
                if phase in ("reload_b", "reload_a"):
                    reload = event["reload"]
                    require(integer(reload, "completed") == 1 and integer(reload, "refresh_replies") == integer(reload, "rib_eor_turns") == peers
                            and integer(reload, "refresh_nlri") == prefixes, f"{label}: incomplete reload or refresh")
                    require(start <= integer(reload, "wire_end_us") <= integer(reload, "settled_us") == end,
                            f"{label}: reload settlement outside measured window")
                    row[label]["reload"] = reload
            fields = ("source_first", "source_count", "source_rows", "receivers", "expected_rows")
            for key, target in zip(fields, expected[phase], strict=True):
                require(integer(a, key) == integer(b, key) == target, f"wrong {key}, expected {target}")
                row[key] = a[key]
        except (ValueError, KeyError, TypeError) as error:
            row.update(verdict="INVALID", reason=str(error))
            continue

        reasons = []
        try:
            row.update(wait_result(samples, stamps, a["start_us"], a["end_us"]))
            require(row["sent_during"] > 0, "no marker sent during event")
            require(row["max_send_gap_us"] <= 40_000, "source missed the 40 ms cadence guard")
            if phase == "departure":
                for label, event in (("on", a), ("off", b)):
                    row[label]["terminal"] = event.get("terminal")
                    require(not event.get("terminal_error"), f"{label}: {event.get('terminal_error')}")
            if phase == "bulk":
                require(all(results[name]["timing_verdict"] != "INVALID" for name in ("bulk_announce", "bulk_withdraw")),
                        "bulk subwindow has invalid timing evidence")
            row["timing_verdict"] = "FAIL" if row["max_us"] >= 50_000 else "PASS"
            if row["timing_verdict"] == "FAIL":
                reasons.append("maximum reached 50 ms")
        except (ValueError, KeyError, TypeError) as error:
            reasons.append(str(error))

        try:
            for key in ("fallbacks", "transitions"):
                on_counts, off_counts = counter_delta(a, key), counter_delta(b, key)
                row[key] = {k: v for k, v in on_counts.items() if v}
                if on_counts != off_counts:
                    row["off_" + key] = {k: v for k, v in off_counts.items() if v}
                    raise ValueError(f"probe changed {key}")
            require(not row["fallbacks"] and not any(k != "committed" for k in row["transitions"]),
                    "fallback requires work attribution")
            target = {"committed": 1} if phase in ("reload_b", "reload_a") else {}
            require(row["transitions"] == target, f"expected terminal policy transitions {target}")
            if phase == "bulk":
                require(all(results[name]["path_verdict"] == "PASS" for name in ("bulk_announce", "bulk_withdraw")),
                        "bulk subwindow has invalid path evidence")
            if phase == "departure" and first_source_rows:
                for label in ("on", "off"):
                    pages = row[label]["departure_input_pages"]
                    require(type(pages) is int and pages > 0,
                            f"{label}: skewed departure needs positive departure_input_pages")
            row["path_verdict"] = "PASS"
        except (ValueError, KeyError, TypeError) as error:
            reasons.append(str(error))
        row["verdict"] = row["timing_verdict"] if row["path_verdict"] == "PASS" else "INVALID"
        if reasons:
            row["reason"] = "; ".join(reasons)
    verdict = next((v for v in ("INVALID", "FAIL") if any(r["verdict"] == v for r in results.values())), "PASS")
    return verdict, results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("on", type=Path, help="probe-on rustbgpd matrix cell directory")
    parser.add_argument("off", type=Path, help="probe-off rustbgpd matrix cell directory")
    parser.add_argument("--peers", type=int, default=700)
    parser.add_argument("--prefixes", type=int, default=400400)
    parser.add_argument("--first-source-rows", type=int, default=0,
                        help="base rows from the first contributor (0 for uniform allocation)")
    parser.add_argument("--stable-denial", action="store_true", help="the same export denial in both generations")
    args = parser.parse_args()
    try:
        receipt = grade(args.on, args.off, args.peers, args.prefixes, args.stable_denial, args.first_source_rows)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        receipt = dict(verdict="INVALID", reason=str(error))
    print(json.dumps(receipt, indent=2))
    return {"PASS": 0, "FAIL": 1, "INVALID": 2}[receipt["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
