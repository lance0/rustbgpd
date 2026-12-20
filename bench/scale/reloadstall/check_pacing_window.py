#!/usr/bin/env python3
"""Grade paired reloadstall pacing-window matrix cells from their saved wire receipts."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import datetime, timezone
import csv
import json
from pathlib import Path
import re
import subprocess
import sys

PHASES = ("join", "reload_b", "reload_a", "flap", "bulk_announce", "bulk_withdraw", "bulk", "departure")
# The quiet probe sends its next UPDATE this long after the previous receipt.
QUIET_GAP_MS = range(50, 101)
# Reload latency is graded on the quiet probe; other windows report only.
QUIET_GATE_PHASES = ("reload_b", "reload_a")
QUIET_DEFAULT_GAP_MS = 75
QUIET_RELOAD_MS = 95
# Telemetry initializes every PacedJob × PacedFallbackCause, including zero series.
LEGACY_JOBS = ("first_group_build", "per_client_best_build", "reload_build", "initial_replay",
        "source_departure", "release_fanout", "grouped_resync", "source_retirement")
LEGACY_CAUSES = ("group_changed", "already_dirty", "scan_repair_limit", "cohort_lag", "change_outside_scan",
          "missing_proof", "peer_limit", "daemon_limit", "allocation_failure", "writer_unavailable",
          "commit_refused", "release_fanout", "forced_resync", "selection_release", "ineligible_shape",
          "ungrouped", "replay_cap", "unpublished_table", "prefix_limit", "retained_proof", "orf_pending",
          "proof_state", "proof_budget", "policy_evaluation", "source_changed", "lag", "slot_busy",
          "clean_transition", "owed_row_cap")
PRE_RELEASE_SELECTION_JOBS = LEGACY_JOBS + (
    "clean_transition", "destination_prestage", "policy_inventory", "owed_rows")
PRE_AUTHORITATIVE_COHORT_JOBS = PRE_RELEASE_SELECTION_JOBS + ("release_selection",)
PRE_VRP_VALIDATION_JOBS = PRE_AUTHORITATIVE_COHORT_JOBS + ("authoritative_cohort",)
PRE_GROUPED_DISTRIBUTION_JOBS = PRE_VRP_VALIDATION_JOBS + ("vrp_validation",)
JOBS = PRE_GROUPED_DISTRIBUTION_JOBS + ("grouped_distribution",)
PRE_RS_CONTROL_CAUSES = LEGACY_CAUSES + ("inventory_missing", "inventory_incomplete", "inventory_rejected",
                                        "dirty_proof_retired", "exact_export", "small_departure",
                                        "outbound_credit")
PRE_RS_CONTROL_MEMBER_CAUSES = PRE_RS_CONTROL_CAUSES + ("rs_control_changed",)
PRE_PROBE_CACHE_CAP_CAUSES = PRE_RS_CONTROL_MEMBER_CAUSES + ("rs_control_member",)
CAUSES = PRE_PROBE_CACHE_CAP_CAUSES + ("probe_cache_cap",)
LEGACY_FALLBACKS = {f"{job}/{cause}" for job in LEGACY_JOBS for cause in LEGACY_CAUSES}
PRE_RELEASE_SELECTION_FALLBACKS = {f"{job}/{cause}" for job in PRE_RELEASE_SELECTION_JOBS
                                   for cause in PRE_RS_CONTROL_CAUSES}
PRE_RS_CONTROL_FALLBACKS = {f"{job}/{cause}" for job in PRE_AUTHORITATIVE_COHORT_JOBS
                            for cause in PRE_RS_CONTROL_CAUSES}
PRE_AUTHORITATIVE_COHORT_FALLBACKS = {f"{job}/{cause}" for job in PRE_AUTHORITATIVE_COHORT_JOBS
                                     for cause in PRE_RS_CONTROL_MEMBER_CAUSES}
PRE_RS_CONTROL_MEMBER_FALLBACKS = {f"{job}/{cause}" for job in PRE_VRP_VALIDATION_JOBS
                                   for cause in PRE_RS_CONTROL_MEMBER_CAUSES}
PRE_VRP_VALIDATION_FALLBACKS = {f"{job}/{cause}" for job in PRE_VRP_VALIDATION_JOBS
                                for cause in PRE_PROBE_CACHE_CAP_CAUSES}
PRE_GROUPED_DISTRIBUTION_FALLBACKS = {f"{job}/{cause}" for job in PRE_GROUPED_DISTRIBUTION_JOBS
                                      for cause in PRE_PROBE_CACHE_CAP_CAUSES}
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


def compiler_coverage(path, lifetimes, windows, required, last_arrival_us=0):
    if not required and not path.is_file():
        return {"status": "not_recorded"}
    require(len(lifetimes) == 1, "missing or duplicate pacing_lifetime")
    start = integer(lifetimes[0], "start_unix_us", 1)
    end = integer(lifetimes[0], "end_unix_us", start + 1)
    duration = max(integer(windows[-1], "end_us"), last_arrival_us) - integer(windows[0], "start_us")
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

    phases, samples, summaries, lifetimes, quiet = read_log(
        cell / "reloadstall.log", probe, peers, prefixes, first_source_rows)
    # The quiet stream may outlast the train; its last receipt still has to fall
    # inside the recorded pacing lifetime for the run to be qualified.
    last_arrival = integer(samples[-1], "arrived_us") if samples else 0
    if quiet and quiet["samples"]:
        last_arrival = max(last_arrival, integer(quiet["samples"][-1], "arrived_us"))
    compiler = compiler_coverage(cell / "compiler-watch.json", lifetimes, phases, (peers, prefixes) == (700, 400400),
                                 last_arrival)
    quiet_probe = quiet is not None
    enabled = inputs.get("RELOADSTALL_QUIET_PROBE")
    if enabled is not None:
        require(enabled in ("0", "1"), "wrong RELOADSTALL_QUIET_PROBE setting")
    expected_quiet = enabled == "1"
    require(quiet_probe == expected_quiet,
            "quiet probe configured but absent from the pair" if expected_quiet
            else "quiet pair without RELOADSTALL_QUIET_PROBE")
    generator = inputs.get("GEN_QUIET_PROBE")
    if generator is not None:
        require(generator in ("0", "1"), "wrong GEN_QUIET_PROBE setting")
        require(generator == str(int(expected_quiet)),
                "GEN_QUIET_PROBE disagrees with the quiet runtime mode")
    gap = inputs.get("RELOADSTALL_QUIET_GAP_MS")
    if gap is not None:
        require(expected_quiet, "quiet gap configured without a quiet probe")
        require(gap.isdigit() and int(gap) in QUIET_GAP_MS, f"wrong quiet gap setting: {gap}")
    expected_gap = int(gap) if gap is not None else QUIET_DEFAULT_GAP_MS
    if expected_quiet:
        require(quiet["gap_ms"] == expected_gap, "quiet gap differs from provenance")
    return provenance, phases, samples, summaries, mem, compiler, quiet


def clock_offsets(receipt):
    anchors = [receipt[key] for key in ("before", "after")]
    for anchor in anchors:
        require(isinstance(anchor, list) and len(anchor) == 3
                and all(type(t) is int and t >= 0 for t in anchor), "invalid clock sample")
        lo, epoch, hi = anchor
        require(lo <= hi <= lo + 100, "reversed or wide clock sample")
    offset_lo = max(0, *(epoch - hi - 1 for lo, epoch, hi in anchors))
    offset_hi = min(epoch - lo + 1 for lo, epoch, hi in anchors)
    require(offset_lo <= offset_hi, "clock samples disagree")
    return anchors, offset_lo, offset_hi


def departure_terminal(phase, receipts, daemon_log, source_count):
    require(len(receipts) == 1, "missing or duplicate pacing_departure")
    receipt = receipts[0]
    require(receipt["phase"] == phase["phase"], "wrong departure phase")
    finishes = receipt["finishes"]
    expected = {f"127.1.0.{i + 1}" for i in range(source_count)}  # At most 50 sources depart.
    require(isinstance(finishes, dict) and finishes.keys() == expected, "wrong departure peer roster")
    if receipt.get("peer") is not None:
        require(expected == {receipt["peer"]}, "wrong single departure peer")
    anchors, offset_lo, offset_hi = clock_offsets(receipt)
    start, end = integer(phase, "start_us"), integer(receipt, "end_us")
    outer_end = integer(phase, "end_us")
    require(end <= outer_end if phase["phase"] == "flap" else end == outer_end,
            "departure subphase exceeds or truncates its event")
    wire = integer(receipt, "wire_end_us", start)
    finish_epoch = integer(receipt, "finish_epoch_us")
    finish = integer(receipt, "finish_us")
    require(anchors[0][2] <= start <= wire <= anchors[1][0] and finish_epoch <= anchors[1][1],
            "clock samples did not bracket wire and departure finish")
    require(finish == finish_epoch - offset_lo and end == max(wire, finish), "wrong departure window end")
    start_epoch, end_epoch = integer(receipt, "start_epoch_us"), integer(receipt, "end_epoch_us")
    require(start_epoch == start + offset_lo and end_epoch == end + offset_hi
            and start_epoch <= finish_epoch <= end_epoch, "wrong departure wall-clock bounds")

    require(all(start_epoch <= integer(finishes, peer) <= end_epoch for peer in finishes)
            and max(finishes.values()) == finish_epoch, "wrong terminal epochs for departing peers")
    matches = {}
    with daemon_log.open() as handle:
        for line in handle:
            if "physical source departure setup poll" not in line:
                continue
            fields = json.loads(line)["fields"]
            require(isinstance(fields, dict), "invalid daemon departure log fields")
            if (fields.get("message") == "physical source departure setup poll"
                    and fields.get("phase") == "finish"):
                stamp = integer(fields, "end_epoch_us")
                if start_epoch <= stamp <= end_epoch:
                    peer = fields["peer"]
                    require(peer not in matches, "duplicate daemon departure finish")
                    matches[peer] = stamp
    require(matches == finishes, "expected exactly one matching daemon departure finish per source")
    return receipt


def reload_groups(records, peers, quiet=False):
    require([r["phase"] for r in records] == ["reload_b", "reload_a"], "missing, duplicate or unordered pacing_groups")
    spectators = 3 if quiet else 2
    for r in records:
        for key in ("before", "after"):
            roster = r[key]
            require(isinstance(roster, list) and len(roster) == peers + spectators
                    and all(type(gid) is int and -1 <= gid < 2**63 for gid in roster), "invalid reload group roster")
        # Both probe sessions, including the quiet source, stay put on reload.
        require(r["before"][peers:] == r["after"][peers:], "spectator group changed on reload")
    require(records[0]["after"] == records[1]["before"], "group roster changed between reloads")


def group_partition(record):
    # Group IDs are local to a daemon lifetime. Preserve equality relationships
    # across the two snapshots and the explicit ungrouped value on both legs.
    ids = {-1: -1}
    return [ids.setdefault(gid, len(ids)) for key in ("before", "after") for gid in record[key]]


REGISTER = "runtime config settlement ownership registered"
SETTLE = "runtime config settlement settled"
ACK = "reload policy batch acknowledged"
COMPLETE = "reload policy batches complete"
DISPOSITION = "policy source disposition"
BATCH = "policy source batch complete"
RELEASE = "policy source retirement complete"


def retirement_events(path):
    events = []
    with path.open() as handle:
        for line in handle:
            if "policy " not in line and "settlement " not in line:
                continue
            record = json.loads(line)
            fields = record["fields"]
            kind = fields.get("message")
            if kind not in (REGISTER, SETTLE, ACK, COMPLETE, DISPOSITION, BATCH, RELEASE):
                continue
            if kind in (REGISTER, SETTLE) and fields.get("kind") != "sighup":
                continue
            stamp = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
            require(stamp.utcoffset() == timezone.utc.utcoffset(None), "reload event lacks UTC timestamp")
            delta = stamp - datetime(1970, 1, 1, tzinfo=timezone.utc)
            events.append((kind, delta // datetime.resolution, fields))
    return events


def reload_retirement(phase, receipt, groups, events, spectators=2):
    op = integer(receipt, "operation_id", 1)
    require(receipt["phase"] == phase["phase"], "wrong retirement phase")
    anchors, lo, hi = clock_offsets(receipt)
    start, end = integer(phase, "start_us"), integer(phase, "end_us")
    reload = phase["reload"]
    refresh, observed = integer(reload, "refresh_settled_us"), integer(receipt, "observed_us")
    require(anchors[0][2] <= start <= refresh <= anchors[1][0] and anchors[1][2] == observed
            and end == max(integer(reload, "wire_end_us"), refresh, observed), "invalid reload retirement window")
    start_epoch, end_epoch = start + lo, observed + hi
    pm = {}
    actor = {}
    for kind, stamp, fields in events:
        in_window = start_epoch <= stamp <= end_epoch
        if kind in (REGISTER, SETTLE, ACK, COMPLETE):
            if not in_window and fields.get("operation_id") != op:
                continue
            require(in_window and integer(fields, "operation_id", 1) == op, "ambiguous or unbracketed reload operation")
            pm.setdefault(kind, []).append((stamp, fields))
        elif in_window:
            actor.setdefault(integer(fields, "batch_id", 1), []).append((kind, stamp, fields))
    require(all(len(pm.get(kind, [])) == 1 for kind in (REGISTER, SETTLE, COMPLETE)),
            "missing or duplicate reload registration, settlement or batch total")
    opened, settled = pm[REGISTER][0][0], pm[SETTLE][0][0]
    closed, completion = pm[COMPLETE][0]
    require(opened <= closed <= settled, "reload completion precedes ownership")
    count = integer(completion, "batches", 1)
    acks = sorted(pm.get(ACK, []), key=lambda item: integer(item[1], "ordinal", 1))
    require(len(acks) == count, "wrong reload acknowledgement count")
    before, after = groups["before"], groups["after"]
    moves = Counter(zip(before[:-spectators], after[:-spectators]))
    require(all(old >= 0 and dest >= 0 and old != dest for old, dest in moves), "unsupported fleet group movement")
    remaining = Counter(before)
    batch_ids, paths = [], []
    # Compare process-local groups by first occurrence in the signed roster.
    canonical = dict(zip(before + after, group_partition(groups), strict=True))
    last_ack = opened
    for ordinal, (ack_stamp, ack) in enumerate(acks, 1):
        batch_id = integer(ack, "batch_id", 1)
        require(integer(ack, "ordinal") == ordinal and batch_id == integer(ack, "before") + 1
                and ack["kind"] in ("clean", "authoritative", "restore") and batch_id not in batch_ids
                and last_ack <= ack_stamp <= closed, "ambiguous or invalid reload acknowledgement")
        batch_ids.append(batch_id)
        last_ack = ack_stamp
        records = actor.pop(batch_id, [])
        terminal = [(stamp, f) for k, stamp, f in records if k == BATCH]
        sources = [(stamp, f) for k, stamp, f in records if k == DISPOSITION]
        releases = [(stamp, integer(f, "source_group")) for k, stamp, f in records if k == RELEASE]
        require(len(terminal) == 1, "missing or duplicate actor batch completion")
        final_stamp, batch = terminal[0]
        require(opened <= final_stamp <= ack_stamp and batch["outcome"] in ("committed", "handoff", "empty")
                and integer(batch, "groups") == len(sources), "unproved actor batch outcome or group count")
        require(batch["outcome"] == "committed" or not sources, "unexpected moves in empty or handoff batch")
        seen = set()
        dispositions = []
        for stamp, source in sources:
            gid, dest = integer(source, "source_group"), integer(source, "destination_group")
            n = integer(source, "members", 1)
            require(opened <= stamp <= final_stamp and gid not in seen and moves[gid, dest] >= n,
                    "extra, ambiguous or mistimed source group movement")
            seen.add(gid)
            moves[gid, dest] -= n
            remaining[gid] -= n
            remaining[dest] += n
            mode = source["mode"]
            require(mode in ("paged", "synchronous", "retained") and integer(source, "source_remaining") == remaining[gid]
                    and (remaining[gid] > 0) == (mode == "retained"), "unproved source disposition")
            dispositions.append([canonical[gid], canonical[dest], n, remaining[gid], mode])
            if mode == "paged":
                matching = [ts for ts, g in releases if g == gid]
                require(len(matching) == 1 and matching[0] >= stamp, "missing, duplicate or early physical source release")
                releases = [(ts, g) for ts, g in releases if g != gid]
        require(not releases, "unexpected physical source release")
        paths.append(dict(kind=ack["kind"], outcome=batch["outcome"], sources=sorted(dispositions)))
    require(not actor and not any(moves.values()) and remaining == Counter(after)
            and all(remaining[gid] == 0 for gid in before[:-spectators]), "incomplete OLD source retirement")
    # A late duplicate carrying a known batch ID cannot disappear behind the time filter.
    require(not any(k in (BATCH, DISPOSITION, RELEASE) and f.get("batch_id") in batch_ids
                    and not start_epoch <= ts <= end_epoch for k, ts, f in events), "unbracketed source event")
    return dict(operation_id=op, batches=batch_ids, moved_members=len(before)-spectators, observed_us=observed, path=paths)


def read_log(path, probe, peers, prefixes, first_source_rows=0):
    rows = {label: [] for label in ("pacing_shape", "pacing_pair", "pacing_reload", "pacing_groups", "pacing_retirement", "pacing_flap", "pacing_departure", "pacing_window", "pacing_sample", "update_wait_summary", "pacing_quiet_sample", "quiet_wait_summary", "pacing_lifetime")}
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
    quiet = None
    if "quiet_source" in pair or "quiet_gap_ms" in pair:
        require("quiet_source" in pair and "quiet_gap_ms" in pair, "incomplete quiet pair receipt")
        require(pair["train_enabled"] is probe and integer(pair, "established") == integer(pair, "eor") == 3
                and integer(pair, "source") == peers and integer(pair, "witness") == peers + 1
                and integer(pair, "quiet_source") == peers + 2,
                "wrong source/witness pair, establishment, or EoR")
        gap_ms = integer(pair, "quiet_gap_ms", 1)
        require(gap_ms in QUIET_GAP_MS, f"quiet gap out of range: {gap_ms} ms")
        quiet = dict(source=peers + 2, gap_ms=gap_ms, samples=rows["pacing_quiet_sample"],
                     summary=rows["quiet_wait_summary"][0] if rows["quiet_wait_summary"] else None)
        require(len(rows["quiet_wait_summary"]) == int(probe), "unexpected quiet summary count")
        require(bool(rows["pacing_quiet_sample"]) == probe, "unexpected raw quiet probe")
    else:
        require(pair["train_enabled"] is probe and integer(pair, "established") == integer(pair, "eor") == 2
                and integer(pair, "source") == peers and integer(pair, "witness") == peers + 1,
                "wrong source/witness pair, establishment, or EoR")
        require(not rows["pacing_quiet_sample"] and not rows["quiet_wait_summary"],
                "quiet probe receipts without a quiet pair")
    phases = rows["pacing_window"]
    require(tuple(r["phase"] for r in phases) == PHASES, "missing, duplicated or out-of-order event")
    terminal_rows = rows["pacing_departure"]
    for phase in (r for r in phases if r["phase"] in ("flap", "departure")):
        phase["terminal"] = phase["terminal_error"] = None
        try:
            require(all(isinstance(r, dict) and r.get("phase") in ("flap", "departure") for r in terminal_rows),
                    "unexpected pacing_departure phase")
            subset = [r for r in terminal_rows if r["phase"] == phase["phase"]]
            count = workload(peers, prefixes, False, first_source_rows)[phase["phase"]][1]
            phase["terminal"] = departure_terminal(phase, subset, path.with_name("daemon.log"), count)
        except (OSError, ValueError, KeyError, TypeError) as error:
            phase["terminal_error"] = str(error)
    flap = next(r for r in phases if r["phase"] == "flap")
    flap["rejoin"] = None
    try:
        require(len(rows["pacing_flap"]) == 1, "missing or duplicate pacing_flap")
        rejoin = rows["pacing_flap"][0]
        down, up = integer(rejoin, "down_end_us"), integer(rejoin, "rejoin_start_us")
        require(flap["start_us"] <= down <= up <= flap["end_us"], "flap reconnected before down settlement")
        require(not flap["terminal"] or flap["terminal"]["end_us"] == down, "flap terminal differs from down settlement")
        flap["rejoin"] = rejoin
    except (ValueError, KeyError, TypeError) as error:
        flap["terminal_error"] = flap["terminal_error"] or str(error)
    reloads = rows["pacing_reload"]
    require([r["phase"] for r in reloads] == ["reload_b", "reload_a"], "missing, duplicated or unordered reload settlement")
    groups = rows["pacing_groups"]
    group_error = None
    try:
        reload_groups(groups, peers, quiet is not None)
    except (ValueError, KeyError, TypeError) as error:
        group_error = str(error)
    for i, phase in enumerate(r for r in phases if r["phase"].startswith("reload_")):
        phase["reload"] = reloads[i]
        phase["groups"] = groups[i] if groups and group_error is None else None
        phase["group_error"] = group_error
    reload_phases = [phase for phase in phases if phase["phase"].startswith("reload_")]
    for phase in reload_phases:
        phase["retirement"] = phase["retirement_error"] = None
    retirements = rows["pacing_retirement"]
    try:
        require([r["phase"] for r in retirements] == ["reload_b", "reload_a"]
                and len({integer(r, "operation_id", 1) for r in retirements}) == 2,
                "missing, duplicate or ambiguous pacing_retirement")
        require(groups and not group_error, group_error or "missing reload group gauges")
        events = retirement_events(path.with_name("daemon.log"))
        for phase, receipt in zip(reload_phases, retirements, strict=True):
            phase["retirement"] = reload_retirement(phase, receipt, phase["groups"], events,
                                                    2 + (quiet is not None))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        for phase in reload_phases:
            if phase["retirement"] is None:
                phase["retirement_error"] = str(error)
    require(len(rows["update_wait_summary"]) == int(probe), "unexpected probe summary count")
    require(bool(rows["pacing_sample"]) == probe, "unexpected raw probe train")
    return phases, rows["pacing_sample"], rows["update_wait_summary"], rows["pacing_lifetime"], quiet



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
    left = bisect_left(stamps, start)
    right = len(samples) if end is None else bisect_right(stamps, end)
    require(left > 0, "missing marker before event")
    require(end is None or right < len(samples), "missing marker after event")
    inside = samples[left:right]
    max_gap = max(stamps[i] - stamps[i - 1] for i in range(left, min(right + 1, len(stamps))))
    # Include outstanding writes when the action starts, even if several were
    # coalesced. They could be the only witnesses of the start of a stall.
    first_exposed = left
    while first_exposed > 0 and samples[first_exposed - 1]["arrived_us"] >= start:
        first_exposed -= 1
    exposed = samples[first_exposed:right]
    ordered = sorted(exposed, key=lambda s: s["arrived_us"] - s["sent_us"])
    waits = [s["arrived_us"] - s["sent_us"] for s in ordered]
    # Match the percentile index in update_wait.rs using integer arithmetic.
    p99_index = ((len(waits) - 1) * 99 + 50) // 100
    return dict(first_send_us=exposed[0]["sent_us"] if exposed else None,
                 last_send_us=exposed[-1]["sent_us"] if exposed else None,
                 preceding_send_us=stamps[left - 1], following_send_us=stamps[right] if right < len(stamps) else None,
                 samples=len(exposed), sent_during=len(inside), pending_at_start=left - first_exposed,
                 direct=sum(s["direct"] for s in exposed), coalesced=sum(not s["direct"] for s in exposed),
                 worst=ordered[-1] if ordered else None, missing=0, max_send_gap_us=max_gap, max_us=waits[-1] if waits else None,
                 p99_us=waits[p99_index] if waits else None)


def check_quiet(samples, summary, peers, gap_ms):
    """The quiet stream holds at most one UPDATE in flight and respects its gap."""
    require(integer(summary, "source") == peers + 2 and integer(summary, "witness") == peers + 1
            and integer(summary, "interval_ms") == gap_ms, "wrong quiet marker train")
    require(integer(summary, "unarrived") == integer(summary, "invalid")
            == integer(summary, "witness_other_updates") == 0, "missing, invalid or unisolated quiet witness receipt")
    require(integer(summary, "sent", 1) == integer(summary, "arrived", 1) == len(samples),
            "incomplete quiet raw train")
    require(integer(summary, "coalesced") == 0, "quiet witness coalesced markers")
    last_sent = last_arrival = -1
    for seq, s in enumerate(samples, 1):
        sent, arrived = integer(s, "sent_us"), integer(s, "arrived_us")
        require(integer(s, "seq") == seq and last_sent < sent <= arrived,
                f"invalid quiet sequence or timestamp at sample {seq}")
        require(s["direct"] is True, f"quiet sample {seq} was not a direct receipt")
        if seq > 1:
            require(sent >= last_arrival, f"quiet sample {seq} overlapped the previous receipt")
            wait = sent - last_arrival
            require(wait >= gap_ms * 1000, f"quiet sample {seq} gap too short")
            # The same 2x scheduling allowance as the train's 20 ms -> 40 ms
            # cadence guard, so a sparse or stalled writer cannot pass silently.
            require(wait <= 2 * gap_ms * 1000, f"quiet sample {seq} next send overdue")
        last_sent, last_arrival = sent, arrived


def check_quiet_coverage(samples, windows):
    """The quiet stream must bracket every measured window, not stop after a reload."""
    require(samples[0]["sent_us"] <= integer(windows[0], "start_us"),
            "quiet probe does not bracket the first window")
    require(integer(samples[-1], "arrived_us") >= integer(windows[-1], "end_us"),
            "quiet probe does not bracket the last window")


def quiet_result(samples, stamps, start, end):
    """Samples whose wait is exposed to a window, mirroring the train's accounting."""
    left = bisect_left(stamps, start)
    right = bisect_right(stamps, end)
    first_exposed = left
    while first_exposed > 0 and samples[first_exposed - 1]["arrived_us"] >= start:
        first_exposed -= 1
    max_us = max((samples[index]["arrived_us"] - samples[index]["sent_us"]
                  for index in range(first_exposed, right)), default=None)
    return dict(samples=right - first_exposed, sent_during=right - left,
                pending_at_start=left - first_exposed, max_us=max_us,
                available=right > first_exposed)


def counter_delta(row, key):
    values = row[key]
    require(isinstance(values, dict), f"wrong {key} label roster")
    labels = values.keys()
    require(labels == LABELS[key]
            or (key == "fallbacks"
                and labels in (LEGACY_FALLBACKS, PRE_RELEASE_SELECTION_FALLBACKS,
                               PRE_RS_CONTROL_FALLBACKS, PRE_AUTHORITATIVE_COHORT_FALLBACKS,
                               PRE_RS_CONTROL_MEMBER_FALLBACKS, PRE_VRP_VALIDATION_FALLBACKS,
                               PRE_GROUPED_DISTRIBUTION_FALLBACKS)),
            f"wrong {key} label roster")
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


def grade(on, off, peers, prefixes, stable_denial=False, first_source_rows=0, quiet_reload_ms=QUIET_RELOAD_MS):
    require(type(quiet_reload_ms) is int and quiet_reload_ms > 0, "invalid quiet reload bar")
    (on_id, on_windows, samples, summaries, on_mem, on_watch,
     quiet) = load_leg(on, True, peers, prefixes, stable_denial, first_source_rows)
    (off_id, off_windows, _, _, off_mem, off_watch,
     off_quiet) = load_leg(off, False, peers, prefixes, stable_denial, first_source_rows)
    require(on_id == off_id, "probe-on/off daemon, observer, source, host or workload differs")
    require((quiet is None) == (off_quiet is None), "quiet probe configured on only one leg")
    if quiet is not None:
        require(quiet["source"] == off_quiet["source"] and quiet["gap_ms"] == off_quiet["gap_ms"],
                "quiet probe shape or gap differs between legs")
    verdict, results = grade_windows(on_windows, off_windows, samples, summaries[0], peers, prefixes,
                                     stable_denial, first_source_rows, quiet, quiet_reload_ms)
    receipt = dict(verdict=verdict, peers=peers, prefixes=prefixes, stable_denial=stable_denial,
                   first_source_rows=source_zero(peers, prefixes, first_source_rows),
                   scope="full_shape" if (peers, prefixes) == (700, 400400) else "smoke",
                   quiet_tsv_scope="pre_cell_only", compiler_watch={"on": on_watch, "off": off_watch},
                   daemon_sha256=on_id["workload"]["sha256"], observer_sha256=on_id["sources"]["reloadstall"]["sha256"],
                   memory={"on": on_mem, "off": off_mem}, lifetime=results.pop("lifetime"), windows=results)
    if quiet is not None:
        receipt["quiet"] = dict(source=quiet["source"], gap_ms=quiet["gap_ms"],
                                send_guard_ms=2 * quiet["gap_ms"], reload_ms=quiet_reload_ms)
    return receipt


def grade_windows(on_windows, off_windows, samples, summary, peers, prefixes, stable_denial,
                  first_source_rows=0, quiet=None, quiet_reload_ms=QUIET_RELOAD_MS):
    expected = workload(peers, prefixes, stable_denial, first_source_rows)
    check_train(samples, summary, peers)
    if quiet is not None:
        check_quiet(quiet["samples"], quiet["summary"], peers, quiet["gap_ms"])
        check_quiet_coverage(quiet["samples"], on_windows)
    stamps = [s["sent_us"] for s in samples]
    quiet_stamps = [s["sent_us"] for s in quiet["samples"]] if quiet is not None else None
    results = {}
    observed_bounds = [{}, {}]
    fallback_roster = None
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
                                  departure_input_pages=event.get("departure_input_pages"),
                                  departure_private_pages=event.get("departure_private_pages"))
                if phase in ("reload_b", "reload_a"):
                    reload = event["reload"]
                    require(integer(reload, "completed") == 1 and integer(reload, "refresh_replies") == integer(reload, "rib_eor_turns") == peers
                            and integer(reload, "refresh_nlri") == prefixes, f"{label}: incomplete reload or refresh")
                    # Early diagnostic receipts ended at the PM/refresh observation.
                    # Preserve those waits while the missing native terminal invalidates the row.
                    refresh_key = "refresh_settled_us"
                    if refresh_key not in reload and not event.get("retirement"):
                        refresh_key = "settled_us"
                    require(start <= integer(reload, "wire_end_us") <= integer(reload, refresh_key)
                            <= integer(reload, "settled_us") == end,
                            f"{label}: reload settlement outside measured window")
                    row[label]["reload"] = reload
            fields = ("source_first", "source_count", "source_rows", "receivers", "expected_rows")
            for key, target in zip(fields, expected[phase], strict=True):
                require(integer(a, key) == integer(b, key) == target, f"wrong {key}, expected {target}")
                row[key] = a[key]
            if quiet is not None:
                row["quiet"] = quiet_result(quiet["samples"], quiet_stamps, a["start_us"], a["end_us"])
        except (ValueError, KeyError, TypeError) as error:
            row.update(verdict="INVALID", reason=str(error))
            continue

        reasons = []
        try:
            row.update(wait_result(samples, stamps, a["start_us"], a["end_us"]))
            require(row["sent_during"] > 0, "no marker sent during event")
            require(row["max_send_gap_us"] <= 40_000, "source missed the 40 ms cadence guard")
            if phase in ("reload_b", "reload_a", "flap", "departure"):
                proof = "retirement" if phase.startswith("reload_") else "terminal"
                missing = []
                for label, event in (("on", a), ("off", b)):
                    if phase == "flap":
                        row[label]["rejoin"] = event.get("rejoin")
                    verified = bool(event.get(proof)) and not event.get(proof + "_error")
                    row[label][proof] = event.get(proof)
                    row[label][proof + "_coverage"] = "verified" if verified else "unqualified"
                    if not verified:
                        missing.append(f"{label}: {event.get(proof + '_error') or 'missing ' + proof}")
                require(not missing, "; ".join(missing))
            if phase == "bulk":
                require(all(results[name]["timing_verdict"] != "INVALID" for name in ("bulk_announce", "bulk_withdraw")),
                        "bulk subwindow has invalid timing evidence")
            if quiet is None:
                row["timing_verdict"] = "FAIL" if row["max_us"] >= 50_000 else "PASS"
                if row["timing_verdict"] == "FAIL":
                    reasons.append("maximum reached 50 ms")
            elif phase in QUIET_GATE_PHASES:
                require(row["quiet"]["sent_during"] > 0, "no quiet sample sent during event")
                # Inclusive ceiling: a wait exactly at the bar passes.
                row["timing_verdict"] = "FAIL" if row["quiet"]["max_us"] > quiet_reload_ms * 1000 else "PASS"
                if row["timing_verdict"] == "FAIL":
                    reasons.append(f"quiet wait reached {quiet_reload_ms} ms")
            else:
                # The train stays report-only; only correctness and coverage gate here.
                row["timing_verdict"] = "PASS"
        except (ValueError, KeyError, TypeError) as error:
            reasons.append(str(error))

        try:
            for key in ("fallbacks", "transitions"):
                on_counts, off_counts = counter_delta(a, key), counter_delta(b, key)
                if key == "fallbacks":
                    if fallback_roster is None:
                        fallback_roster = on_counts.keys()
                    require(on_counts.keys() == off_counts.keys() == fallback_roster,
                            "fallback roster changed within run")
                row[key] = {k: v for k, v in on_counts.items() if v}
                if on_counts != off_counts:
                    row["off_" + key] = {k: v for k, v in off_counts.items() if v}
                    raise ValueError(f"probe changed {key}")
            require(not row["fallbacks"] and not any(k != "committed" for k in row["transitions"]),
                    "fallback requires work attribution")
            if phase in ("reload_b", "reload_a"):
                for label, event in (("on", a), ("off", b)):
                    require(not event.get("group_error"), f"{label}: {event.get('group_error')}")
                ga, gb = a.get("groups"), b.get("groups")
                require((ga is None) == (gb is None), "probe legs differ in reload group coverage")
                if ga is not None:
                    require(group_partition(ga) == group_partition(gb), "probe changed reload group membership")
                if a.get("retirement") and b.get("retirement"):
                    require(a["retirement"]["path"] == b["retirement"]["path"], "probe changed source retirement path")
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
    # The last decoded marker is the right endpoint of the train itself. All
    # intermediate scrapes, phase gaps and writes still pending at join count.
    lifetime = results["lifetime"] = {"verdict": "INVALID"}
    try:
        start = integer(on_windows[0], "start_us")
        require(stamps[-1] > integer(on_windows[-1], "end_us"), "missing marker after departure")
        lifetime.update(start_us=start, end_us=samples[-1]["arrived_us"], **wait_result(samples, stamps, start, None))
        worst = lifetime["worst"]["sent_us"]
        phases = [p for p, (lo, hi) in observed_bounds[0].items() if lo <= worst <= hi]
        if not phases:
            if worst < start:
                phases = ["before_join"]
            elif worst > on_windows[-1]["end_us"]:
                phases = ["after_departure"]
            else:
                phases = ["between_events"]
        lifetime["worst_send_phases"] = phases
        require(lifetime["max_send_gap_us"] <= 40_000, "lifetime source missed the 40 ms cadence guard")
        # In quiet mode the train is report-only; its cadence still has to hold.
        lifetime["verdict"] = "PASS" if quiet is not None else ("FAIL" if lifetime["max_us"] >= 50_000 else "PASS")
    except (ValueError, KeyError, TypeError) as error:
        lifetime["reason"] = str(error)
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
    parser.add_argument("--quiet-reload-ms", type=int, default=QUIET_RELOAD_MS,
                        help="quiet-probe reload wait bar in ms (default: %(default)s)")
    args = parser.parse_args()
    try:
        receipt = grade(args.on, args.off, args.peers, args.prefixes, args.stable_denial,
                        args.first_source_rows, args.quiet_reload_ms)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        receipt = dict(verdict="INVALID", reason=str(error))
    print(json.dumps(receipt, indent=2))
    return {"PASS": 0, "FAIL": 1, "INVALID": 2}[receipt["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
