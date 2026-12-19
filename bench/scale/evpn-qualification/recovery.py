#!/usr/bin/env python3
"""Controlled non-RTC actual-daemon recovery and two-policy regroup campaign."""

import argparse
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from functools import partial
import json
import os
from pathlib import Path
import selectors
import queue
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time

import qualify as Q
import wire

SCOPE = ("non-RTC Type 2/5, two pre-existing export groups, all but two peers moving; "
         "initial/clean-regroup per-key wire order, quiescent-refresh coverage before EoR, "
         "simultaneous per-peer dirty/owed recovery, recovery final bytes, strict withdrawals and candidate refresh/EoR obligation overlap; "
         "not terminal-only complete-feed marker debt, repeated-producer cost, full-fleet/new-group "
         "activation, RTC, soak or complete section F qualification")
PHASES = ("loaded", "regroup-b", "regroup-a", "refresh", "recovered")
SAMPLE_PERIOD_US = 1_000_000 // Q.RECOVERY_BARS["sample_hz"]
WIRE_WORKERS = 8
# Stopping the probe can wait for the ordinary cycle already in progress (its
# arrival and withdrawal caps) and the final cycle's four (quiet, arrival,
# every receiver, withdrawal); it gets its own bound.
PROBE_STOP_SECONDS = 6 * Q.RECOVERY_BARS["convergence_seconds"] + 30

ACTOR_SERIES = re.compile(r'(?P<name>bgp_rib_actor_slice_max_microseconds|bgp_rib_actor_work_duration_seconds_bucket)'
                          r'\{(?P<labels>[^}]*)\} (?P<value>\S+)')
LABEL = re.compile(r'(\w+)="([^"]*)"')


class MissingWitness(Q.AcceptanceFailure):
    """The bounded observation window ended without the requested state."""


class Readiness:
    """Issue probes at 20 Hz even when an earlier request is still pending."""

    def __init__(self, path, correctness):
        self.path, self.correctness = path, correctness
        self.results, self.stop_event = queue.Queue(), threading.Event()
        self.thread = threading.Thread(target=self.run, name="evpn-ready-probes", daemon=True)
        self.thread.start()

    def probe(self, scheduled):
        started = time.monotonic()
        sample = Q.probe_readiness()
        sample.update(at=started, scheduled=scheduled,
                      seconds=None if self.correctness else time.monotonic() - started)
        return sample

    def run(self):
        pending, scheduled = [], time.monotonic()
        with self.path.open("x") as stream, ThreadPoolExecutor(max_workers=8) as executor:
            while True:
                stopping = self.stop_event.is_set()
                now = time.monotonic()
                # A slot due before the stop request is still issued, so the
                # trace reaches the final workload event.
                if now >= scheduled and (not stopping or scheduled <= self.stop_at):
                    pending.append(executor.submit(self.probe, scheduled))
                    scheduled += .05
                elif stopping and not pending:
                    break
                for future in list(pending):
                    if future.done():
                        row = future.result()
                        stream.write(json.dumps(row) + "\n")
                        stream.flush()
                        self.results.put(row)
                        pending.remove(future)
                time.sleep(.005)

    def stop(self):
        if not self.stop_event.is_set():
            self.stop_at = time.monotonic()
            self.stop_event.set()
        self.thread.join(timeout=5)
        Q.require(not self.thread.is_alive(), "readiness sampler did not stop")


def actor_series(text):
    """The actor-poll maximum of the render window one scrape closed, and the
    cumulative route-chunk buckets. Every render resets the maximum, so the
    value belongs to the interval since the previous scrape of this daemon."""
    maximum, buckets = None, {}
    for line in text.splitlines():
        match = ACTOR_SERIES.fullmatch(line)
        if not match:
            continue
        name, labels, value = match["name"], dict(LABEL.findall(match["labels"])), float(match["value"])
        Q.require(value >= 0 and value.is_integer(), f"invalid actor series value: {line}")
        if name == "bgp_rib_actor_slice_max_microseconds" and labels == {"stage": "actor_poll"}:
            Q.require(maximum is None, "duplicate actor_poll maximum")
            maximum = int(value)
        elif name == "bgp_rib_actor_work_duration_seconds_bucket" and labels.get("work_unit") == "route_chunk":
            Q.require(set(labels) == {"work_unit", "le"} and labels["le"] not in buckets,
                      "malformed or duplicate route_chunk bucket")
            buckets[labels["le"]] = int(value)
    Q.require(maximum is not None, "actor_poll maximum series missing")
    Q.require({"0.2", "+Inf"} <= set(buckets), "route_chunk 0.2 s or +Inf bucket missing")
    ordered = sorted(buckets, key=float)
    Q.require(all(buckets[low] <= buckets[high] for low, high in zip(ordered, ordered[1:])),
              "route_chunk buckets are not cumulative")
    return maximum, buckets


def mass_dirty_actor(start, end):
    """Actor turns of the mass-dirty churn phase, from the scrape that opened
    its render window and the one that closed it. The opening scrape's maximum
    covers earlier phases and is discarded; its buckets are the baseline."""
    _, before = actor_series(start)
    maximum, after = actor_series(end)
    Q.require(set(before) == set(after), "route_chunk bucket layout changed between scrapes")
    buckets = {edge: after[edge] - before[edge] for edge in sorted(after, key=float)}
    Q.require(all(count >= 0 for count in buckets.values()), "route_chunk counter moved backwards")
    # Each scrape being cumulative does not make their difference so.
    counts = list(buckets.values())
    Q.require(all(low <= high for low, high in zip(counts, counts[1:])),
              "route_chunk bucket increases are not cumulative")
    return {"actor_poll_max_microseconds": maximum, "route_chunk_buckets": buckets,
            "route_chunk_over_200ms": buckets["+Inf"] - buckets["0.2"]}


TRANSITION = re.compile(r'bgp_rib_policy_transition_total\{outcome="(?P<outcome>[a-z_]+)"\} (?P<value>\S+)')
BATCH_FIELDS = ("input_peers", "present_peers", "shared_members", "fallback_members",
                "fallback_regroup_us", "distribution_us", "total_us")
# Logged only by daemons that hand EVPN senders back from the batch and
# apply them in paced commands, so a parent without them records None; they
# are never required.
OPTIONAL_BATCH_FIELDS = ("deferred_members", "applied_members")


def probe_keys(routes):
    """The driver's primary-lane probe route and its final-cycle marker:
    client 0's last two Type 5 pool slots, outside its window until the
    later churn phases."""
    width = routes // 5
    return frozenset({(5, 0, 2 * width - 1), (5, 0, 2 * width - 2)})


def transition_counts(text):
    """Cumulative `bgp_rib_policy_transition_total` by outcome from one scrape."""
    counts = {}
    for line in text.splitlines():
        match = TRANSITION.fullmatch(line)
        if match:
            value = float(match["value"])
            Q.require(match["outcome"] not in counts and value >= 0 and value.is_integer(),
                      f"invalid or duplicate policy transition series: {line}")
            counts[match["outcome"]] = int(value)
    Q.require(counts, "policy transition counter missing")
    return counts


def batch_phases(log, opened_us, closed_us):
    """Every `authoritative_batch_phase` event the daemon logged inside the window."""
    rows = []
    for line in log.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if type(event) is not dict or event.get("target") != "authoritative_batch_phase":
            continue
        fields = event.get("fields")
        Q.require(type(fields) is dict and type(fields.get("classification")) is str
                  and all(type(fields.get(key)) is int and fields[key] >= 0 for key in BATCH_FIELDS)
                  and all(fields.get(key) is None or type(fields[key]) is int and fields[key] >= 0
                          for key in OPTIONAL_BATCH_FIELDS),
                  "malformed authoritative_batch_phase event")
        try:
            stamp = Q.datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        except (KeyError, AttributeError, ValueError):
            stamp = None
        Q.require(stamp is not None and stamp.utcoffset() is not None,
                  "malformed authoritative_batch_phase timestamp")
        at = round(stamp.timestamp() * 1_000_000)
        if opened_us <= at <= closed_us:
            rows.append({"wall_us": at, "classification": fields["classification"],
                         **{key: fields[key] for key in BATCH_FIELDS},
                         **{key: fields.get(key) for key in OPTIONAL_BATCH_FIELDS}})
    return rows


def probe_window(result, opened_us, closed_us):
    """Primary-lane latency during one regroup: an unmoved source's one-route
    announcement until the other unmoved receiver holds it. Any probe that
    never arrived, a route left behind, or a train that does not span the
    regroup makes the measurement INVALID; it is never read as a pass."""
    samples = result.get("samples") if type(result) is dict else None
    Q.require(type(samples) is list and all(
        type(sample) is dict and type(sample.get("sent_us")) is int
        and (sample.get("seen_us") is None or type(sample["seen_us"]) is int and sample["seen_us"] >= sample["sent_us"])
        and type(sample.get("withdrawn")) is bool
        and sample.get("every_receiver") in (None, True, False)
        and sample.get("quiet", True) in (True, False) for sample in samples)
        and all(left["sent_us"] < right["sent_us"] for left, right in zip(samples, samples[1:])),
        "malformed probe receipt")
    reason = None
    if not samples:
        reason = "no probe sample"
    elif samples[-1].get("quiet") is False:
        reason = "probe events did not quiesce before the final cycle"
    elif any(sample["seen_us"] is None for sample in samples):
        reason = "probe route never reached the unmoved receiver"
    elif not all(sample["withdrawn"] for sample in samples):
        reason = "probe route was not withdrawn"
    elif samples[0]["sent_us"] > opened_us or samples[-1]["seen_us"] < closed_us:
        reason = "probe train does not span the regroup"
    elif samples[-1].get("every_receiver") is not True:
        # Only then has every receiver applied every probe event before the
        # acknowledgement, so none can install the route afterwards.
        reason = "final probe did not reach every receiver"
    latency = None if reason else max(sample["seen_us"] - sample["sent_us"] for sample in samples)
    return {"status": "INVALID" if reason else "PASS", "reason": reason,
            "samples": len(samples), "max_latency_us": latency}


def regroup_window(leg, generation, settled_row):
    """Actor turns, transition outcomes, batch phases and the primary-lane
    probe of one regroup, recomputed from the raw scrapes and logs. The
    opening scrape precedes the reload signal and the closing one follows
    the settled roster, so the closing maximum covers the whole regroup."""
    events = [json.loads(line) for line in (leg / "events.jsonl").read_text().splitlines()]

    def one(kind, **fields):
        rows = [row for row in events if row["event"] == kind
                and all(row.get(key) == value for key, value in fields.items())]
        Q.require(len(rows) == 1 and type(rows[0].get("wall_us")) is int, f"missing/duplicate {kind} {fields}")
        return rows[0]
    signal = one("reload_signal", generation=generation)["wall_us"]
    opened = one("scrape", name=f"regroup-{generation}-start")
    closed = one("scrape", name=f"regroup-{generation}-end")
    Q.require(opened["wall_us"] < signal and closed["requested_us"] > settled_row["wall_us"],
              f"regroup-{generation} scrape window does not bracket the regroup")
    start = (leg / f"metrics-regroup-{generation}-start.txt").read_text()
    end = (leg / f"metrics-regroup-{generation}-end.txt").read_text()
    before, after = transition_counts(start), transition_counts(end)
    Q.require(set(before) == set(after) and all(after[key] >= before[key] for key in after),
              "policy transition counter changed layout or moved backwards")
    probes = [json.loads(line.removeprefix("evpn_control "))["result"] for line in
              (leg / "driver.log").read_text().splitlines() if line.startswith("evpn_control ")
              and json.loads(line.removeprefix("evpn_control "))["command"] == f"probe-stop {generation}"]
    Q.require(len(probes) == 1, f"missing/duplicate probe-stop {generation}")
    return {"actor": mass_dirty_actor(start, end),
            "transitions": {key: after[key] - before[key] for key in sorted(after)},
            "batches": batch_phases((leg / "daemon.log").read_text(), signal, closed["wall_us"]),
            "probe": probe_window(probes[0], signal, settled_row["wall_us"])}


def churn_applied_at(barriers, clients):
    """When the actor had applied the last churn round: the latest of every
    source's second input barrier. The first follows the initial load; the
    second is the End-of-RIB each source sends behind the churn rounds, and
    the actor emits it after its FIFO handler with no route batch pending
    and no distribution window open. None until every source has one."""
    second = {}
    seen = {Q.COMMON.peer(index): 0 for index in range(clients)}
    for row in barriers:
        Q.require(row["peer"] in seen, "input barrier names an unknown source")
        seen[row["peer"]] += 1
        if seen[row["peer"]] == 2:
            second[row["peer"]] = row["wall_us"]
    Q.require(all(type(at) is int for at in second.values()), "input barrier clock is not an integer")
    return max(second.values()) if len(second) == clients else None


def closes_mass_dirty(row, barriers, clients, resumed_wall_us=float("inf")):
    """Whether an actor snapshot may close the mass-dirty scrape window: the
    actor took it after it had applied the last churn round, with the
    receivers still paused."""
    applied = churn_applied_at(barriers, clients)
    return applied is not None and applied < row["wall_us"] < resumed_wall_us


def roster(row, arm, clients):
    """Validate any raw roster, including partial registration/teardown rows, before its bars."""
    Q.validate_provenance(row, clients)
    Q.require(all(type(row[name]) is int and row[name] >= 0 for name in Q.OBSERVER_COUNTS),
              "invalid observer count")
    Q.require(row["dirty"] == sum(p[2] for p in row["peers"])
              and row["marker_debt"] == sum(p[5] != 0 for p in row["peers"])
              and row["retained_recovery"] == sum(p[7] for p in row["peers"])
              and row["refresh_pending"] == sum(p[8] for p in row["peers"])
              and row["eor_pending"] == sum(p[9] for p in row["peers"])
              and row["protocol_obligations"] == sum(p[5] != 0 or p[8] or p[9] for p in row["peers"])
              and row["owing"] == sum(p[10] for p in row["peers"])
              and row["recovery_pending"] == sum(p[2] or p[10] for p in row["peers"]),
              "aggregate observer differs from peer witnesses")
    high_water = row.get("dirty_high_water")
    Q.require(type(high_water) is int and row["dirty"] <= high_water <= row["members"],
              "missing or inconsistent dirty high-water mark")
    if arm == "candidate":
        full = row["members"] == clients
        Q.require(row["private_routes"] == 0 and all(type(p[1]) is int for p in row["peers"])
                  and (not full or row["owned_groups"] == 2 and row["owned_members"] == clients),
                  "candidate does not own two actual EVPN groups")
    else:
        Q.require(row["owned_groups"] == row["owned_members"] == row["owned_routes"] == 0
                  and all(p[1] is None for p in row["peers"]), "private control owns EVPN")
    # Bars apply only to evidence that passed every type, range and source check.
    Q.accept_provenance_headroom(row)
    Q.accept(row["pending_resets"] == 0 and not any(p[6] for p in row["peers"]), "pending provenance reset")
    return {p[0]: p for p in row["peers"]}


def settled(row):
    return all(row[key] == 0 for key in ("dirty", "owing", "recovery_pending", "marker_debt", "pending_resets", "retained_recovery",
                                        "completion_receipts", "refresh_pending", "eor_pending", "protocol_obligations"))


def reload_record(response):
    Q.require(type(response) is dict and "record" in response, "malformed last-reload response")
    record = response["record"]
    if record is None:
        return None
    Q.require(type(record) is dict
              and all(type(record.get(key)) is int and record[key] >= 0 for key in
                      ("started_unix_millis", "finished_unix_millis", "applied_count", "unapplied_count"))
              and record["finished_unix_millis"] >= record["started_unix_millis"]
              and record.get("outcome") in Q.COMMON.RELOAD_OUTCOMES
              and all(key in record and (record[key] is None or type(record[key]) is str)
                      for key in ("failure_bucket", "failure_target", "reason_code")),
              "malformed last-reload record")
    return record


def reload_complete(response, previous, signal_floor_ms, observed_wall_us):
    record = reload_record(response)
    if record is None:
        return False
    Q.require(record["finished_unix_millis"] <= observed_wall_us // 1000,
              "last-reload completion precedes its reported finish")
    if record == previous or record["started_unix_millis"] < signal_floor_ms:
        return False
    Q.accept(record["outcome"] == "complete", f"SIGHUP reload outcome {record['outcome']}")
    Q.require(record["unapplied_count"] == 0
              and not any(record.get(key) for key in ("failure_bucket", "failure_target", "reason_code")),
              "complete last-reload record retains a failure")
    return True


def check_reload_receipts(leg, row, events, seconds):
    controls = [json.loads(line) for line in (leg / "reload-control.jsonl").read_text().splitlines()]
    Q.require([item["generation"] for item in controls]
              == ["b"] * sum(item["generation"] == "b" for item in controls)
              + ["a"] * sum(item["generation"] == "a" for item in controls),
              "missing/reordered reload control generations")
    Q.require([event["generation"] for event in events if event["event"] == "reload"] == ["b", "a"],
              "missing/reordered reload triggers")
    previous = None
    previous_end = 0
    for generation in ("b", "a"):
        def event(kind, generation=generation):
            found = [item for item in events if item["event"] == kind and item.get("generation") == generation]
            Q.require(len(found) == 1, f"missing/duplicate {kind} for {generation}")
            return found[0]
        trigger, signal_row, done = (event(kind) for kind in ("reload", "reload_signal", "reload_settled"))
        selected = [item for item in controls if item["generation"] == generation]
        Q.require(len(selected) >= 2 and selected[0]["step"] == "before"
                  and all(item["step"] == "after" for item in selected[1:]),
                  "missing/reordered last-reload control receipts")
        Q.require(all(type(item["pid"]) is int and item["pid"] > 0
                      and type(item["wall_us"]) is int and item["wall_us"] >= 0
                      and all(type(item[key]) in (int, float) and item[key] >= 0
                              for key in ("requested_at", "at", "timeout_seconds"))
                      for item in selected), "malformed last-reload RPC timing or owner")
        before, after = selected[0], selected[1:]
        Q.require(previous_end <= before["requested_at"] <= before["at"] <= trigger["at"]
                  and trigger["at"] <= signal_row["at"] <= after[0]["requested_at"]
                  and type(signal_row["signal_floor_ms"]) is int
                  and signal_row["signal_floor_ms"] >= trigger["wall_us"] // 1000,
                  "last-reload receipt precedes its signal or previous phase")
        for item in selected:
            Q.require(item["pid"] == signal_row["pid"] == row["daemon_owner"]["pid"]
                      and item["returncode"] == 0 and not item.get("error")
                      and 0 < item["timeout_seconds"] <= 30 and item["at"] >= item["requested_at"],
                      "invalid last-reload RPC receipt")
        baseline = reload_record(json.loads(before["stdout"]))
        Q.require(baseline == previous, "last-reload baseline differs from the previous owned reload")
        for index, item in enumerate(after):
            Q.require(item["requested_at"] + item["timeout_seconds"] <= trigger["at"] + seconds
                      and item["at"] <= trigger["at"] + seconds,
                      "last-reload RPC exceeded the original regroup deadline")
            response = json.loads(item["stdout"])
            complete = reload_complete(response, baseline, signal_row["signal_floor_ms"], item["wall_us"])
            Q.require(not complete or index == len(after) - 1, "RPC continued after reload settlement")
        Q.require(complete and response == row[f"reload-{generation}"]
                  and after[-1]["at"] <= done["at"], "stale or copied last-reload completion receipt")
        wire_done = [item for item in events if item["event"] == "complete"
                     and item.get("command") == f"policy {generation}"]
        Q.require(len(wire_done) == 1 and done["at"] <= wire_done[0]["at"] <= trigger["at"] + seconds,
                  "wire completion or reload settlement exceeded the original regroup deadline")
        previous, previous_end = reload_record(response), wire_done[0]["at"]
    Q.require(len(controls) == sum(item["generation"] in ("b", "a") for item in controls),
              "unknown reload control generation")


def recovery_pair(observed, clients, paused_wall_us, resumed_wall_us, arm):
    """Every receiver has pending EVPN recovery in one actual actor snapshot.

    The candidate owns its groups and must show every receiver dirty. Only the
    private control, whose distribution owes keys without a dirty flag, may
    count a receiver that is owing instead.
    Keep the adjacent 20 Hz window inside the pause; a high-water mark or a
    union of peers from separate rows cannot establish this witness.
    """
    expected = {Q.COMMON.peer(index) for index in range(clients)}
    return next(((left, right) for left, right in zip(observed, observed[1:])
                 if right["recovery_pending"] == clients
                 and len(right["peers"]) == clients
                 and {peer[0] for peer in right["peers"] if peer[2] or (arm == "private" and peer[10])} == expected
                 and paused_wall_us <= left["wall_us"] and right["wall_us"] <= resumed_wall_us
                 and left["sample_slot"] == left["elapsed_us"] // SAMPLE_PERIOD_US
                 and right["sample_slot"] == right["elapsed_us"] // SAMPLE_PERIOD_US
                 and right["sample_slot"] == left["sample_slot"] + 1
                 and 0 < right["elapsed_us"] - left["elapsed_us"] <= SAMPLE_PERIOD_US), None)


def timings(events):
    def at(event, **fields):
        rows = [row for row in events if row["event"] == event
                and all(row.get(key) == value for key, value in fields.items())]
        Q.require(len(rows) == 1, "missing/duplicate timing boundary")
        return rows[0]["at"]
    values = {f"regroup-{generation}-seconds": at("complete", command=f"policy {generation}")
              - at("reload", generation=generation) for generation in ("a", "b")}
    # Wire convergence is measured before the probe stops: the final probe
    # cycle waits for every receiver, so it would absorb the receivers'
    # drain if it ran first.
    for generation in ("a", "b"):
        Q.require(at("command", command=f"probe-stop {generation}")
                  >= at("complete", command=f"policy {generation}"),
                  f"probe-stop {generation} overlapped wire convergence")
    values["recovery-seconds"] = at("complete", command="settle") - at("complete", command="resume")
    Q.require(all(value >= 0 for value in values.values()), "reversed timing boundaries")
    return values


def check_readiness(leg, correctness):
    """Require 20 Hz probes across the whole recorded workload, then apply the readiness bar."""
    samples = [json.loads(line) for line in (leg / "readiness.jsonl").read_text().splitlines()]
    events = [json.loads(line) for line in (leg / "events.jsonl").read_text().splitlines()]
    Q.require(samples and events, "missing readiness samples or workload events")
    Q.require(all(0 <= sample["at"] - sample["scheduled"] < .05 for sample in samples),
              "readiness sampler missed a scheduled probe")
    ordered = sorted(samples, key=lambda sample: sample["scheduled"])
    Q.require(all(abs(right["scheduled"] - left["scheduled"] - .05) < .000001
                  for left, right in zip(ordered, ordered[1:])), "missing 20 Hz probe")
    # Probe and workload times share the controller's monotonic clock.
    period = SAMPLE_PERIOD_US / 1_000_000
    Q.require(ordered[0]["at"] <= min(event["at"] for event in events) + period,
              "readiness samples start after the recorded workload")
    Q.require(ordered[-1]["at"] >= max(event["at"] for event in events) - period,
              "readiness samples end before the recorded workload")
    Q.accept(all(sample["status"] == 200 and (correctness or 0 <= sample["seconds"]
                                              < Q.RECOVERY_BARS["readiness_seconds"])
                 for sample in samples), "readiness bar failed")


def input_applied(rows, clients, generation):
    """Require typed, known-source input barriers, then apply the applied-input bar."""
    peers = {Q.COMMON.peer(index): [] for index in range(clients)}
    for row in rows:
        Q.require(type(row) is dict, "malformed input barrier row")
        peer, session = row.get("peer"), row.get("session")
        Q.require(type(peer) is str and peer in peers, "input barrier names an unknown source")
        Q.require(type(session) is str and session, "input barrier has no source session")
        Q.require(all(type(row.get(key)) is int and row[key] >= 0
                      for key in ("pending_batches", "window_messages", "window_routes",
                                  "pending_withdrawals"))
                  and type(row.get("window_open")) is bool, "malformed input barrier counters")
        Q.accept(row["pending_batches"] == row["window_messages"] == row["window_routes"]
                 == row["pending_withdrawals"] == 0 and row["window_open"] is False,
                 "input EoR observed before route work was applied")
        peers[peer].append(session)
    Q.require(all(len(sessions) <= generation and len(set(sessions)) <= 1 for sessions in peers.values()),
              "duplicate input marker or source session changed")
    return all(len(sessions) == generation for sessions in peers.values())


def holds_obligation(row, arm):
    """Whether a snapshot shows the refresh/EoR obligation the overlap needs.

    Required of the candidate only. A private peer's row credit is a share of
    the daemon's, so at 150 peers it is spent before the paused writer channel
    fills: the peer owes keys, yet its refresh, a whole-table operation that
    needs channel room and no credit, is admitted at once and absorbs them.
    The actor holds no obligation the observer could show. The private
    overlap is still checked on the wire: refresh EoR, final bytes, parity.
    """
    return arm == "private" or row["protocol_obligations"] > 0


def protocol_overlap(record, events, controls):
    starts = [row for row in events if row["event"] == "command" and row.get("command") == "churn-overlap"]
    ends = [row for row in events if row["event"] == "complete" and row.get("command") == "churn-overlap"]
    applied = [row for row in events if row["event"] == "input-applied" and row["generation"] == 3]
    Q.require(len(starts) == len(ends) == len(applied) == 1
              and sum(row["event"] == "complete" and row.get("command") == "churn" for row in events)
              == Q.RECOVERY_BARS["max_churn_rounds"],
              "missing fixed churn commands or final applied-input barrier")
    writes = [row["result"] for row in controls if row["command"] == "churn-overlap"]
    Q.require(len(writes) == 1, "missing actual writer-completion interval")
    write = writes[0]
    before, during, after = [record[key] for key in
                            ("protocol_obligation_before_churn", "protocol_obligation_during_churn", "protocol_obligation_after_churn")]
    Q.accept(before["recovery_pending"] > 0, "recovery work absent before overlap")
    Q.accept(all(holds_obligation(row, record["arm"]) for row in (before, during, after)), "refresh/EoR obligation absent")
    Q.require(before["elapsed_us"] < during["elapsed_us"] < after["elapsed_us"]
              and starts[-1]["wall_us"] <= write["write_started_us"] <= write["writers_drained_us"] <= ends[-1]["wall_us"]
              and before["wall_us"] < write["write_started_us"] <= during["wall_us"] <= write["writers_drained_us"]
              < applied[0]["wall_us"] < after["wall_us"],
              "protocol-obligation observations do not bracket paced churn and applied-input completion")


def group_members(row, arm, clients, generation):
    peers = roster(row, arm, clients)
    if arm == "private":
        return True
    a, b = peers[Q.COMMON.peer(0)][1], peers[Q.COMMON.peer(1)][1]
    Q.require(a != b, "anchor policies coalesced into the same group")
    return all(peers[Q.COMMON.peer(i)][1] == (b if i == 1 or (i >= 2 and generation == "b") else a)
               for i in range(clients))


def scenario(output, source, clients):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GEN_")}
    env.update(GEN_EVPN="1", GEN_IBGP_RR_ASN="64512")
    subprocess.run([sys.executable, str(source / "bench/scale/reloadstall/gen-scenario.py"),
                    str(clients), str(output), "17986"], env=env, check=True, stdout=subprocess.DEVNULL)
    text = (output / "config.toml").read_text().replace("127.0.0.1:9179", "127.0.0.1:19186")
    header, *peers = text.split("[[neighbors]]")
    header += '[policy]\nrpol_files = ["groups.rpol"]\n\n'
    (output / "groups.rpol").write_text("""policy cohort-a {
    term tag { add community 65400:1000; accept }
}
policy cohort-b {
    term tag { add community 65400:2000; accept }
}
""")
    for generation in ("a", "b"):
        parts = [header]
        for index, peer in enumerate(peers):
            cohort = "b" if index == 1 or (index >= 2 and generation == "b") else "a"
            parts.append('[[neighbors]]' + peer.rstrip() + f'\nexport_policy_chain = ["cohort-{cohort}"]\n\n')
        (output / f"config-{generation}.toml").write_text("".join(parts))
    shutil.copyfile(output / "config-a.toml", output / "config.toml")


class Controller:
    def __init__(self, daemon, driver, leg, arm, clients, correctness, ready_limit):
        self.daemon, self.driver, self.leg = daemon, driver, leg
        self.arm, self.clients, self.correctness = arm, clients, correctness
        self.ready_limit = ready_limit
        self.buffer, self.messages = b"", []
        self.selector = selectors.DefaultSelector()
        self.selector.register(driver.stdout, selectors.EVENT_READ)
        self.last_sample, self.samples, self.observations = 0, [], []
        self.raw = (leg / "driver.log").open("xb")
        self.observer_log = (leg / "observer.log").open()
        self.observer_buffer = ""
        self.input_barriers = []
        self.probes = Readiness(leg / "readiness.jsonl", correctness)
        self.last_completion = None

    def event(self, event, **fields):
        at = time.monotonic()
        self.last_event = {"event": event, "at": at, "wall_us": time.time_ns() // 1000, **fields}
        with (self.leg / "events.jsonl").open("a") as stream:
            stream.write(json.dumps(self.last_event) + "\n")
        return at

    def check_probes(self):
        while not self.probes.results.empty():
            sample = self.probes.results.get_nowait()
            self.samples.append(sample)
            Q.accept(sample["status"] == 200, "readiness request failed")
            Q.accept(self.correctness or sample["seconds"] < self.ready_limit,
                     "readiness latency exceeded fixed bar")
            Q.require(sample["at"] - sample["scheduled"] < .05,
                      "readiness sampler missed its 20 Hz schedule")

    def poll(self):
        Q.require(self.daemon.poll() is None, "owned daemon exited")
        Q.require(self.probes.thread.is_alive(), "readiness sampler exited")
        for key, _ in self.selector.select(max(0, min(.05, self.last_sample + .05 - time.monotonic()))):
            chunk = os.read(key.fd, 65536)
            self.raw.write(chunk)
            self.raw.flush()
            self.buffer += chunk
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                if line.startswith(b"evpn_control "):
                    self.messages.append(json.loads(line.removeprefix(b"evpn_control ")))
                Q.accept(not line.startswith((b"FAIL:", b"evpn_session_lost ")), "driver rejected wire/session state")
        Q.require(self.driver.poll() is None or any(row["command"] == "finish" for row in self.messages),
                  "driver exited before finish acknowledgement")
        now = time.monotonic()
        self.check_probes()
        if now - self.last_sample >= .05:
            self.last_sample = now
            self.observer_buffer += self.observer_log.read()
            lines = self.observer_buffer.split("\n")
            self.observer_buffer = lines.pop()
            observed = [json.loads(line.removeprefix("evpn_qualification ")) for line in lines
                        if line.startswith("evpn_qualification ")]
            self.input_barriers.extend(json.loads(line.removeprefix("evpn_input_barrier ")) for line in lines
                                       if line.startswith("evpn_input_barrier "))
            for row in observed:
                # Partial registration/teardown rows stay in the whole-trace headroom scope.
                roster(row, self.arm, self.clients)
            self.observations.extend(observed)

    def command(self, command, timeout=180, *, deadline=None):
        self.event("command", command=command)
        self.last_command_start = self.last_event.copy()
        self.driver.stdin.write((command + "\n").encode())
        self.driver.stdin.flush()
        result = self.ack(command, timeout, deadline=deadline)
        self.last_completion = self.event("complete", command=command)
        self.last_command_complete = self.last_event.copy()
        return result

    def ack(self, command, timeout=180, *, deadline=None):
        end = min(time.monotonic() + timeout, deadline) if deadline is not None else time.monotonic() + timeout
        while time.monotonic() < end:
            for index, row in enumerate(self.messages):
                if row["command"] == command:
                    return self.messages.pop(index).get("result", row)
            self.poll()
        raise Q.AcceptanceFailure(f"command deadline: {command}")

    def witness(self, predicate, timeout=60, after=None, *, deadline=None):
        start = len(self.observations) if after is None else after
        end = min(time.monotonic() + timeout, deadline) if deadline is not None else time.monotonic() + timeout
        while time.monotonic() < end:
            self.poll()
            for row in self.observations[start:]:
                if row["members"] == self.clients and predicate(row):
                    return row
        raise MissingWitness("required actual daemon witness did not occur")

    def reload_status(self, generation, step, client, address, deadline=None):
        requested = time.monotonic()
        timeout = 30 if deadline is None else min(30, deadline - requested)
        Q.accept(timeout > 0, "reload settlement exceeded the original regroup deadline")
        receipt = {"generation": generation, "step": step, "pid": self.daemon.pid,
                   "requested_at": requested, "timeout_seconds": timeout}
        try:
            result = subprocess.run([str(client), "--addr", address, "--json", "config", "last-reload"],
                                    text=True, capture_output=True, timeout=timeout, check=False)
            receipt.update(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
        except subprocess.TimeoutExpired as error:
            receipt.update(returncode=None, error="TimeoutExpired", stdout=str(error.stdout), stderr=str(error.stderr))
            raise Q.AcceptanceFailure("last-reload RPC timed out") from error
        finally:
            receipt.update(at=time.monotonic(), wall_us=time.time_ns() // 1000)
            with (self.leg / "reload-control.jsonl").open("a") as stream:
                stream.write(json.dumps(receipt) + "\n")
        Q.accept(deadline is None or receipt["at"] <= deadline,
                 "last-reload RPC exceeded the original regroup deadline")
        Q.accept(result.returncode == 0, f"last-reload RPC failed: {result.stderr}")
        response = json.loads(result.stdout)
        reload_record(response)
        return response, receipt

    def reload(self, generation, client, address, seconds):
        previous_response, _ = self.reload_status(generation, "before", client, address)
        previous = reload_record(previous_response)
        started = self.event("reload", generation=generation)
        deadline = started + seconds
        signal_floor_ms = time.time_ns() // 1_000_000
        # Only this exact owned child may receive the signal.
        os.kill(self.daemon.pid, signal.SIGHUP)
        self.event("reload_signal", generation=generation, pid=self.daemon.pid, signal_floor_ms=signal_floor_ms)
        while time.monotonic() < deadline:
            self.poll()
            response, receipt = self.reload_status(generation, "after", client, address, deadline)
            if reload_complete(response, previous, signal_floor_ms, receipt["wall_us"]):
                self.event("reload_settled", generation=generation)
                return started, deadline, response
        raise MissingWitness("owned SIGHUP reload did not settle before the original regroup deadline")

    def source_barrier(self):
        result = self.command("source-barrier")
        generation = result["input_barrier_generation"]
        end = time.monotonic() + 60
        while time.monotonic() < end:
            self.poll()
            if input_applied(self.input_barriers, self.clients, generation):
                self.event("input-applied", generation=generation, receipts=len(self.input_barriers))
                return self.last_event.copy()
        raise MissingWitness("not every source EoR reached the actor after its route burst")

    def scrape(self, name):
        """Render /metrics once; nothing else scrapes this daemon, so each
        render closes the actor-slice maxima window the previous one opened."""
        requested, requested_at = time.time_ns() // 1000, time.monotonic()
        (self.leg / f"metrics-{name}.txt").write_text(Q.fetch(19186, "/metrics", 10)[1])
        self.event("scrape", name=name, requested_us=requested, requested_at=requested_at)

    def close(self):
        self.probes.stop()
        self.selector.close()
        self.raw.close()
        self.observer_log.close()


def require_validated_tail(cursor, finished):
    """Every byte up to the driver's own `finished` boundary must have been
    validated. Bytes after it are teardown: clients disconnect one at a time,
    so a receiver still open sees the others' routes withdrawn."""
    Q.require(type(finished) is int and cursor == finished, "unvalidated trailing receiver bytes")


def check_wire(leg, clients, routes):
    controls = [json.loads(line.removeprefix("evpn_control ")) for line in
                (leg / "driver.log").read_text().splitlines() if line.startswith("evpn_control ")]
    connected = [row for row in controls if row["command"] == "connected"]
    Q.require(len(connected) == 1 and connected[0]["clients"] == clients
              and sum(row["command"] == "finish" for row in controls) == 1,
              "missing connected roster or final driver acknowledgement")
    boundaries = {row["result"]["boundary"]: row["result"] for row in controls
                  if "result" in row and "boundary" in row["result"]}
    Q.require(all(name in boundaries for name in (*PHASES, "refresh-start", "finished")), "missing required wire phase")
    Q.require(all(sum(row.get("result", {}).get("boundary") == name for row in controls) == 1
                  for name in (*PHASES, "refresh-start")), "duplicate required wire phase")
    refreshes = [row["result"] for row in controls if row["command"] == "refresh"]
    Q.require(len(refreshes) == 2, "missing quiescent or paused refresh")
    report = {name: [] for name in PHASES}
    # Receivers are independent and a timed cell's captures take minutes to
    # decode in one process. map() keeps peer order, so the report and the
    # first failing peer's error are the sequential ones.
    # A fixed pool size; more workers finish sooner but raise the
    # one-minute load average the next cell's quiet-host gate waits out.
    with ProcessPoolExecutor(max_workers=min(WIRE_WORKERS, clients)) as pool:
        for rows in pool.map(partial(check_peer_wire, leg, clients, routes, boundaries, refreshes), range(clients)):
            for name, row in rows:
                report[name].append(row)
    return report


def check_peer_wire(leg, clients, routes, boundaries, refreshes, peer):
    """One receiver's capture, phase by phase, as (phase, report row) pairs."""
    rows = []
    receiver = wire.Receiver(peer, clients, routes * 4 // 5, routes // 5, probe=probe_keys(routes))
    path = leg / "wire" / f"peer-{peer}.bgp"
    cursor = 0
    with path.open("rb") as stream:
        for name in (*PHASES[:3], "refresh-start", *PHASES[3:]):
            boundary = boundaries[name]
            end = boundary["offsets"][peer]
            Q.require(type(end) is int and cursor <= end <= path.stat().st_size, "invalid capture boundary")
            data = stream.read(end - cursor)
            cursor = end
            communities = {1000, 2000} if name in ("regroup-b", "regroup-a") and peer >= 2 else {
                2000 if peer == 1 else 1000}
            transition = name in ("regroup-b", "regroup-a") and peer >= 2
            if transition:
                receiver.begin_policy(*((1000, 2000) if name == "regroup-b" else (2000, 1000)))
            receiver.consume(data, communities)
            Q.require(receiver.eors == boundary["eors"][peer], "driver EoR count differs from raw wire")
            if name == "refresh-start":
                receiver.begin_replay()
                receiver.events.clear()
                continue
            if name == "refresh":
                receiver.end_replay()
            if name == "recovered":
                Q.accept(receiver.eors > refreshes[1]["eor_baseline"][peer],
                         "recovery finished before receiver refresh EoR")
            community = 2000 if peer == 1 or (peer >= 2 and name == "regroup-b") else 1000
            # A regroup boundary is taken while that regroup's probe runs.
            state = receiver.boundary(boundary["shifts"], routes * 4 // 5, routes // 5, community,
                                      during_probe=name in ("regroup-b", "regroup-a"))
            if transition:
                receiver.end_policy()
            ordered = receiver.ordered_digest()
            rows.append((name, {"peer": peer, "state": state,
                                "ordered": ordered if name in PHASES[:3] else None,
                                "eors": receiver.eors}))
    require_validated_tail(cursor, boundaries["finished"]["offsets"][peer])
    return rows


def run_cell(output, manifest, arm, index, correctness):
    # The small peer roster still needs enough packed UPDATEs to fill the real
    # 4,096-message writer queue within 32 rounds; 1,000 routes did not.
    clients, routes = (3, 10_000) if correctness else (150, 250)
    bars = manifest["recovery"]
    leg = output / f"recovery-{index:02}-{arm}"
    leg.mkdir()
    fixture = Path(tempfile.mkdtemp(prefix="evpn-r-"))
    daemon = driver = controller = None
    record = {"status": "INVALID", "arm": arm, "clients": clients, "routes": routes,
              "correctness_only": correctness, "scope": SCOPE, "terminal_only_qualified": False}
    try:
        Q.cell_gate(output, manifest, leg, correctness)
        with (Q.watch_compilers(correctness), (leg / "daemon.log").open("x") as log,
              (leg / "observer.log").open("x") as observer):
            scenario(fixture, output / "sources/candidate", clients)
            identities = json.loads((output / "binaries.json").read_text())
            binary, harness = output / "bin" / f"rustbgpd-{arm}", output / "bin/evpn-rr-soak"
            client = output / "bin/rbgp"
            for path in (binary, harness, client):
                Q.require(Q.digest(path) == identities[path.name], "binary changed after build")
            record["reload_client_sha256"] = identities[client.name]
            subprocess.run(["taskset", "-c", manifest["daemon_cpus"], str(binary), "--check", "--strict",
                            str(fixture / "config.toml")], stdout=log, stderr=subprocess.STDOUT, check=True)
            if not correctness:
                Q.require_timing_window(manifest)
            record["started_at"] = Q.datetime.now(Q.timezone.utc).isoformat()
            daemon = Q.COMMON.own_child(subprocess.Popen([
                "systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={Q.DAEMON_BYTES}",
                "-p", "MemorySwapMax=0", "--", "taskset", "-c", manifest["daemon_cpus"],
                str(binary), str(fixture / "config.toml")], stdout=log, stderr=observer))
            pid = Q.COMMON.daemon_pid(binary, time.monotonic() + 120)
            Q.require(pid == daemon.pid, "scope launcher changed PID")
            record["daemon_owner"] = Q.COMMON.process_identity(pid, binary)
            end = time.monotonic() + 120
            while True:
                Q.require(daemon.poll() is None and time.monotonic() < end, "daemon startup failed")
                try:
                    Q.metrics(Q.fetch(19186, "/metrics")[1])
                    break
                except OSError:
                    time.sleep(.1)
            driver = Q.COMMON.own_child(subprocess.Popen([
                "taskset", "-c", manifest["harness_cpus"], str(harness), "--daemon", "127.0.0.1:17986",
                "--clients", str(clients), "--type2", str(routes * 4 // 5), "--type5", str(routes // 5),
                "--shift2", str(routes * 4 // 5), "--shift5", str(routes // 5), "--epochs", "0",
                "--epoch-secs", "1", "--churn-secs", "0", "--hold-time", "180",
                "--converge-cap-secs", str(bars["convergence_seconds"]), "--initial-cap-secs", "900",
                "--qualification-control-dir", str(leg / "wire")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT))
            controller = Controller(daemon, driver, leg, arm, clients, correctness, bars["readiness_seconds"])
            controller.ack("connected")
            initial = controller.witness(lambda row: group_members(row, arm, clients, "a")
                                         and row["owned_routes"] == row["private_routes"] == 0)
            record["initial_groups"] = initial
            controller.command("load", 900)
            controller.source_barrier()
            baseline = controller.witness(settled)
            record["baseline"] = baseline
            for generation in ("b", "a"):
                shutil.copyfile(fixture / f"config-{generation}.toml", fixture / "config.toml")
                # Bracket the regroup: the opening scrape precedes the signal
                # and the probe train runs from before it until after the
                # settled roster, so both cover every regroup actor turn.
                controller.scrape(f"regroup-{generation}-start")
                controller.command(f"probe-start {generation}")
                started, deadline, response = controller.reload(
                    generation, client, "unix://" + str(fixture / "grpc.sock"), bars["convergence_seconds"])
                record[f"reload-{generation}"] = response
                record[f"regroup-{generation}"] = controller.witness(
                    lambda row, generation=generation: group_members(row, arm, clients, generation) and settled(row),
                    deadline=deadline)
                # Wire convergence first, under the original deadline: the
                # driver leaves the running probe's routes out of the
                # inventory it compares, and the probe stops only after.
                controller.command(f"policy {generation}", deadline=deadline)
                elapsed = controller.last_completion - started
                record[f"regroup-{generation}-seconds"] = None if correctness else elapsed
                # The probe stop has its own bound; a failed stop still
                # leaves an INVALID probe receipt.
                try:
                    controller.command(f"probe-stop {generation}", PROBE_STOP_SECONDS)
                except Q.AcceptanceFailure:
                    record[f"regroup-{generation}-window"] = {"probe": {
                        "status": "INVALID", "reason": "probe-stop not acknowledged",
                        "samples": None, "max_latency_us": None}}
                    raise
                controller.scrape(f"regroup-{generation}-end")
                record[f"regroup-{generation}-window"] = regroup_window(
                    leg, generation, record[f"regroup-{generation}"])
                Q.accept(elapsed <= bars["convergence_seconds"], "regroup wire convergence exceeded bar")
            controller.command("mark refresh-start")
            controller.command("refresh")
            controller.command("refresh-settle", bars["convergence_seconds"])
            controller.witness(settled)
            controller.command("pause")
            paused = controller.last_command_complete["wall_us"]
            # Each render resets the actor-slice maxima, and nothing else
            # scrapes this daemon: this scrape opens the phase's window and
            # the one after the last round closes it.
            (leg / "metrics-mass-dirty-start.txt").write_text(Q.fetch(19186, "/metrics", 10)[1])
            recovery = None
            for _ in range(bars["max_churn_rounds"]):
                start = len(controller.observations)
                controller.command("churn")
                if recovery is not None:
                    continue
                # The socket read acknowledgement alone is never the witness.
                try:
                    controller.witness(lambda row: row["recovery_pending"] == clients, timeout=2, after=start)
                    recovery = recovery_pair(controller.observations[max(start - 1, 0):], clients, paused, float("inf"), arm)
                    if recovery is None:
                        raise MissingWitness("recovery snapshot window not inside the paused interval")
                except MissingWitness:
                    continue
            # A churn acknowledgement only says the driver's writers drained.
            # The window closes after the actor has applied every source's
            # End-of-RIB behind the last round and has gone round its loop
            # again, readers still paused. Neither signal renders /metrics.
            controller.source_barrier()
            record["mass_dirty_close"] = controller.witness(
                lambda row: closes_mass_dirty(row, controller.input_barriers, clients))
            (leg / "metrics-mass-dirty-end.txt").write_text(Q.fetch(19186, "/metrics", 10)[1])
            actor = mass_dirty_actor((leg / "metrics-mass-dirty-start.txt").read_text(),
                                     (leg / "metrics-mass-dirty-end.txt").read_text())
            record["mass_dirty_actor"] = None if correctness else actor
            Q.accept(recovery is not None, "simultaneous all-peer recovery snapshot missing")
            record["mass_recovery_previous"], record["mass_recovery"] = recovery
            controller.command("refresh")
            debt = controller.witness(lambda row: holds_obligation(row, arm) and row["recovery_pending"] > 0)
            start = len(controller.observations)
            writes = controller.command("churn-overlap")
            during = [row for row in controller.observations[start:] if holds_obligation(row, arm)
                      and writes["write_started_us"] <= row["wall_us"] <= writes["writers_drained_us"]]
            Q.accept(bool(during), "no actual refresh/EoR obligation during the paced source-update sequence")
            record["protocol_obligation_before_churn"] = debt
            record["protocol_obligation_during_churn"] = during[0]
            applied = controller.source_barrier()
            record["protocol_obligation_after_churn"] = controller.witness(
                lambda row: holds_obligation(row, arm) and row["wall_us"] > applied["wall_us"])
            controller.command("resume")
            started = controller.last_completion
            controller.command("settle", bars["convergence_seconds"])
            elapsed = controller.last_completion - started
            Q.accept(elapsed <= bars["convergence_seconds"], "recovery wire convergence exceeded bar")
            record["recovery-seconds"] = None if correctness else elapsed
            final = controller.witness(settled)
            record["settled"] = final
            controller.command("mark recovered")
            _, metrics = Q.fetch(19186, "/metrics")
            (leg / "metrics.txt").write_text(metrics)
            record["executed_resets"] = Q.metrics(metrics)["executed_resets"]
            record["cgroup"] = Q.COMMON.snapshot_cgroup(pid, Q.DAEMON_BYTES)
            Q.write_json(leg / "cgroup.json", record["cgroup"])
            controller.command("finish")
            controller.probes.stop()
            controller.check_probes()
            check_readiness(leg, correctness)
            record["driver_exit"] = driver.wait(timeout=30)
            Q.require(record["driver_exit"] == 0, "driver finish failed")
            record["wire"] = check_wire(leg, clients, routes)
            record["status"] = "PASS"
    except Exception as error:
        record["status"] = "FAIL" if isinstance(error, Q.AcceptanceFailure) else "INVALID"
        record["error"] = str(error)
        raise
    finally:
        Q.cleanup_cell(record, leg, fixture, driver, daemon, controller)


def median_report(rows):
    """Timed campaigns: the 60 s bound and the regroup median ratio gate.

    The recovery-phase ratio is report-only. The private arm owes keys and
    drains on the 10 ms backlog cadence; the candidate is dirty and waits for
    the 1 s resync tick, so their medians are not a like-for-like comparison.
    """
    ratio, report = Q.RECOVERY_BARS["candidate_median_ratio"], {}
    for phase in ("regroup-a-seconds", "regroup-b-seconds", "recovery-seconds"):
        samples = {arm: [row[phase] for row in rows if row["arm"] == arm] for arm in ("candidate", "private")}
        Q.accept(all(0 <= value <= 60 for values in samples.values() for value in values), "convergence bar failed")
        medians = {arm: statistics.median(values) for arm, values in samples.items()}
        gated = phase != "recovery-seconds"
        report[phase] = {**medians, "ratio": medians["candidate"] / medians["private"] if medians["private"] else None,
                         "within_ratio": medians["candidate"] <= medians["private"] * ratio, "gated": gated}
        print(f"{phase}: candidate {medians['candidate']:.6f} s, private {medians['private']:.6f} s, "
              f"within x{ratio}: {report[phase]['within_ratio']} ({'gate' if gated else 'report-only'})")
        Q.accept(report[phase]["within_ratio"] or not gated, f"candidate median regressed: {phase}")
    return report


def analyze(output):
    path = output / "recovery-summary.json"
    Q.write_json(path, {"status": "INVALID", "scope": SCOPE, "terminal_only_qualified": False,
                        "error": "analysis incomplete"})
    try:
        return analyze_results(output)
    except Exception as error:
        summary = json.loads(path.read_text())
        summary.update(status="FAIL" if isinstance(error, Q.AcceptanceFailure) else "INVALID", error=str(error))
        Q.write_json(path, summary)
        raise


def analyze_results(output):
    manifest = Q.manifest_for(output)
    Q.require(manifest.get("recovery") == Q.RECOVERY_BARS, "recovery bars changed")
    paths = sorted(output.glob("recovery-*/result.json"))
    rows = [json.loads(path.read_text()) for path in paths]
    Q.require(rows, "missing recovery cells")
    correctness = rows[0]["correctness_only"]
    schedule = ["candidate", "private"] if correctness else list(Q.SCHEDULE)
    Q.require([row["arm"] for row in rows] == schedule
              and all(row["correctness_only"] == correctness for row in rows), "incomplete/reordered recovery matrix")
    Q.require(all(row["status"] in ("PASS", "FAIL") for row in rows), "invalid recovery cell")
    # A failed cell may be incomplete, so its evidence stays unvalidated.
    failures = [{"cell": path.parent.name, "arm": row["arm"], "error": row["error"], "evidence": "unvalidated"}
                for path, row in zip(paths, rows, strict=True) if row["status"] == "FAIL"]
    # Validated cells whose observer log ended in a cut-off line.
    torn_tails = []

    def validate(path, row):
        leg, clients = path.parent, row["clients"]
        identities = json.loads((output / "binaries.json").read_text())
        Q.require(row["reload_client_sha256"] == identities["rbgp"] == Q.digest(output / "bin/rbgp"),
                  "reload client binary differs from its pinned build")
        events = [json.loads(line) for line in (leg / "events.jsonl").read_text().splitlines()]
        check_reload_receipts(leg, row, events, manifest["recovery"]["convergence_seconds"])
        Q.require(row["driver_exit"] == 0, "driver did not finish successfully")
        Q.require((clients, row["routes"]) == ((3, 10_000) if correctness else (150, 250)),
                  "recovery cell shape differs from fixed campaign")
        Q.require(row["executed_resets"] == Q.metrics((leg / "metrics.txt").read_text())["executed_resets"],
                  "reset receipt differs from raw metrics")
        actor = mass_dirty_actor((leg / "metrics-mass-dirty-start.txt").read_text(),
                                 (leg / "metrics-mass-dirty-end.txt").read_text())
        Q.require("mass_dirty_actor" in row and row["mass_dirty_actor"] == (None if correctness else actor),
                  "mass-dirty actor receipt differs from raw metrics")
        for generation in ("b", "a"):
            Q.require(row.get(f"regroup-{generation}-window")
                      == regroup_window(leg, generation, row[f"regroup-{generation}"]),
                      f"regroup-{generation} window receipt differs from raw evidence")
        cgroup = json.loads((leg / "cgroup.json").read_text())
        Q.require(row["cgroup"] == cgroup, "cgroup receipt differs from raw observation")
        Q.check_cgroup(cgroup)
        log = (leg / "observer.log").read_text()
        observed, torn = Q.observer_records(log)
        if torn:
            torn_tails.append(leg.name)
        for observation in observed:
            roster(observation, row["arm"], clients)
        for key in ("initial_groups", "baseline", "regroup-b", "regroup-a", "mass_recovery_previous", "mass_recovery",
                    "protocol_obligation_before_churn", "protocol_obligation_during_churn", "protocol_obligation_after_churn", "settled"):
            Q.require(row[key] in observed and row[key]["members"] == clients,
                      f"{key} absent from raw observer or not a full roster")
            roster(row[key], row["arm"], clients)
        paused = next((event["wall_us"] for event in events
                       if event["event"] == "complete" and event.get("command") == "pause"), None)
        resumed = next((event["wall_us"] for event in events
                        if event["event"] == "command" and event.get("command") == "resume"), None)
        Q.require(type(paused) is int and type(resumed) is int and paused < resumed,
                  "pause/resume events missing for the recovery window")
        Q.accept(recovery_pair([row["mass_recovery_previous"], row["mass_recovery"]], clients, paused, resumed, row["arm"]) is not None,
                 "missing actual 20 Hz recovery snapshot")
        first = observed.index(row["mass_recovery_previous"])
        Q.require(first + 1 < len(observed) and observed[first + 1] == row["mass_recovery"],
                  "recovery snapshots are not consecutive actual observations")
        Q.accept(settled(row["settled"]), "proof duty did not settle")
        check_readiness(leg, correctness)
        controls = [json.loads(line.removeprefix("evpn_control ")) for line in
                    (leg / "driver.log").read_text().splitlines() if line.startswith("evpn_control ")]
        protocol_overlap(row, events, controls)
        barriers, _ = Q.observer_records(log, "evpn_input_barrier ")
        Q.require(input_applied(barriers, clients, 3), "missing actor-applied input barriers")
        Q.require(row.get("mass_dirty_close") in observed
                  and closes_mass_dirty(row["mass_dirty_close"], barriers, clients, resumed),
                  "mass-dirty scrape window closed before the actor applied the last churn round")
        applied = [event for event in events if event["event"] == "input-applied"]
        Q.require([event["generation"] for event in applied] == [1, 2, 3]
                  and [event["receipts"] for event in applied] == [clients, clients * 2, clients * 3],
                  "missing source-barrier acknowledgement")
        resume = [event for event in events if event["event"] == "command" and event.get("command") == "resume"]
        Q.require(len(resume) == 1 and applied[-1]["at"] < resume[0]["at"],
                  "readers resumed before the final actor-applied input barrier")
        Q.require(row["wire"] == check_wire(leg, clients, row["routes"]), "wire receipt differs from raw captures")
        for key, seconds in timings(events).items():
            Q.require(row[key] == (None if correctness else seconds), "timing receipt differs from raw events")

    # Every complete cell is validated before any acceptance failure is
    # reported: missing or corrupt evidence makes the campaign INVALID.
    missed = None
    for path, row in zip(paths, rows, strict=True):
        if row["status"] == "PASS":
            try:
                validate(path, row)
            except Q.AcceptanceFailure as error:
                missed = missed or error
    # Any later failure, of a bar or a whole cell, keeps the cut-off tails
    # in the summary that analyze() completes from this one.
    summary_path = output / "recovery-summary.json"
    Q.write_json(summary_path, {**json.loads(summary_path.read_text()), "observer_torn_tails": torn_tails})
    if failures:
        Q.write_json(output / "recovery-summary.json", {
            "status": "FAIL", "correctness_only": correctness, "scope": SCOPE,
            "production_activation_qualified": False, "terminal_only_qualified": False,
            "cells": len(rows), "medians": {}, "failed_cells": failures, "observer_torn_tails": torn_tails})
        Q.accept(False, "recorded cell acceptance failures; see failed_cells")
    if missed:
        raise missed
    for candidate, private in zip(rows[::2], rows[1::2], strict=True):
        for phase in PHASES:
            for left, right in zip(candidate["wire"][phase], private["wire"][phase], strict=True):
                Q.accept(left["state"] == right["state"] and left["ordered"] == right["ordered"],
                         f"paired wire parity differs: {phase}")
    median_timings = {} if correctness else median_report(rows)
    summary = {"status": "PASS", "correctness_only": correctness, "scope": SCOPE,
               "production_activation_qualified": False, "terminal_only_qualified": False,
               "cells": len(rows), "medians": median_timings, "observer_torn_tails": torn_tails,
               "recovery_witness": Q.RECOVERY_BARS["recovery_witness"],
               "recovery": [{"cell": path.parent.name, "arm": row["arm"],
                             "mass_dirty_actor": row["mass_dirty_actor"],
                             "regroup_windows": {generation: row[f"regroup-{generation}-window"]
                                                 for generation in ("b", "a")},
                             "pending": row["mass_recovery"]["recovery_pending"],
                             "dirty": [peer[0] for peer in row["mass_recovery"]["peers"] if peer[2]],
                             "owing": [peer[0] for peer in row["mass_recovery"]["peers"] if peer[10]]}
                            for path, row in zip(paths, rows, strict=True)]}
    Q.write_json(output / "recovery-summary.json", summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("run", "analyze"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--correctness-only", action="store_true")
    args = parser.parse_args()
    output = args.output.resolve()
    manifest = Q.manifest_for(output)
    Q.require(manifest.get("recovery") == Q.RECOVERY_BARS, "recovery bars changed")
    if args.command == "run":
        for arm in ("candidate", "private"):
            Q.verify_export(output, arm)
        Q.require_host_lock()
        Q.require(args.correctness_only or manifest.get("source_kind", "committed") == "committed",
                  "measured recovery requires committed source")
        for index, arm in enumerate(["candidate", "private"] if args.correctness_only else Q.SCHEDULE):
            try:
                run_cell(output, manifest, arm, index, args.correctness_only)
            except Q.AcceptanceFailure as error:
                if arm != "private":
                    raise
                print(f"private baseline cell {index} FAIL: {error}", file=sys.stderr)
    analyze(output)


if __name__ == "__main__":
    main()
