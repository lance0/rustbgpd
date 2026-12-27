#!/usr/bin/env python3
"""Unicast redundant-pair lab: two daemons, four dual-connected vendors.

Run from the repository root after building the branch binaries:

    python3 -B tests/interop/redundant-pair/unicast.py --out pair-unicast

For each topology (route servers and four route-reflector pair shapes) it
compares both daemons at rest, then drains/prepares and restarts one daemon,
then crashes and restarts it. Native vendor RIBs are sampled throughout and
the time every foreign route spent with zero, one and two paths is reported.
"""

import argparse
import json
import os
import re
import statistics
import sys
import tempfile
import threading
import time
import traceback
from contextlib import ExitStack
from pathlib import Path

from neighbors import (
    EXPECTED,
    SERVER_IPS,
    TOPOLOGIES,
    PairLab,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

ROUTE_FIELDS = (
    "prefix", "next_hop", "as_path", "local_pref", "local_pref_attr", "med",
    "origin", "best", "peer_address", "communities", "extended_communities",
    "large_communities", "path_id", "validation_state", "aspa_state", "stale",
    "llgr_stale", "atomic_aggregate", "aggregator", "injection_owner", "lease",
)

METRIC_FAMILIES = (
    "bgp_loc_rib_prefixes", "bgp_rib_loc_prefixes", "bgp_rib_prefixes",
    "bgp_rib_adj_out_prefixes", "bgp_rib_outbound_registered_peers",
    "bgp_rib_outbound_dirty_peers", "bgp_rib_outbound_registration_pending_peers",
    "bgp_update_groups", "bgp_update_group_members",
    "bgp_update_group_fallback_peers", "bgp_peers_total", "bgp_gr_active_peers",
    "bgp_gr_stale_routes", "bgp_rejected_routes_retained",
    "bgp_import_retained_routes",
)


def now():
    return time.monotonic()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


TIMESTAMP_KEYS = {
    "received_at_epoch_seconds", "last_update_epoch", "last_update_unix_ms",
    "uptime_seconds", "age_seconds", "received_at_unix_ms",
}


def normalize_value(value):
    if isinstance(value, dict):
        return {key: normalize_value(item) for key, item in value.items()
                if key not in TIMESTAMP_KEYS
                and not key.endswith("_epoch_seconds")
                and not key.endswith("_unix_ms")}
    if isinstance(value, list):
        return [normalize_value(item) for item in value]
    return value


def route_row(route):
    return normalize_value({key: route[key] for key in ROUTE_FIELDS if key in route})


def sort_rows(rows):
    return sorted(rows, key=canonical)


def parse_metrics(text):
    rows = {}
    line_re = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{.*\})?\s+(\S+)\s*$")
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = line_re.match(line)
        if not m:
            continue
        name, labels, value = m.group(1), m.group(2) or "", m.group(3)
        if not any(name == fam or name.startswith(fam + "_") for fam in METRIC_FAMILIES):
            continue
        rows[(name, labels)] = value
    return rows


class Sampler(threading.Thread):
    def __init__(self, vendor, interval=0.03):
        super().__init__(daemon=True)
        self.vendor = vendor
        self.interval = interval
        self.stop_event = threading.Event()
        self.samples = []
        self.query_seconds = []
        self.errors = []
        self.lock = threading.Lock()

    def run(self):
        while not self.stop_event.is_set():
            t0 = now()
            try:
                sample = self.vendor.sample()
                query_time = now() - t0
                t_mid = t0 + query_time / 2
                with self.lock:
                    self.samples.append((t_mid, sample))
                    self.query_seconds.append(query_time)
            except Exception as error:
                with self.lock:
                    self.errors.append(f"{now():.3f}: {error}")
                return
            self.stop_event.wait(self.interval)

    def stop(self):
        self.stop_event.set()
        self.join(timeout=10)

    def data(self):
        with self.lock:
            return list(self.samples), list(self.query_seconds), list(self.errors)


class Timeline:
    def __init__(self):
        self.phases = []

    def begin(self, name):
        t = now()
        if self.phases and self.phases[-1]["end"] is None:
            self.phases[-1]["end"] = t
        self.phases.append({"name": name, "start": t, "end": None})
        return t

    def end(self):
        if self.phases and self.phases[-1]["end"] is None:
            self.phases[-1]["end"] = now()


def snapshot_daemon(daemon, prefixes, peers):
    rib = sort_rows(route_row(r) for r in daemon.cli("rib"))
    explanations = {}
    for prefix in sorted(prefixes):
        explanations[prefix] = normalize_value(
            daemon.cli("rib", "--prefix", prefix, "--explain"))
    exports = {}
    for peer in sorted(peers):
        exports[peer] = sort_rows(route_row(r) for r in daemon.cli("rib", "advertised", peer))
    metrics = parse_metrics(daemon.cli("metrics", json_output=False))
    neighbors = daemon.neighbors()
    return {
        "rib": rib,
        "explanations": explanations,
        "exports": exports,
        "metrics": {f"{k[0]}{k[1]}": v for k, v in sorted(metrics.items())},
        "neighbors": {
            ip: {
                key: row.get(key) for key in
                ("state", "prefixes_received", "prefixes_sent", "flap_count",
                 "route_reflector_client", "last_error")
            }
            for ip, row in sorted(neighbors.items())
        },
    }


def compare_snapshots(a, b, topology, vendor_ips):
    kind, same_cluster, session = TOPOLOGIES[topology]
    result = {}

    def by_prefix(rows):
        out = {}
        if not isinstance(rows, list):
            return out
        for row in rows:
            out.setdefault(row.get("prefix", "?"), []).append(row)
        return out

    rib_a, rib_b = by_prefix(a["rib"]), by_prefix(b["rib"])
    rib_diffs = []
    for prefix in sorted(set(rib_a) | set(rib_b)):
        if canonical(rib_a.get(prefix)) != canonical(rib_b.get(prefix)):
            rib_diffs.append({
                "prefix": prefix,
                "rs1": rib_a.get(prefix),
                "rs2": rib_b.get(prefix),
            })
    result["route_set_equal"] = set(rib_a) == set(rib_b)
    result["route_differences"] = rib_diffs

    exp_diffs = []
    for prefix in sorted(set(a["explanations"]) | set(b["explanations"])):
        ea, eb = a["explanations"].get(prefix), b["explanations"].get(prefix)
        if canonical(ea) != canonical(eb):
            exp_diffs.append({"prefix": prefix, "rs1": ea, "rs2": eb})
    result["explanation_differences"] = exp_diffs

    export_diffs = {}
    for peer in sorted(set(a["exports"]) | set(b["exports"])):
        ea, eb = a["exports"].get(peer), b["exports"].get(peer)
        if canonical(ea) != canonical(eb):
            pa, pb = by_prefix(ea), by_prefix(eb)
            rows = []
            for prefix in sorted(set(pa) | set(pb)):
                if canonical(pa.get(prefix)) != canonical(pb.get(prefix)):
                    rows.append({"prefix": prefix, "rs1": pa.get(prefix), "rs2": pb.get(prefix)})
            export_diffs[peer] = rows
    result["export_differences"] = export_diffs

    def normalize_metric_key(key):
        if session and kind == "rr":
            for ip in SERVER_IPS.values():
                key = key.replace(f'"{ip}"', '"<twin>"')
        return key

    normalized_a = {normalize_metric_key(k): v for k, v in a["metrics"].items()}
    normalized_b = {normalize_metric_key(k): v for k, v in b["metrics"].items()}
    keys = sorted(set(normalized_a) | set(normalized_b))
    if not keys:
        raise RuntimeError("stable metric comparison is empty")
    for ip in vendor_ips:
        for snapshot in (a, b):
            if not snapshot["exports"][ip]:
                raise RuntimeError(f"no exports to {ip}")
    result["exports_checked"] = {
        peer: len(rows) for peer, rows in sorted(a["exports"].items())
    }
    result["explanations_checked"] = len(a["explanations"])
    metric_rows = []
    for key in keys:
        va, vb = normalized_a.get(key), normalized_b.get(key)
        if va == vb:
            continue
        name = key.split("{", 1)[0]
        metric_rows.append({"metric": name, "labels": key[len(name):],
                            "rs1": va, "rs2": vb})
    result["metrics_compared"] = len(keys)
    result["metrics_equal"] = not metric_rows
    result["metrics_differences"] = metric_rows
    return result


def vendor_rest_summary(lab, samples):
    summary = {}
    for vendor in lab.vendors:
        sample = samples[vendor.key]
        foreign = sorted(lab.foreign(vendor))
        bucket = {"none": 0, "one": 0, "two": 0, "stale": []}
        for prefix in foreign:
            paths = sample.get(prefix, {})
            count = len([slot for slot in paths if slot in ("rs1", "rs2")])
            bucket[{0: "none", 1: "one", 2: "two"}.get(count, "two")] += 1
            if any(bool(v) for v in paths.values()):
                bucket["stale"].append(prefix)
        summary[vendor.key] = bucket
    return summary


def analyze_run(samples_by_vendor, prefixes_by_vendor, phases, errors_by_vendor,
                query_times_by_vendor):
    run_start = phases[0]["start"]
    run_end = phases[-1]["end"]
    phase_windows = [{
        "name": phase["name"],
        "start": phase["start"] - run_start,
        "end": phase["end"] - run_start,
        "duration": phase["end"] - phase["start"],
    } for phase in phases]
    out = {"phases": phase_windows, "neighbors": {}}

    for key, prefixes in prefixes_by_vendor.items():
        samples = samples_by_vendor[key]
        if not any(run_start <= t <= run_end for t, _ in samples):
            raise RuntimeError(f"no samples for {key} during maintenance")
        # sample state maps
        states = []
        interval_seconds = []
        for idx, (t, sample) in enumerate(samples):
            counts = {}
            stale = {}
            for prefix in prefixes:
                paths = sample.get(prefix, {})
                active = [slot for slot in paths if slot in ("rs1", "rs2")]
                counts[prefix] = len(active)
                stale[prefix] = any(bool(paths[slot]) for slot in active)
            states.append((t, counts, stale))
            if idx:
                interval_seconds.append(t - samples[idx - 1][0])
        if states:
            if states[0][0] > run_start:
                states.insert(0, (run_start, states[0][1], states[0][2]))
            if states[-1][0] < run_end:
                states.append((run_end, states[-1][1], states[-1][2]))

        per_route = {p: {"none": 0.0, "one": 0.0, "two": 0.0} for p in prefixes}
        phase_totals = {p["name"]: {"none": 0.0, "one": 0.0, "two": 0.0} for p in phase_windows}
        phase_routes = {p["name"]: {"none": set(), "one": set(), "two": set()} for p in phase_windows}
        phase_transitions = {p["name"]: {} for p in phase_windows}
        stale_prefixes = set()
        stale_sample_count = 0
        max_zero = {p: 0.0 for p in prefixes}
        running_zero = {p: 0.0 for p in prefixes}
        transitions = 0

        def phase_at(t):
            for phase in phase_windows:
                if phase["start"] <= t - run_start < phase["end"]:
                    return phase["name"]
            return None

        in_window = [(t, counts, stale) for t, counts, stale in states
                     if run_start <= t <= run_end]
        if in_window:
            if any(stale[p] for p in prefixes for _, _, stale in in_window):
                stale_sample_count = sum(1 for _, _, stale in in_window
                                         if any(stale[p] for p in prefixes))
                for p in prefixes:
                    if any(stale[p] for _, _, stale in in_window):
                        stale_prefixes.add(p)

            for i in range(len(states) - 1):
                t0, counts0, _ = states[i]
                t1, counts1, _ = states[i + 1]
                if t1 <= run_start or t0 >= run_end:
                    continue
                # transitions reported at the sample that first shows the new state
                for prefix in prefixes:
                    if counts0[prefix] != counts1[prefix]:
                        transitions += 1
                        phase = phase_at(t1)
                        if phase:
                            key_trans = f"{counts0[prefix]}->{counts1[prefix]}"
                            phase_transitions[phase][key_trans] = \
                                phase_transitions[phase].get(key_trans, 0) + 1
                for phase in phase_windows:
                    a = max(t0, run_start + phase["start"])
                    b = min(t1, run_start + phase["end"])
                    if b <= a:
                        continue
                    dur = b - a
                    for prefix in prefixes:
                        state = counts0[prefix]
                        label = {0: "none", 1: "one", 2: "two"}.get(state, "two")
                        per_route[prefix][label] += dur
                        phase_totals[phase["name"]][label] += dur
                        phase_routes[phase["name"]][label].add(prefix)
                for prefix in prefixes:
                    if counts0[prefix] == 0:
                        running_zero[prefix] += max(0.0, min(t1, run_end) - max(t0, run_start))
                        max_zero[prefix] = max(max_zero[prefix], running_zero[prefix])
                    else:
                        running_zero[prefix] = 0.0

        totals = {"none": sum(v["none"] for v in per_route.values()),
                  "one": sum(v["one"] for v in per_route.values()),
                  "two": sum(v["two"] for v in per_route.values())}
        worst_route = max(prefixes, key=lambda p: max_zero[p]) if prefixes else None
        phase_summary = {}
        for phase in phase_windows:
            name = phase["name"]
            totals_phase = phase_totals[name]
            count = len(prefixes) or 1
            phase_summary[name] = {
                "route_seconds": totals_phase,
                "average_route_seconds": {k: v / count for k, v in totals_phase.items()},
                "routes_with_state": {k: len(phase_routes[name][k]) for k in ("none", "one", "two")},
                "transitions": phase_transitions[name],
            }
        intervals_median = statistics.median(interval_seconds) if interval_seconds else 0.0
        queries = query_times_by_vendor.get(key, [])
        out["neighbors"][key] = {
            "routes_measured": len(prefixes),
            "duration_seconds": run_end - run_start,
            "total_route_seconds": totals,
            "average_route_seconds": {
                k: v / (len(prefixes) or 1) for k, v in totals.items()
            },
            "max_zero_interval": max_zero.get(worst_route, 0.0) if worst_route else 0.0,
            "route_with_max_zero": worst_route if max_zero.get(worst_route, 0.0) > 0 else None,
            "routes_any_zero": sorted(p for p, v in max_zero.items() if v > 0),
            "stale_prefixes": sorted(stale_prefixes),
            "stale_sample_count": stale_sample_count,
            "sample_count": len(states),
            "sample_interval_seconds": {
                "min": min(interval_seconds) if interval_seconds else 0.0,
                "median": intervals_median,
                "max": max(interval_seconds) if interval_seconds else 0.0,
            },
            "query_seconds": {
                "median": statistics.median(queries) if queries else 0.0,
                "max": max(queries) if queries else 0.0,
            },
            "transitions_total": transitions,
            "errors": errors_by_vendor.get(key, []),
            "per_route_seconds": per_route,
            "phases": phase_summary,
        }
    return out


def run_maintenance(lab, samplers, mode):
    timeline = Timeline()
    daemon = lab.daemons["rs1"]
    events = {}
    timeline.begin("pre")
    time.sleep(1.0)

    if mode == "drain_restart":
        if lab.kind == "rs":
            events["preferred_before"] = {
                v.key: v.preferred() for v in lab.vendors
            }
            timeline.begin("drain")
            events["drain_started"] = timeline.phases[-1]["start"]
            events["gshut_output"] = daemon.cli(
                "gshut", "--all", "--yes", json_output=False)
            time.sleep(1.5)
            events["preferred_after"] = {
                v.key: v.preferred() for v in lab.vendors
            }
            events["prepare_output"] = daemon.cli("prepare-restart", json_output=False)
        else:
            timeline.begin("prepare")
            events["prepare_output"] = daemon.cli("prepare-restart", json_output=False)
            time.sleep(0.8)
        timeline.begin("down")
        events["stop_issued"] = timeline.phases[-1]["start"]
        daemon.stop(signal="TERM", prepare=False)
        events["stop_exited"] = now()
        time.sleep(1.5)
        timeline.begin("restart_wait")
        events["restart_issued"] = timeline.phases[-1]["start"]
    else:
        timeline.begin("crash")
        events["kill_issued"] = timeline.phases[-1]["start"]
        daemon.stop(signal="KILL", prepare=False)
        events["kill_exited"] = now()
        time.sleep(1.5)
        timeline.begin("restart_wait")
        events["restart_issued"] = timeline.phases[-1]["start"]

    daemon.launch()
    events["daemon_ready"] = now()
    daemon.wait_established(lab.daemon_peers["rs1"])
    events["sessions_established"] = now()
    lab.wait_converged()
    events["converged"] = now()
    timeline.begin("settle")
    time.sleep(1.5)
    timeline.end()
    samples, queries, errors = {}, {}, {}
    for key, sampler in samplers.items():
        samples[key], queries[key], errors[key] = sampler.data()
    out = analyze_run(samples, {v.key: sorted(lab.foreign(v)) for v in lab.vendors},
                      timeline.phases, errors, queries)
    base = timeline.phases[0]["start"]
    out["events"] = {
        key: (value - base if isinstance(value, float) else value)
        for key, value in events.items()
        if key not in ("preferred_before", "preferred_after")
    }
    if "preferred_before" in events:
        pref = {}
        for vendor in lab.vendors:
            before = events["preferred_before"].get(vendor.key, {})
            after = events["preferred_after"].get(vendor.key, {})
            foreign = set(lab.foreign(vendor))
            before = {p: s for p, s in before.items() if p in foreign}
            after = {p: s for p, s in after.items() if p in foreign}
            if before.keys() != foreign or after.keys() != foreign:
                raise RuntimeError(f"incomplete best-path observation for {vendor.key}")
            changed = sorted(p for p in foreign if before[p] != after[p])
            pref[vendor.key] = {
                "before_counts": {s: sum(1 for v in before.values() if v == s)
                                  for s in ("rs1", "rs2")},
                "after_counts": {s: sum(1 for v in after.values() if v == s)
                                 for s in ("rs1", "rs2")},
                "changed_prefixes": len(changed),
                "changes": {p: [before.get(p), after.get(p)] for p in changed},
            }
        out["member_preference_on_drain"] = pref
    return out


def run_topology(topology, binaries, out_dir):
    logs_dir = out_dir / "logs"
    with ExitStack() as stack:
        lab = PairLab(stack, topology, binaries, logs_dir)
        samplers = {}
        try:
            lab.start()
            samplers = {vendor.key: Sampler(vendor) for vendor in lab.vendors}
            for sampler in samplers.values():
                sampler.start()
            # Let the sampler cover the settled state before comparison.
            time.sleep(0.8)

            rest_rs1 = snapshot_daemon(lab.daemons["rs1"], EXPECTED,
                                       {v.ip for v in lab.vendors})
            rest_rs2 = snapshot_daemon(lab.daemons["rs2"], EXPECTED,
                                       {v.ip for v in lab.vendors})
            rest_samples = {vendor.key: vendor.sample() for vendor in lab.vendors}
            vendors_rest = vendor_rest_summary(lab, rest_samples)
            comparison = compare_snapshots(rest_rs1, rest_rs2, topology,
                                           {v.ip for v in lab.vendors})
            (out_dir / f"{topology}-rest-rs1.json").write_text(
                json.dumps(rest_rs1, indent=2, sort_keys=True))
            (out_dir / f"{topology}-rest-rs2.json").write_text(
                json.dumps(rest_rs2, indent=2, sort_keys=True))

            runs = {}
            # A prepared start leaves its GR marker valid for another start.
            # Kill first so the crash leg cannot inherit a planned restart.
            for mode in ("crash_restart", "drain_restart"):
                runs[mode] = run_maintenance(lab, samplers, mode)
            for key, sampler in samplers.items():
                errors = sampler.data()[2]
                if errors:
                    raise RuntimeError(f"{key} sampler failed: {errors[0]}")
            lab.save_logs(topology)
        except Exception:
            lab.save_logs(topology + "-failed")
            raise
        finally:
            for sampler in samplers.values():
                sampler.stop()
    return {
        "topology": topology,
        "kind": lab.kind,
        "same_cluster": lab.same_cluster,
        "session": lab.session,
        "subnet": "10.231.141.0/24",
        "server_ips": SERVER_IPS,
        "vendors": {v.key: {"ip": v.ip, "asn": v.asn,
                            "prefixes": sorted(v.routes)} for v in lab.vendors},
        "expected_prefixes": len(EXPECTED),
        "at_rest": {
            "comparison": comparison,
            "vendors": vendors_rest,
            "rs1_summary": {
                "routes": len(rest_rs1["rib"]),
                "neighbors": rest_rs1["neighbors"],
            },
            "rs2_summary": {
                "routes": len(rest_rs2["rib"]),
                "neighbors": rest_rs2["neighbors"],
            },
        },
        "maintenance": runs,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--topologies", nargs="+", default=list(TOPOLOGIES),
                        choices=list(TOPOLOGIES))
    parser.add_argument("--out")
    parser.add_argument("--bin-dir", default=str(Path(os.environ.get("BIN_DIR", ROOT / "target/debug"))))
    args = parser.parse_args()

    binaries = Path(args.bin_dir).resolve()
    for name in ("rustbgpd", "rbgp"):
        if not (binaries / name).is_file():
            parser.error(f"missing binary: {binaries / name}")

    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, mode=0o700)
    else:
        out_dir = Path(tempfile.mkdtemp(prefix="pair-unicast-"))
    (out_dir / "logs").mkdir(mode=0o700)

    os.umask(0o077)
    results = []
    errors = []
    for topology in args.topologies:
        print(f"== {topology} ==", flush=True)
        try:
            result = run_topology(topology, binaries, out_dir)
        except Exception as error:
            traceback.print_exc()
            result = {"topology": topology, "error": f"{type(error).__name__}: {error}"}
            errors.append(result)
        results.append(result)
        (out_dir / "results.json").write_text(json.dumps(results, indent=2, sort_keys=True))
        print(json.dumps({"topology": topology,
                          "error": result.get("error"),
                          "metrics_equal": result.get("at_rest", {}).get("comparison", {})
                          .get("metrics_equal")}, separators=(",", ":")), flush=True)

    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
