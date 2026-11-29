#!/usr/bin/env python3
"""Compare four reduced, instrumented wire controls, in IPv4 on/off, IPv6 on/off order."""

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

from check_pacing_window import (
    PHASES,
    REGISTER,
    SETTLE,
    check_train,
    counter_delta,
    epoch_us,
    integer,
    ipv6_probe_receipt,
    require,
)

PREFIXES = {"ipv4": "198.18.0.0/24", "ipv6": "2001:db8:fffe::1/128"}
SCAN = ("repairs", "rewinds", "marker_repairs", "marker_rewinds")
WORK = "clean policy transition prestaged payload reconciled"


def one(records, label):
    require(len(records) == 1, f"expected exactly one {label}")
    return records[0]


def snapshot_delta(snapshots, start, end):
    stamps = [t for t, _ in snapshots]
    require(stamps == sorted(stamps), "registration sample timestamps regressed")
    for (_, a), (_, b) in zip(snapshots, snapshots[1:]):
        require(all(b[k] >= a[k] for k in SCAN), "registration counter regressed")
    cuts = []
    for t in (start, end):
        pre, post = bisect_left(stamps, t) - 1, bisect_right(stamps, t)
        require(
            pre >= 0 and post < len(stamps),
            "missing registration snapshot outside lifetime boundary",
        )
        a, b = snapshots[pre][1], snapshots[post][1]
        require(a == b, "registration counter changed across lifetime boundary")
        cuts.append(a)
    return {key: cuts[1][key] - cuts[0][key] for key in SCAN}


def positive_reload_work(ownership, work, start, end):
    # These bare controls may use a build without the formal retirement overlay.
    # Two serialized, bracketed native SIGHUPs give independent work observations.
    owner = [r for r in ownership if start <= r[1] <= end]
    require(
        [k for k, _, _ in owner] == [REGISTER, SETTLE, REGISTER, SETTLE],
        "missing, overlapping or duplicate native SIGHUPs",
    )
    result = {}
    require(owner[0][2] != owner[2][2], "reused SIGHUP operation ID")
    for i, name in enumerate(("reload_b", "reload_a")):
        (_, left, op), (_, right, same) = owner[2 * i : 2 * i + 2]
        require(op == same and left < right, "ambiguous native SIGHUP bracket")
        result[name] = one(
            [r for t, r in work if left <= t <= right], f"{name} native clean-export work record"
        )
    return result


FIXED_INPUTS = {
    "N_PEERS",
    "TOTAL_PREFIXES",
    "PORT",
    "RELOADS",
    "CONTROL_SECS",
    "CHANGED_PEERS",
    "FLAPSTORM",
    "BIRD_THREADS",
    "PROBE_PREFIXES",
}
TRAIN = "RELOADSTALL_UPDATE_WAIT"
FAMILY = "RELOADSTALL_PACING_IPV6_PROBE"


def fixture_inputs(cell, provenance, shape, afi, ticking):
    """Compare matrix inputs or the actual reduced launcher arguments and workload environment."""
    if provenance is not None:
        inputs = dict(provenance["workload"]["inputs"])
        require(
            FIXED_INPUTS <= inputs.keys() and all(isinstance(v, str) for v in inputs.values()),
            "incomplete matrix workload inputs",
        )
        generator = provenance["sources"]["generator"]["bench/scale/reloadstall/gen-scenario.py"]
        generated = {k: v for k, v in inputs.items() if k.startswith(("GEN_", "RELOADSTALL_"))}
    else:
        launch = json.loads((cell / "probe-fixture.json").read_text())
        generator = launch["generator_sha256"]
        gen, driver = launch["generator_argv"], launch["driver_argv"]
        require(
            isinstance(gen, list)
            and isinstance(driver, list)
            and len(gen) in (3, 4)
            and len(driver) in (9, 10)
            and all(isinstance(v, str) and v for v in [*gen, *driver]),
            "missing generator/driver argv",
        )
        require(
            gen[0] == driver[0]
            and gen[2] == driver[2]
            and gen[3:] == driver[9:]
            and driver[3].isdigit()
            and int(driver[3]) > 0
            and [Path(p) for p in driver[4:7]]
            == [Path(gen[1]) / name for name in ("member.rpol", "gen-a.rpol", "gen-b.rpol")],
            "generator and driver fixture arguments differ",
        )
        generated, driven = launch["generator_env"], launch["driver_env"]
        for env in (generated, driven):
            require(
                isinstance(env, dict)
                and all(
                    k.startswith(("GEN_", "RELOADSTALL_")) and isinstance(v, str)
                    for k, v in env.items()
                ),
                "invalid captured workload environment",
            )
        inputs = dict(
            N_PEERS=gen[0],
            TOTAL_PREFIXES=driver[1],
            PORT=gen[2],
            RELOADS=driver[7],
            CONTROL_SECS=driver[8],
            CHANGED_PEERS=gen[3] if len(gen) == 4 else "",
            FLAPSTORM="",
            BIRD_THREADS="",
            PROBE_PREFIXES="",
            **driven,
        )
    require(
        isinstance(generator, str) and re.fullmatch("[0-9a-f]{64}", generator),
        "missing generator identity",
    )
    require(
        inputs["N_PEERS"] == str(shape["peers"])
        and inputs["TOTAL_PREFIXES"] == str(shape["prefixes"])
        and inputs[TRAIN] == str(int(ticking))
        and inputs["RELOADSTALL_PACING_WINDOWS"] == "1"
        and generated["GEN_UPDATE_WAIT"] == "1"
        and all(env.get(FAMILY, "0") == str(int(afi == "ipv6")) for env in (inputs, generated)),
        "fixture inputs disagree with configured family, train, or wire shape",
    )
    return {
        "generator_sha256": generator,
        "generator_inputs": {k: v for k, v in generated.items() if k not in (TRAIN, FAMILY)},
        "workload_inputs": {k: v for k, v in inputs.items() if k not in (TRAIN, FAMILY)},
    }


def control_leg(cell, afi, ticking):
    identity = json.loads((cell / "probe-control.json").read_text())
    for key in ("daemon_sha256", "observer_sha256", "overlay_sha256"):
        require(
            isinstance(identity.get(key), str) and re.fullmatch("[0-9a-f]{64}", identity[key]),
            f"invalid {key}",
        )
    require(
        identity["overlay_sha256"]
        == hashlib.sha256(Path(__file__).with_name("probe-path.patch").read_bytes()).hexdigest(),
        "different observer overlay",
    )
    provenance = None
    if (cell / "provenance.json").exists():
        provenance = json.loads((cell / "provenance.json").read_text())
        require(
            provenance["workload"]["sha256"] == identity["daemon_sha256"]
            and provenance["sources"]["reloadstall"]["sha256"] == identity["observer_sha256"],
            "binary identity differs from matrix provenance",
        )
    rows = defaultdict(list)
    labels = {
        "pacing_shape",
        "pacing_pair",
        "pacing_window",
        "pacing_lifetime",
        "pacing_sample",
        "pacing_ipv6_probe",
        "update_wait_summary",
        "pacing_reload",
    }
    with (cell / "reloadstall.log").open() as handle:
        for line in handle:
            label, _, raw = line.partition(" ")
            if label in labels:
                rows[label].append(json.loads(raw))
    shape = one(rows["pacing_shape"], "shape")
    peers, total = integer(shape, "peers", 4), integer(shape, "prefixes", 1)
    require(peers < 700 and total < 400400, "path overlay is for reduced controls")
    pair = one(rows["pacing_pair"], "pair")
    require(
        pair["train_enabled"] is ticking
        and integer(pair, "source") == peers
        and integer(pair, "witness") == peers + 1
        and integer(pair, "established") == integer(pair, "eor") == 2,
        "wrong source/witness pair",
    )
    life = one(rows["pacing_lifetime"], "measured lifetime")
    start, end = integer(life, "start_unix_us", 1), integer(life, "end_unix_us", 1)
    require(start < end, "reversed lifetime")
    samples = rows["pacing_sample"]
    require(
        len(rows["update_wait_summary"]) == int(ticking) and bool(samples) == ticking,
        "wrong marker arm",
    )
    if ticking:
        check_train(samples, rows["update_wait_summary"][0], peers)
    if afi == "ipv6":
        ipv6_probe_receipt(rows["pacing_ipv6_probe"], ticking, peers, rows["update_wait_summary"])
    else:
        require(not rows["pacing_ipv6_probe"], "IPv6 configured in IPv4 reference")
    inventory = []
    fleet_work = {}
    require([w["phase"] for w in rows["pacing_window"]] == list(PHASES), "wrong window roster")
    for w in rows["pacing_window"]:
        require(
            w["exact"] is True and integer(w, "expected_rows") == integer(w, "wire_rows"),
            "wrong fleet inventory",
        )
        fleet_work[w["phase"]] = {
            "departure_input_pages": integer(w, "departure_input_pages"),
            **{
                key: {label: n for label, n in counter_delta(w, key).items() if n}
                for key in ("fallbacks", "transitions")
            },
        }
        inventory.append(
            [
                integer(w, k)
                for k in ("source_first", "source_count", "source_rows", "receivers", "wire_rows")
            ]
        )
    reloads = rows["pacing_reload"]
    require(
        [r["phase"] for r in reloads] == ["reload_b", "reload_a"]
        and all(
            integer(r, "completed") == 1
            and integer(r, "refresh_replies") == integer(r, "rib_eor_turns") == peers
            and integer(r, "refresh_nlri") == total
            for r in reloads
        ),
        "incomplete native reloads",
    )
    peer = f"127.1.{peers // 200}.{peers % 200 + 1}"
    expected = {s["seq"] for s in samples}
    if afi == "ipv6":
        expected.add(0)
    traces, snapshots, ownership, work = defaultdict(dict), [], [], []
    with (cell / "daemon.log").open() as handle:
        for line in handle:
            if not any(word in line for word in ("pacing_control", WORK, REGISTER, SETTLE)):
                continue
            record = json.loads(line)
            fields = record["fields"]
            msg, target = fields.get("message"), record.get("target")
            if target == "pacing_control":
                if msg == "registration counters":
                    counts = {k: integer(fields, k) for k in SCAN}
                    require(
                        counts["repairs"] >= counts["marker_repairs"]
                        and counts["rewinds"] >= counts["marker_rewinds"],
                        "marker increments exceed registration totals",
                    )
                    snapshots.append((epoch_us(record), counts))
                    continue
                require(
                    msg
                    in (
                        "marker credit",
                        "marker dispatched",
                        "marker overtook",
                        "marker distributed",
                    ),
                    "unknown marker trace stage",
                )
                seq = integer(fields, "seq")
                require(
                    fields["prefix"] == PREFIXES[afi]
                    and fields["peer"] == peer
                    and seq in expected,
                    "marker trace belongs to another peer, sequence, or AFI",
                )
                require(msg not in traces[seq], f"duplicate {msg} at sequence {seq}")
                stamp = epoch_us(record)
                require(start <= stamp <= end, "marker trace outside measured lifetime")
                traces[seq][msg] = (stamp, fields)
            elif msg in (REGISTER, SETTLE) and fields.get("kind") == "sighup":
                ownership.append((msg, epoch_us(record), integer(fields, "operation_id", 1)))
            elif msg == WORK and target == "rustbgpd_rib::clean_export_probe":
                require(
                    fields["path"] in ("unchanged", "patch", "resize")
                    and type(fields["proof_retained"]) is bool,
                    "invalid clean-export work event",
                )
                work.append(
                    (
                        epoch_us(record),
                        dict(
                            {
                                k: integer(fields, k)
                                for k in ("dirty_keys", "touched_rows", "changed_rows")
                            },
                            path=fields["path"],
                            proof_retained=fields["proof_retained"],
                        ),
                    )
                )
    require(set(traces) == expected, "incomplete marker sequence coverage")
    choices = Counter()
    seams = Counter()
    last = {}
    for seq, stages in sorted(traces.items()):
        require(
            {"marker credit", "marker dispatched", "marker distributed"} <= stages.keys(),
            f"incomplete credit/dispatch/distribution at sequence {seq}",
        )
        stage_order = (
            "marker credit",
            "marker overtook",
            "marker dispatched",
            "marker distributed",
        )
        stamps = [stages[k][0] for k in stage_order if k in stages]
        require(stamps == sorted(stamps), f"marker stages out of order at sequence {seq}")
        for k, (stamp, _) in stages.items():
            require(stamp >= last.get(k, 0), f"marker sequence order regressed at {k}")
            last[k] = stamp
        credit, dispatch, output = (
            stages[k][1] for k in ("marker credit", "marker dispatched", "marker distributed")
        )
        charged, fleet = integer(credit, "charged"), integer(credit, "fleet_rows")
        require(
            credit["fleet_enabled"] is True and charged == 1,
            "single-row control lacks active ingest budgets",
        )
        require(
            all(type(dispatch[k]) is bool for k in ("small", "eligible", "joined"))
            and type(output["passed_head"]) is bool,
            "invalid marker classifier",
        )
        size = "single" if integer(output, "messages", 1) == 1 else "coalesced"
        require(
            not dispatch["joined"] or size == "coalesced",
            "joined marker in a single-message window",
        )
        if "marker overtook" in stages:
            seam = stages["marker overtook"][1]["seam"]
            require(
                seam in ("receive", "drain", "departure")
                and dispatch["small"]
                and output["passed_head"],
                "overtake lacks matching small-unicast dispatch and window",
            )
            if seq:
                seams[seam] += 1
        if seq:  # The IPv6 seed verifies establishment, outside the active-train comparison.
            branch = (
                charged,
                fleet,
                dispatch["small"],
                dispatch["eligible"],
                dispatch["joined"],
                size,
                output["passed_head"],
            )
            choices[branch] += 1
    result = dict(
        shape=shape,
        inventory=inventory,
        fleet_work=fleet_work,
        identity={k: identity[k] for k in ("daemon_sha256", "observer_sha256", "overlay_sha256")},
        sequences=len(expected),
        choices=[
            dict(
                session_rows=k[0],
                fleet_rows=k[1],
                small=k[2],
                window_eligible=k[3],
                joined=k[4],
                window=k[5],
                passed_head=k[6],
                count=v,
            )
            for k, v in sorted(choices.items())
        ],
        overtakes=dict(seams),
    )
    try:
        result["fixture"] = fixture_inputs(cell, provenance, shape, afi, ticking)
    except (OSError, KeyError, TypeError, ValueError) as error:
        result["fixture_error"] = str(error)
    try:
        result["registration"] = snapshot_delta(snapshots, start, end)
    except ValueError as error:
        result["registration_error"] = str(error)
    try:
        result["reloads"] = positive_reload_work(ownership, work, start, end)
    except ValueError as error:
        result["reload_error"] = str(error)
    return result


def compare(ipv4_on, ipv4_off, ipv6_on, ipv6_off):
    result = {"path_comparison": "unverified", "primary_qualification": False, "legs": {}}
    try:
        for cell, afi, ticking in (
            (ipv4_on, "ipv4", True),
            (ipv4_off, "ipv4", False),
            (ipv6_on, "ipv6", True),
            (ipv6_off, "ipv6", False),
        ):
            label = afi + ("_on" if ticking else "_off")
            try:
                result["legs"][label] = control_leg(cell, afi, ticking)
            except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
                result["legs"][label] = {"error": str(error)}
        missing = [
            f"{label}: {leg['error']}" for label, leg in result["legs"].items() if "error" in leg
        ]
        require(not missing, "; ".join(missing))
        ipv4 = result["legs"]["ipv4_on"]
        ipv6 = result["legs"]["ipv6_on"]
        for key in ("shape", "inventory", "identity"):
            require(
                all(leg[key] == ipv4[key] for leg in result["legs"].values()),
                f"four-control {key} mismatch",
            )

        # Independently timed runs compare exercised branches, not how many ticks happened.
        def branches(leg):
            return [{k: v for k, v in path.items() if k != "count"} for path in leg["choices"]]

        result["fleet_work_matches_silent"] = {
            afi: result["legs"][afi + "_on"]["fleet_work"]
            == result["legs"][afi + "_off"]["fleet_work"]
            for afi in ("ipv4", "ipv6")
        }
        divergent = branches(ipv4) != branches(ipv6) or not all(
            result["fleet_work_matches_silent"].values()
        )
        for afi in ("ipv4", "ipv6"):
            active, silent = (result["legs"][afi + arm] for arm in ("_on", "_off"))
            if "registration" in active and "registration" in silent:
                divergent |= active["registration"] != silent["registration"] or any(
                    leg["registration"][k]
                    for leg in (active, silent)
                    for k in ("marker_repairs", "marker_rewinds")
                )
            if "reloads" in active and "reloads" in silent:
                divergent |= active["reloads"] != silent["reloads"] or any(
                    w["path"] != "unchanged"
                    or any(w[k] for k in ("dirty_keys", "touched_rows", "changed_rows"))
                    for leg in (active, silent)
                    for w in leg["reloads"].values()
                )
        errors = [
            f"{label}: {leg['fixture_error']}"
            for label, leg in result["legs"].items()
            if "fixture_error" in leg
        ]
        require(not errors, "; ".join(errors))
        require(
            all(leg["fixture"] == ipv4["fixture"] for leg in result["legs"].values()),
            "four-control fixture mismatch",
        )
        if divergent:
            result["path_comparison"] = "divergent"
        else:
            missing = [
                f"{label}: {leg[key]}"
                for label, leg in result["legs"].items()
                for key in ("registration_error", "reload_error")
                if key in leg
            ]
            require(not missing, "; ".join(missing))
            require(
                ipv4["overtakes"] and ipv6["overtakes"],
                "no positive ordinary marker overtake on both enabled families",
            )
            result["path_comparison"] = (
                "matched" if ipv4["overtakes"].keys() == ipv6["overtakes"].keys() else "divergent"
            )
    except (OSError, KeyError, TypeError, ValueError) as error:
        result["reason"] = str(error)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ipv4_on", "ipv4_off", "ipv6_on", "ipv6_off"):
        parser.add_argument(name, type=Path)
    data = compare(**vars(parser.parse_args()))
    print(json.dumps(data, indent=2))
    raise SystemExit({"matched": 0, "divergent": 1, "unverified": 2}[data["path_comparison"]])
