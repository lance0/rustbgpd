#!/usr/bin/env python3
"""Random route histories over a route-server pair, checked against a clean pair.

Each seed starts a fresh real pair on private loopback addresses. Every member
connects to both daemons and replays the seed's history to both. A second,
fresh clean pair receives only the final Adj-RIB-In of every member. Both pairs
must agree in received routes, chosen best paths and wire-level exports to
every member; both are also checked against the model in history_model.py.

Run from the repository root, for example:
    python3 tests/interop/redundant-pair/histories.py --count 300 \
        --binaries target/debug --out pair-histories
"""

import argparse
import concurrent.futures
import json
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from history_lab import (  # noqa: E402
    DAEMONS,
    Daemon,
    Session,
    canonical_attrs,
    diff_maps,
    send_routes,
    wire,
)
from history_model import (  # noqa: E402
    PEER_ORDER,
    expected,
    expected_best,
    expected_received,
    final_state,
    generate,
)

DIFF_LIMIT = 12


def replay(session, routes):
    send_routes(session, routes)
    session.send(wire.eor("v4"))


def refresh_callback(routes):
    def on_refresh(target, sock):
        del sock
        replay(target, routes)
    return on_refresh


def apply_event(daemons, sessions, peer, event, active, logs):
    kind = event[0]
    if kind == "update":
        _, _, announce, withdraw, attrs = event
        frame = wire.update(
            "v4", [(prefix, 0) for prefix in announce],
            [(prefix, 0) for prefix in withdraw],
            attrs if announce else {},
        )
        for daemon in daemons:
            sessions[daemon.name][peer].send(frame)
        for prefix in withdraw:
            active[peer].pop(prefix, None)
        for prefix in announce:
            active[peer][prefix] = dict(attrs)
    elif kind == "down":
        for daemon in daemons:
            sessions[daemon.name][peer].close()
        # Let the daemon remove the session before a later reconnect replays it.
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            if all(not daemon.received(peer) for daemon in daemons):
                break
            time.sleep(0.005)
        else:
            logs.append({"event": event, "note": "routes still present after down"})
    elif kind == "up":
        for daemon in daemons:
            session = sessions[daemon.name][peer]
            session.connect(daemon, on_refresh=refresh_callback(active[peer]))
            replay(session, active[peer])
    elif kind == "refresh":
        frame = wire.refresh("v4", 0)
        for daemon in daemons:
            sessions[daemon.name][peer].send(frame)
    else:
        raise ValueError(f"unknown event {event!r}")


def connect_pair(daemons, active):
    sessions = {daemon.name: {} for daemon in daemons}
    for peer in PEER_ORDER:
        for daemon in daemons:
            session = Session(peer)
            session.connect(daemon, on_refresh=refresh_callback(active[peer]))
            sessions[daemon.name][peer] = session
    return sessions


def close_sessions(sessions):
    for peers in sessions.values():
        for session in peers.values():
            session.close()


def capture(daemons, pool):
    tasks = {}
    for daemon in daemons:
        for peer in PEER_ORDER:
            tasks[daemon.name, peer] = pool.submit(daemon.received, peer)
        tasks[daemon.name, "best"] = pool.submit(daemon.best)
    received = {
        daemon.name: {peer: tasks[daemon.name, peer].result()
                      for peer in PEER_ORDER}
        for daemon in daemons
    }
    best = {daemon.name: tasks[daemon.name, "best"].result()
            for daemon in daemons}
    return received, best


def capture_exports(daemons, sessions):
    return {
        daemon.name: {
            peer: sessions[daemon.name][peer].export_table()
            for peer in PEER_ORDER
        }
        for daemon in daemons
    }


def settle(daemons, sessions, expected_rec, expected_best, expected_exp,
           pool, timeout=0.75):
    deadline = time.monotonic() + timeout
    while True:
        received, best = capture(daemons, pool)
        received_ok = all(
            received[daemon.name] == expected_rec
            and best[daemon.name] == expected_best
            for daemon in daemons
        )
        if received_ok or time.monotonic() >= deadline:
            break
        time.sleep(0.005)
    deadline = time.monotonic() + 0.5
    while True:
        exports = capture_exports(daemons, sessions)
        exports_ok = all(
            exports[daemon.name] == expected_exp for daemon in daemons
        )
        if exports_ok or time.monotonic() >= deadline:
            break
        time.sleep(0.003)
    return received, best, exports, received_ok, exports_ok


def compare_seed(real_names, clean_names, tables, expected_tables):
    r1, r2 = real_names
    c1, c2 = clean_names
    counts = {}
    details = {}
    for kind, values in tables.items():
        counts[kind] = {}

        def add(label, left, right, kind=kind):
            diff = diff_maps(left, right, limit=DIFF_LIMIT)
            if diff:
                details[f"{kind}.{label}"] = diff
                counts[kind][label] = len(diff)

        add("real_pair", values[r1], values[r2])
        add("clean_pair", values[c1], values[c2])
        add("real1_clean1", values[r1], values[c1])
        add("real2_clean2", values[r2], values[c2])
        for name in (r1, r2, c1, c2):
            add(f"expected_{name}", values[name], expected_tables[kind])
    return counts, details


def write_failure(path, seed, events, active, tables, expected_tables,
                  logs, daemon_logs):
    path.write_text(json.dumps({
        "seed": seed,
        "events": events,
        "active": active,
        "tables": tables,
        "expected": expected_tables,
        "logs": logs,
        "daemon_logs": daemon_logs,
    }, indent=2, sort_keys=True))


def run_seed(seed, binaries, rbgp, workdir, pool):
    events = generate(seed)
    model = final_state(events)
    accepted, best, exports_model = expected(model)
    expected_rec = expected_received(accepted)
    expected_best_table = expected_best(best)
    expected_exp = {
        peer: {prefix: canonical_attrs(view)
               for prefix, view in routes.items()}
        for peer, routes in exports_model.items()
    }
    expected_tables = {
        "received": expected_rec,
        "best": expected_best_table,
        "exports": expected_exp,
    }
    started = time.monotonic()
    seed_dir = workdir / f"seed-{seed}"
    seed_dir.mkdir(mode=0o700)
    for parent in (seed_dir / "real", seed_dir / "clean"):
        parent.mkdir(mode=0o700)
    real = [Daemon(name, DAEMONS[name], seed_dir / "real", binaries, rbgp)
            for name in ("r1", "r2")]
    clean = [Daemon(name, DAEMONS[name], seed_dir / "clean", binaries, rbgp)
             for name in ("c1", "c2")]
    logs = []
    real_sessions = clean_sessions = None
    ok = False
    try:
        for daemon in (*real, *clean):
            daemon.start()
        active = {peer: {} for peer in PEER_ORDER}
        real_sessions = connect_pair(real, active)
        for event in events:
            apply_event(real, real_sessions, event[1], event, active, logs)
        if active != model:
            raise AssertionError("history model diverged from applied events")
        clean_sessions = connect_pair(clean, active)
        for peer in PEER_ORDER:
            for daemon in clean:
                replay(clean_sessions[daemon.name][peer], active[peer])
        real_rec, real_best, real_exp, real_rec_ok, real_exp_ok = settle(
            real, real_sessions, expected_rec, expected_best_table,
            expected_exp, pool,
        )
        clean_rec, clean_best, clean_exp, clean_rec_ok, clean_exp_ok = settle(
            clean, clean_sessions, expected_rec, expected_best_table,
            expected_exp, pool,
        )
        tables = {
            "received": {**real_rec, **clean_rec},
            "best": {**real_best, **clean_best},
            "exports": {**real_exp, **clean_exp},
        }
        counts, details = compare_seed(
            ("r1", "r2"), ("c1", "c2"), tables, expected_tables,
        )
        converged = {
            "real_received_best": real_rec_ok, "real_exports": real_exp_ok,
            "clean_received_best": clean_rec_ok, "clean_exports": clean_exp_ok,
        }
        daemon_logs = {daemon.name: daemon.logs() for daemon in (*real, *clean)}
        ok = True
        return {
            "seed": seed,
            "events": len(events),
            "active_routes": sum(len(routes) for routes in active.values()),
            "accepted_routes": sum(len(routes) for routes in accepted.values()),
            "best_prefixes": len(best),
            "export_rows": sum(len(routes) for routes in exports_model.values()),
            "converged": converged,
            "counts": counts,
            "details": details,
            "logs": logs,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            "_raw": (events, active, tables, expected_tables, logs, daemon_logs),
        }
    finally:
        if real_sessions:
            close_sessions(real_sessions)
        if clean_sessions:
            close_sessions(clean_sessions)
        for daemon in (*real, *clean):
            daemon.stop()
        if ok:
            shutil.rmtree(seed_dir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binaries",
                        default=str(HERE.parents[2] / "target" / "debug"))
    parser.add_argument("--seed", type=int, default=1000)
    parser.add_argument("--count", type=int, default=300)
    parser.add_argument("--out",
                        help="evidence directory (default: a fresh temp dir)")
    args = parser.parse_args()
    binaries = Path(args.binaries)
    rustbgpd = binaries / "rustbgpd"
    rbgp = binaries / "rbgp"
    if not rustbgpd.exists() or not rbgp.exists():
        parser.error(f"missing binaries: {rustbgpd} / {rbgp}")
    if args.count < 1:
        parser.error("--count must be positive")
    if args.out:
        out = Path(args.out)
        out.mkdir(mode=0o700, parents=True)
    else:
        out = Path(tempfile.mkdtemp(prefix="pair-histories-"))
    workdir = Path(tempfile.mkdtemp(prefix="pair-histories-work-"))
    os.chmod(workdir, 0o700)
    started = time.monotonic()
    summary = {
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "count": args.count,
        "rustbgpd": str(rustbgpd),
        "rbgp": str(rbgp),
        "seeds_with_differences": [],
        "category_counts": {},
        "totals": {"events": 0, "active_routes": 0, "accepted_routes": 0,
                   "best_prefixes": 0, "export_rows": 0},
    }
    jsonl = out / "histories.jsonl"
    failures = out / "failures"
    failures.mkdir(mode=0o700, exist_ok=True)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool, \
                jsonl.open("w") as stream:
            for offset in range(args.count):
                seed = args.seed + offset
                try:
                    row = run_seed(seed, rustbgpd, rbgp, workdir, pool)
                except Exception as error:
                    summary["seeds_with_differences"].append(
                        {"seed": seed, "error": repr(error)}
                    )
                    print(f"seed {seed} ERROR {error!r}", flush=True)
                    continue
                raw = row.pop("_raw")
                for key in summary["totals"]:
                    summary["totals"][key] += row[key]
                for kind, labels in row["counts"].items():
                    for label, count in labels.items():
                        key = f"{kind}.{label}"
                        summary["category_counts"][key] = (
                            summary["category_counts"].get(key, 0) + count
                        )
                if row["details"] or not all(row["converged"].values()):
                    summary["seeds_with_differences"].append(
                        {"seed": seed, "counts": row["counts"],
                         "converged": row["converged"]}
                    )
                    events, active, tables, expected_tables, logs, \
                        daemon_logs = raw
                    write_failure(failures / f"seed-{seed}.json", seed,
                                  events, active, tables, expected_tables,
                                  logs, daemon_logs)
                stream.write(json.dumps(row, sort_keys=True,
                                        separators=(",", ":")) + "\n")
                if offset % 25 == 0 or row["details"]:
                    print(f"seed {seed}: {offset + 1}/{args.count} "
                          f"differences={len(row['details'])} "
                          f"converged={all(row['converged'].values())} "
                          f"({row['elapsed_ms']} ms)", flush=True)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    summary["elapsed_seconds"] = round(time.monotonic() - started, 1)
    summary["finished_utc"] = datetime.now(timezone.utc).isoformat()
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not summary["seeds_with_differences"] else 1


if __name__ == "__main__":
    sys.exit(main())
