"""Shared recovery evidence and session gates for both flagship soaks."""

import re

# From this table size the replay cannot fit in the kernel's socket buffers,
# so a reader that really stops leaves bytes in the daemon's own writer.
WRITER_BACKLOG_PREFIXES = 50_000
SETTLE_LIMIT_US = 5_000_000


def edge(lines, n, peer, state):
    prefix = f"live_{state} round={n} peer={peer} wall_us="
    line = next(lines)
    match = re.fullmatch(prefix + r"([0-9]{1,39})", line)  # Rust u128 wall clock
    if not match:
        raise ValueError(f"expected {prefix}<us>, got {line}")
    return int(match[1])


def recovery_windows(events, rounds, peers, grace, large=False, *, start, end):
    if len(events) != 7 * rounds:
        raise ValueError(f"{len(events)} live records, expected {7 * rounds}")
    lines = iter(events)
    windows = []
    # Samples carry whole seconds. The last one can precede the engine's end
    # by an interval; a gap of two intervals already fails as missing evidence.
    previous = int(start) * 1_000_000
    end = (end + 2 * grace) * 1_000_000
    for n in range(1, rounds + 1):
        for peer in (2, 3, 7):
            down = edge(lines, n, peer, "down")
            up = edge(lines, n, peer, "up")
            if not previous <= down <= up <= min(end, down + 120_000_000):
                raise ValueError(f"round {n} peer {peer}: unordered, >120s down or outside the measured run")
            previous = up
            windows.append((down / 1_000_000 - grace, up / 1_000_000 + grace))
        replay = ("full", "partial", "empty")[(n - 1) % 3]
        line = next(lines)
        match = re.fullmatch(
            f"live_round round={n} peers={peers} replay={replay} "
            r"slow_bytes=([0-9]+) stopped_bytes=([0-9]+) queued_bytes=([0-9]+) "
            r"wait_us=([0-9]+) settle_us=([0-9]+)", line)
        if (not match or not int(match[1]) or not int(match[2]) or (large and not int(match[3]))
                or int(match[4]) > 1_000_000 or int(match[5]) > SETTLE_LIMIT_US):
            raise ValueError(f"invalid round {n} ({replay}): {line}")
    return windows


def flap_budget(rows, budget):
    first = previous = int(rows[0]["flaps_total"])
    for row in rows:
        current = int(row["flaps_total"])
        if current < previous:
            return {"value": f"flap counter fell at {row['elapsed_sec']} s", "limit": budget, "pass": False}
        previous = current
    delta = previous - first
    return {"value": delta, "limit": budget, "pass": delta == budget}


def session_gates(meta, events, rows, elapsed, stamps, *, trips=0, trip_windows=()):
    peers = meta["peers"]
    gates = {}
    windows = []
    budget = trips
    if "live_rounds" in meta or events:
        rounds = meta.get("live_rounds")
        defect = None
        planned = meta.get("planned_reloads", max(3, (meta["soak_seconds"] + 1799) // 1800))
        if type(rounds) is not int or rounds != planned or rounds <= 0:
            defect = f"expected {planned} live rounds"
        else:
            budget += 3 * rounds
            try:
                windows = recovery_windows(events, rounds, peers, meta["sample_interval_sec"],
                                           meta["total_prefixes"] >= WRITER_BACKLOG_PREFIXES,
                                           start=stamps[0], end=stamps[-1])
            except ValueError as error:
                defect = str(error)
        gates["live_rounds"] = {"value": {"planned": rounds, "defect": defect},
                                "pass": defect is None}

    # Trips and recoveries run serially. Overlapping margins never allow two down.
    windows.extend(trip_windows)
    violations = []
    for row, age, stamp in zip(rows, elapsed, stamps):
        up = int(row["established"])
        if age < meta["warmup_sec"] or up == peers:
            continue
        if up == peers - 1 and any(lo <= stamp <= hi for lo, hi in windows):
            continue
        violations.append({"elapsed_sec": age, "established": up})
    gates["session_floor"] = {
        "value": {"violations": len(violations), "first": violations[:5]},
        "pass": not violations,
    }
    gates["flap_budget"] = flap_budget(rows, budget)
    return gates
