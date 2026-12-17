#!/usr/bin/env python3
"""Reduce one measure_owed_schedule --nocapture trace, times in microseconds.

Eight private receivers retain every envelope through the measurement. Idle
starts with 16,384 owed keys per peer. Bare has the same keys already sent.
Loaded combines idle's debt with bare's 256 prequeued 128-row messages. The
probe checks each receiver's exact prefix set and row count before `exact`.

Per mode, in observation order within each record type:
  chunk MODE start end cumulative_input_rows
  tick MODE start end queued_messages cumulative_input_rows ready done drain_start drain_end cut
  keys MODE entry_debt exit_debt service_due open_input_rows entry_credit exit_credit
  exact MODE seed_debt_per_peer bulk_rows final_rows_per_peer

The keys record samples open rows at tick entry and held row credit on
both sides. Neither is inferred from debt. A tick closes the distribution window
before draining. All input prefixes are distinct; no split UPDATEs.

Capture a parent trace in a disposable worktree (bash, from the repo root):
  set -eo pipefail
  git worktree add --detach ../owed-parent f1e3eaafbc359f981490fc0aa88768923b1e0d5d
  git -C ../owed-parent apply - < docs/perf/artifacts/owed-drain-2026-12/parent-harness.patch
  (cd ../owed-parent && CARGO_INCREMENTAL=0 cargo test --locked --profile scale \\
    -p rustbgpd-rib --lib --features bench-internals measure_owed_schedule \\
    -- --nocapture --test-threads=1) 2>&1 | tee parent.log
  python3 bench/scale/owed_drain.py parent.log

Use the patch only for this test. It removes the test-only checkpoint
tally and full-table stale-counter scans from the measured path.
"""

import argparse
import json
from pathlib import Path
import sys

from recovery_memory import require

PEERS = 8
SEED = 16_384
BULK = 32_768
MESSAGE = 128
WINDOW = 1_024
TIMEOUT_US = 30_000_000
SHAPES = {"idle": (SEED, 0), "bare": (0, BULK), "loaded": (SEED, BULK)}


def _records(text):
    records = {mode: {tag: [] for tag in ("chunk", "tick", "keys", "exact")} for mode in SHAPES}
    passed = False
    for line in text.splitlines():
        if line.startswith("test result:"):
            require(not passed and line.startswith("test result: ok. 1 passed; 0 failed;"),
                    "expected one successful probe")
            passed = True
            continue
        fields = line.rsplit(" ... ", 1)[-1].split()
        if not fields or fields[0] not in ("tick", "keys", "chunk", "exact"):
            continue
        require(not passed, "record after successful probe")
        require(len(fields) >= 2 and fields[1] in SHAPES, f"invalid record: {line}")
        tag, mode, *values = fields
        records[mode][tag].append(values)
    require(passed, "missing successful probe")
    return records


def _chunks(mode, chunks, bulk):
    require(len(chunks) * MESSAGE == bulk, f"{mode}: wrong number of input messages")
    spans = []
    end = 0
    for index, row in enumerate(chunks, 1):
        start, stop, total = map(int, row)
        require(end <= start <= stop < TIMEOUT_US, f"{mode}: invalid chunk clock")
        require(total == index * MESSAGE, f"{mode}: missing or extra input rows")
        spans.append((start, stop))
        end = stop
    return spans


def _drain(mode, records, spans, bulk):
    ticks, keys = records["tick"], records["keys"]
    require(ticks and len(ticks) == len(keys), f"{mode}: missing tick or debt sample")
    debt = SEED * PEERS
    sent = previous = end = gaps = 0
    for index, (tick, counts) in enumerate(zip(ticks, keys, strict=True), 1):
        label = f"{mode} tick {index}"
        a, b, queued, n, ready, done, ds, de, cut = tick
        before, after, due, pending, held, sent_out = counts
        start, stop, total = int(a), int(b), int(n)
        entry, debt_out, open_rows, credit_in, credit = map(int, (before, after, pending, held, sent_out))
        require(end <= start <= int(ds) <= int(de) <= stop < TIMEOUT_US, f"{label}: invalid clock")
        if index > 1:
            gaps += start - end
        end = stop
        require(previous <= total <= bulk and total % MESSAGE == 0, f"{label}: invalid input count")
        require(total + int(queued) * MESSAGE == bulk, f"{label}: wrong queued count")
        pos = total // MESSAGE
        require(not pos or spans[pos - 1][1] <= start, f"{label}: input not processed yet")
        require(pos == len(spans) or stop <= spans[pos][0], f"{label}: uncounted input")

        # Only complete messages in the still-open suffix are absent from
        # entry debt. The last message always settles (no queued successor).
        added = total - previous
        require(0 <= open_rows <= added and open_rows < WINDOW and open_rows % MESSAGE == 0
                and (total < bulk or not open_rows), f"{label}: invalid open window")
        # A receiver that caught up can stream subsequent inputs directly;
        # its share is already held credit, not more debt.
        # Each such receiver must already hold its seed and all prior rows.
        caught_up_limit = sent // (SEED + previous)
        distributed = added - open_rows
        direct = credit_in - sent
        require(0 <= direct <= caught_up_limit * distributed and direct % MESSAGE == 0
                and entry == debt + PEERS * distributed - direct,
                f"{label}: entry debt mismatch")
        settled = entry + PEERS * open_rows
        require(0 <= debt_out < settled and credit - credit_in == settled - debt_out,
                f"{label}: drain does not conserve rows")
        final = index == len(ticks)
        require(all(flag in ("true", "false") for flag in (ready, done, cut, due)),
                f"{label}: invalid flag")
        require((done == "true") == (debt_out == 0) == final, f"{label}: wrong completion")
        require(ready == ("false" if final else "true") and (final or cut == "true"),
                f"{label}: not a runnable cut")
        previous, debt, sent = total, debt_out, credit
    # Once every peer has caught up, any remaining messages stream without
    # another tick. The probe checks final held credit and exact delivery
    # per receiver. The last message closes its window before chunk end.
    delivered = PEERS * (SEED + bulk)
    require(sent + PEERS * (bulk - previous) == delivered, f"{mode}: incomplete delivery")
    if previous < bulk:
        end = spans[-1][1]
    require(end > 0, f"{mode}: zero delivery duration")
    return {f"{mode}_us": end, f"{mode}_rps": delivered * 1e6 / end,
            f"{mode}_gaps_us": gaps, f"{mode}_ticks": len(ticks)}


def reduce_trace(text):
    """Return timing metrics only after all three inventories reconcile."""
    result = {}
    for mode, records in _records(text).items():
        seed, bulk = SHAPES[mode]
        require(records["exact"] == [[str(seed), str(bulk), str(SEED + bulk)]],
                f"{mode}: missing or wrong final inventory")
        spans = _chunks(mode, records["chunk"], bulk)
        if seed:
            result.update(_drain(mode, records, spans, bulk))
        else:
            require(not records["tick"] and not records["keys"], "bare: unexpected drain")
        if bulk:
            end = spans[-1][1]
            require(end > 0, f"{mode}: zero bulk duration")
            result[f"{mode}_bulk_us"] = end
            result[f"{mode}_bulk_rps"] = bulk * 1e6 / end
            result[f"{mode}_max_gap_us"] = max(b[1] - a[1] for a, b in zip(spans, spans[1:]))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    try:
        print(json.dumps(reduce_trace(parser.parse_args().trace.read_text(encoding="utf-8"))))
    except (OSError, ValueError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        sys.exit(2)
