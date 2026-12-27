#!/usr/bin/env python3
"""Linux repetition lab. Emit one JSON object per checkpoint to stdout.

Build both release binaries, enabling bench-internals for rustbgpd:
    cargo build --release -p rustbgpd --features bench-internals --bin rustbgpd
    cargo build --release -p rustbgpctl --bin rbgp

Install grpcio-tools and cryptography. Run with no arguments for 100 warm
cycles and 1,000 shuffled cycles total. Use --list for the deck. A cycle can
pair several calls, such as adding and deleting a path. Shutdown runs on a
fresh child; the resource samples describe the surviving lab daemon.

--individual starts a new daemon per cycle type, measures after 100 and
10,000 more cycles, then does twice the additional count on any increase.
--seconds 7200 runs one two-hour mix. Repeat it for each --shape. A rise is
a lead, not a verdict: compare history depths, series families and live
allocations before attributing growth to the operation.
"""

import argparse
import importlib
import json
import random
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from grpc_tools import protoc

from sample import increases, sample

ROOT = Path(__file__).resolve().parents[3]
GROUPS = ("reads", "sessions", "injection", "policy", "transactions", "receivers",
          "cli_routes", "cli_policy", "cli_misc")


def message(**fields):
    print(json.dumps(fields, separators=(",", ":")), flush=True)


def operations(lab, modules, args):
    cases = {}
    for module in modules:
        for name, cycle in module.operations(lab).items():
            if name in cases:
                raise ValueError(f"duplicate operation {name}")
            if not args.only or name in args.only:
                cases[name] = cycle
    if not cases or set(args.only) - cases.keys():
        raise ValueError(f"empty selection or unknown case: {set(args.only) - cases.keys()}")
    return cases


def repeat(cycle, target, seconds):
    deadline = time.monotonic() + seconds if seconds else None
    for n in range(1, target + 1):
        cycle()
        if deadline and time.monotonic() >= deadline:
            return n
    return target


def trial(lab, name, cycle, args):
    start = time.monotonic()
    warm = repeat(cycle, args.warm, None)
    before = sample(lab)
    message(case=name, phase="warm", count=warm, elapsed=time.monotonic() - start, sample=before)
    count = repeat(cycle, args.count or 10_000, args.budget)
    after = sample(lab)
    growth = list(increases(before, after))
    message(case=name, phase="after", count=count, elapsed=time.monotonic() - start,
            sample=after, increased=growth)
    if growth:
        repeat(cycle, 2 * count, None)
        final = sample(lab)
        message(case=name, phase="double", count=2 * count, elapsed=time.monotonic() - start,
                sample=final, increased=list(increases(after, final)))


def mixed(lab, cases, args):
    rng = random.Random(args.seed)
    deck = []
    counts = Counter()

    def step():
        if not deck:
            deck.extend(cases)
            rng.shuffle(deck)
        name = deck.pop()
        try:
            cases[name]()
        except Exception as error:
            error.add_note(f"{name}, after {counts[name]} completed cycles")
            raise
        counts[name] += 1

    for _ in range(args.warm):
        step()
    message(phase="warm", counts=counts, sample=sample(lab))
    counts.clear()
    start = time.monotonic()
    checkpoint = 300
    if args.seconds:
        while (elapsed := time.monotonic() - start) < args.seconds:
            if elapsed >= checkpoint:
                message(phase="interval", elapsed=elapsed, counts=counts, sample=sample(lab))
                checkpoint += 300
            step()
    else:
        for _ in range(args.count or 1000):
            step()
    message(phase="after", elapsed=time.monotonic() - start, counts=counts, sample=sample(lab))


def run(args):
    from lab import daemon

    modules = [importlib.import_module(name) for name in args.group or GROUPS]
    message(shape=args.shape, seed=args.seed, groups=[m.__name__ for m in modules])
    with daemon(args.bin, args.shape, modules) as lab:
        cases = operations(lab, modules, args)
        if args.list:
            message(cases=list(cases))
            return
        if not args.individual:
            mixed(lab, cases, args)
            return
    for name in cases:
        try:
            with daemon(args.bin, args.shape, modules) as lab:
                trial(lab, name, operations(lab, modules, args)[name], args)
        except Exception as error:
            error.add_note(name)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    if not __debug__:
        parser.error("run without Python optimization; the lab requires assertions")
    parser.add_argument("--shape", choices=("exchange", "reflector", "controller"), default="exchange")
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release")
    parser.add_argument("--group", choices=GROUPS, action="append")
    parser.add_argument("--only", action="append", default=[], help="exact cycle name; repeatable")
    parser.add_argument("--seed", type=int, default=4271)
    parser.add_argument("--warm", type=int, default=100)
    parser.add_argument("--count", type=int, help="cycles after warmup (1,000 mixed or 10,000 each)")
    parser.add_argument("--budget", type=float, help="limit seconds for the first post-warm batch only")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--individual", action="store_true")
    mode.add_argument("--seconds", type=float, help="mix for this long, sampling every five minutes")
    args = parser.parse_args()
    if any(v is not None and v <= 0 for v in (args.count, args.seconds, args.warm, args.budget)):
        parser.error("counts and durations must be positive")
    if (args.seconds and args.count) or (args.budget and not args.individual):
        parser.error("use --count or --seconds, and --budget only with --individual")
    with tempfile.TemporaryDirectory() as generated:
        if protoc.main(["protoc", f"-I{ROOT / 'proto'}", f"-I{Path(protoc.__file__).parent / '_proto'}",
                        f"--python_out={generated}", f"--grpc_python_out={generated}", "rustbgpd.proto"]):
            raise RuntimeError("cannot compile rustbgpd.proto")
        sys.path.insert(0, generated)
        run(args)


if __name__ == "__main__":
    main()
