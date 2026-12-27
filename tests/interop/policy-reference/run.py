"""Run the local suite and isolate the BGP sessions from the host network."""

import argparse
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import offline

HERE = Path(__file__).resolve().parent


def corpus(args):
    with tempfile.TemporaryDirectory() as root:
        cli, seed, pairs = args
        return offline.run(cli, Path(root), seed, pairs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=Path("target/ci"))
    parser.add_argument("--seed", type=int, default=62109)
    parser.add_argument("--pairs", type=int, default=100000)
    parser.add_argument("--live", type=int, default=300)
    parser.add_argument("--long", action="store_true", help="run the next twenty offline seeds")
    args = parser.parse_args()
    if args.pairs < 0 or not 0 <= args.live <= 32768 or not (args.pairs or args.live):
        parser.error("choose a nonnegative pair count and 0..32768 live blocks, not both zero")
    binaries = args.bin.resolve()
    if args.pairs:
        jobs = [
            (binaries / "rbgp", args.seed + i, args.pairs)
            for i in (range(1, 21) if args.long else [0])
        ]
        if args.long:
            with ProcessPoolExecutor(4) as pool:
                counts = sum(pool.map(corpus, jobs), Counter())
        else:
            counts = corpus(jobs[0])
        offline.report(counts, len(jobs) * args.pairs)
    if args.live:
        command = ["docker", "run", "--rm", "--network", "none", "-e", "TOKIO_WORKER_THREADS=2"]
        for name in ("rustbgpd", "rbgp"):
            binary = (binaries / name).resolve(strict=True)
            command.extend(["-v", f"{binary}:/lab/{name}:ro"])
        for name in ("policy-reference", "daemon-comparison"):
            command.extend(["-v", f"{HERE.parent / name}:/lab/{name}:ro"])
        subprocess.run(
            [
                *command,
                "python:3.12-slim",
                "python",
                "-B",
                "/lab/policy-reference/live.py",
                str(args.seed),
                str(args.live),
            ],
            check=True,
        )


if __name__ == "__main__":
    main()
