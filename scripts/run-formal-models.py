#!/usr/bin/env python3
"""Run the checks of the formal models one after another and print a table.

    run-formal-models.py                 every check
    run-formal-models.py fsm gr          the checks of these models
    run-formal-models.py --group tlc-1   one of the groups in GROUPS

A check is a `formal/<model>/check*.sh` or `check*.py`, so a new model needs no
entry here. A failure does not stop the others. The exit status is 0 only if
each selected check passed. A check passes only when it exits 0 and its output
shows that it did work: a TLC run with a positive state count, a Cargo test
summary with a positive passed count, a replay with checked cases and no
difference, or a Kani harness verdict. A check that exits 0 silently, runs no
tests, or is never selected fails. The table also goes to $GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

# `code` replays cases through the Rust code or proves it, so it needs Cargo.
# The other groups need only Java.
GROUPS = ("code", "tlc-1", "tlc-2", "tlc-3")

# The evidence each kind of check prints for work it finished. A check that
# exits 0 without one of these ran nothing and is a failure.
TLC_STATES = re.compile(r"(\d[\d,]*) distinct states")
PROOF = re.compile(
    r"^test result: ok\. [1-9]\d* passed;|^checked [1-9]\d* cases, differed 0$"
    r"|^.+: proved, \d+ covers, [\d.]+s$"
)


def shows_work(line: str) -> bool:
    """TLC reports states, Lean replays cases in Rust, Kani reports proofs."""
    found = TLC_STATES.search(line)
    return bool((found and int(found[1].replace(",", ""))) or PROOF.search(line))


def find_checks(repo: Path) -> dict[str, tuple[str, Path]]:
    """Return the group and script of each check by name."""
    checks = {}
    count = 0
    for path in sorted((repo / "formal").glob("*/check*.[ps][yh]")):
        model, extra = path.parent.name, path.stem.removeprefix("check").strip("-")
        if "cargo" in path.read_text(encoding="utf-8"):
            group = GROUPS[0]
        else:
            group = GROUPS[1 + count % (len(GROUPS) - 1)]
            count += 1
        checks[f"{model}/{extra}" if extra else model] = (group, path)
    return checks


def end_session(leader: int) -> None:
    """Wait for the leader to exit, then kill the rest of its session.

    A `timeout` inside a check has a process group of its own, which the one
    around the check does not reach. The leader is not reaped yet, so its number
    cannot belong to another process.
    """
    os.waitid(os.P_PID, leader, os.WEXITED | os.WNOWAIT)
    subprocess.run(["pkill", "-KILL", "-s", str(leader)], check=False)


def run(repo: Path, path: Path, limit: str) -> tuple[str, int]:
    """Run one check, show its output and return its result and distinct states."""
    program = "bash" if path.suffix == ".sh" else sys.executable
    process = subprocess.Popen(
        ["timeout", "--kill-after=30s", limit, program, str(path.relative_to(repo))],
        cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
        start_new_session=True,
    )
    assert process.stdout is not None
    # What is left may hold the pipe, so do not wait for its end first.
    cleanup = threading.Thread(target=end_session, args=(process.pid,))
    cleanup.start()
    states = 0
    worked = False
    try:
        for line in process.stdout:
            print(line, end="", flush=True)
            # Temporal checks print the final queue depth and state count
            # before checking liveness, then repeat the count in the result.
            if line.startswith("Progress("):
                continue
            if found := TLC_STATES.search(line):
                states += int(found[1].replace(",", ""))
            worked = worked or states > 0 or shows_work(line)
        cleanup.join()
    except BaseException:  # Ctrl-C does not reach the new session
        process.terminate()
        raise
    status = process.wait()
    if status == 0:
        return ("passed" if worked else "**FAILED** (ran nothing)"), states
    return (f"**over {limit}**" if status in (124, 137) else f"**FAILED** (exit {status})"), states


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the checks of the formal models.")
    parser.add_argument("models", nargs="*", metavar="MODEL", help="run only these models")
    parser.add_argument("--group", choices=GROUPS, help="run only the models of this group")
    parser.add_argument("--timeout", default="90m", help="limit for one check (default: 90m)")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    repo = args.repo.resolve()
    checks = find_checks(repo)
    models = {name.partition("/")[0] for name in checks}
    if not checks or not models.issuperset(args.models):
        parser.error(f"unknown model; found: {' '.join(sorted(models)) or 'none'}")

    rows = []
    failed = False
    for name, (group, path) in checks.items():
        if args.group not in (None, group) or args.models and name.partition("/")[0] not in args.models:
            continue
        print(f"::group::{name}", flush=True)
        start = time.monotonic()
        result, states = run(repo, path, args.timeout)
        seconds = round(time.monotonic() - start)
        print("::endgroup::", flush=True)
        print(f"{name}: {result.replace('*', '')}, {seconds} s", flush=True)
        failed = failed or result != "passed"
        shown = f"{states:,}" if states else "-"
        rows.append(f"| {name} | {result} | {seconds // 60}:{seconds % 60:02} | {shown} |")
    title = f"### Formal models{f' ({args.group})' if args.group else ''}\n\n"
    if not rows:
        failed = True
        rows.append("| - | **FAILED** (no checks selected) | - | - |")
    table = title + "\n".join(["| Model | Result | Time | Distinct states |", "|---|---|--:|--:|", *rows]) + "\n"
    print(table)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write(table)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
