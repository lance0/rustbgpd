#!/usr/bin/env python3
"""Compile the derived EVPN qualification and terminal-debt harness targets.

The harnesses build private source exports with reviewed patches. Compile them
with ``cargo check --locked`` so source or API drift fails before a campaign.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types

ROOT = Path(__file__).resolve().parents[1]
TERMINAL = ROOT / "bench/scale/evpn-terminal-debt"


def run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)


def load_module(name: str, path: Path):
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def prepare_sources(work: Path) -> None:
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 2:
        raise SystemExit("at least two CPUs are required to prepare the harness sources")
    daemon_cpus, harness_cpus = str(cpus[0]), str(cpus[-1])
    qualification = work / "qualification"
    run(
        [
            sys.executable,
            "-B",
            str(ROOT / "bench/scale/evpn-qualification/qualify.py"),
            "prepare",
            str(qualification),
            "--source",
            str(ROOT),
            "--daemon-cpus",
            daemon_cpus,
            "--harness-cpus",
            harness_cpus,
        ],
        cwd=ROOT,
    )

    # The terminal-debt preparing code fixes measured CPU assignments in its
    # campaign manifest. A compile check uses two real, disjoint CPUs without
    # changing the frozen measured-run constants.
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(TERMINAL))
    try:
        terminal_source = load_module("source", TERMINAL / "source.py")
        terminal_debt = load_module("terminal", TERMINAL / "terminal.py")
    finally:
        sys.path.remove(str(TERMINAL))
    terminal_source.DAEMON_CPUS = daemon_cpus
    terminal_source.HARNESS_CPUS = harness_cpus
    base = subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
    ).strip()
    args = types.SimpleNamespace(
        output=str(work / "terminal"),
        qualification_source=str(ROOT),
        base=base,
        daemon_cpus=daemon_cpus,
        harness_cpus=harness_cpus,
        window_start=None,
        window_end=None,
    )
    terminal_source.prepare(args, terminal_debt.BARS)


def cargo_check(source: Path, target: Path, args: list[str]) -> None:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS")
    }
    env["CARGO_TARGET_DIR"] = str(target)
    env["CARGO_INCREMENTAL"] = "0"
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
    run(["cargo", "check", "--locked", "-j", env["CARGO_BUILD_JOBS"], *args], cwd=source, env=env)


def check_exports(work: Path, target_root: Path) -> None:
    # Each derived export has its own Cargo workspace path, so they cannot share
    # a target directory without Cargo reusing another export's workspace
    # crates. The candidate export carries every instrumentation patch; the
    # private export only omits the candidate ownership constructor.
    qualification = work / "qualification"
    qualification_target = target_root / "qualification"
    cargo_check(
        qualification / "sources/candidate",
        qualification_target,
        [
            "--profile",
            "release",
            "-p",
            "rustbgpd",
            "--bin",
            "rustbgpd",
            "--features",
            "rustbgpd-rib/bench-internals",
        ],
    )
    cargo_check(
        qualification / "sources/candidate",
        qualification_target,
        ["--profile", "scale", "-p", "rustbgpd-evpn-load", "--bin", "evpn-rr-soak"],
    )
    cargo_check(
        qualification / "sources/candidate",
        qualification_target,
        ["--profile", "release", "-p", "rustbgpctl", "--bin", "rbgp"],
    )

    terminal = work / "terminal"
    terminal_target = target_root / "terminal"
    cargo_check(
        terminal / "sources/candidate",
        terminal_target,
        [
            "--profile",
            "release",
            "-p",
            "rustbgpd",
            "--bin",
            "rustbgpd",
            "--features",
            "rustbgpd-transport/bench-internals",
        ],
    )
    cargo_check(
        terminal / "sources/candidate",
        terminal_target,
        ["--profile", "scale", "-p", "rustbgpd-evpn-load", "--bin", "evpn-rr-soak"],
    )


def main() -> int:
    if shutil.which("cargo") is None:
        raise SystemExit("cargo is required to compile the EVPN harnesses")
    if shutil.which("rustfmt") is None:
        raise SystemExit("rustfmt is required to prepare the terminal-debt harness")
    with tempfile.TemporaryDirectory(prefix="evpn-harness-build-") as temporary:
        work = Path(temporary)
        prepare_sources(work)
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "evpn-harness"
        check_exports(work, target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
