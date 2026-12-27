#!/usr/bin/env python3
"""Tests for the runner of the formal models."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from importlib import util
from pathlib import Path

SCRIPT = Path(__file__).with_name("run-formal-models.py")
SPEC = util.spec_from_file_location("run_formal_models", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
runner = util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def running(pid: int) -> bool:
    """Whether the process exists and is more than an exit status to collect."""
    try:
        return Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()[0] not in "ZX"
    except (FileNotFoundError, ProcessLookupError):
        return False


class RunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        self.check("a", "echo 'Progress(17) at 12:00:00: 2,400 states generated, 1,200 distinct states found, 0 states left on queue.'; "
                        "echo '2400 states generated, 1200 distinct states found'; echo 'Passed: x, 34 distinct states'")
        self.check("b", "echo broken; exit 3")
        self.check("c", "true")

    def check(self, model: str, text: str, name: str = "check.sh") -> None:
        path = self.repo / "formal" / model / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")

    def run_models(self, status: int, *args: str) -> str:
        summary = self.repo / "summary"
        summary.unlink(missing_ok=True)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--repo", str(self.repo), *args],
            check=False, capture_output=True, text=True,
            env={**os.environ, "GITHUB_STEP_SUMMARY": str(summary)},
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        if summary.exists():
            self.assertIn(summary.read_text(encoding="utf-8"), result.stdout)
        return result.stdout + result.stderr

    def test_failure_is_reported_and_does_not_stop_the_others(self) -> None:
        output = self.run_models(1)
        self.assertRegex(output, r"\| a \| passed \| 0:0\d \| 1,234 \|")
        self.assertRegex(output, r"\| b \| \*\*FAILED\*\* \(exit 3\) \| 0:0\d \| - \|")
        self.assertRegex(output, r"\| c \| \*\*FAILED\*\* \(ran nothing\) \| 0:0\d \| - \|")
        self.assertIn("broken\n", output)
        self.run_models(0, "a")

    def test_zero_work_success_is_a_failure(self) -> None:
        self.check("zero-states", "echo '0 states generated, 0 distinct states found'")
        self.check("zero-tests", "echo 'test result: ok. 0 passed; 0 failed; 0 ignored;'")
        output = self.run_models(1, "zero-states", "zero-tests")
        self.assertRegex(output, r"\| zero-states \| \*\*FAILED\*\* \(ran nothing\) \|")
        self.assertRegex(output, r"\| zero-tests \| \*\*FAILED\*\* \(ran nothing\) \|")

    def test_slow_check_is_stopped(self) -> None:
        self.check("b", "sleep 60")
        self.assertIn("| b | **over 0.2s** |", self.run_models(1, "b", "--timeout", "0.2s"))

    def test_stopped_check_leaves_no_process(self) -> None:
        # A `timeout` in a check has a process group of its own. The first one
        # also holds the pipe that the runner reads.
        self.check("b", "timeout 60 sleep 60 & echo $! >>pids\n"
                        "timeout 60 sleep 60 >/dev/null 2>&1 & echo $! >>pids\nwait")
        start = time.monotonic()
        self.assertIn("| b | **over 1s** |", self.run_models(1, "b", "--timeout", "1s"))
        self.assertLess(time.monotonic() - start, 30)
        pids = (self.repo / "pids").read_text(encoding="utf-8").split()
        self.assertEqual(len(pids), 2)
        self.assertEqual([pid for pid in pids if running(int(pid))], [])

    def test_second_script_and_python_check_run(self) -> None:
        self.check("a", "exit 1", "check-limits.sh")
        self.check("k", "raise SystemExit('no cargo')", "check.py")
        output = self.run_models(1, "a", "k")
        self.assertIn("| a/limits | **FAILED**", output)
        self.assertIn("| k | **FAILED**", output)
        self.assertNotIn("| b |", output)

    def test_positive_signals_of_each_type_pass(self) -> None:
        self.check("tlc", "echo '9 states generated, 1200 distinct states found'")
        self.check("cargo", "echo 'test result: ok. 1 passed; 0 failed;'")
        self.check("kani", "print('proof: proved, 2 covers, 0.12s')", "check.py")
        self.check("replay", "echo 'checked 100000 cases, differed 0'")
        output = self.run_models(0, "tlc", "cargo", "kani", "replay")
        for model in ("tlc", "cargo", "kani", "replay"):
            self.assertRegex(output, rf"\| {model} \| passed \|")

    def test_unknown_model_is_an_error(self) -> None:
        self.assertIn("unknown model; found: a b c", self.run_models(2, "a", "nowhere"))
        self.assertIn("found: none", self.run_models(2, "--repo", str(self.repo / "formal")))

    def test_group_without_checks_is_a_failure(self) -> None:
        output = self.run_models(1, "b", "--group", "code")
        self.assertIn("| - | **FAILED** (no checks selected) |", output)

    def test_workflow_runs_every_group_and_finds_every_script(self) -> None:
        root = SCRIPT.parent.parent
        workflow = (root / ".github/workflows/formal-models.yml").read_text(encoding="utf-8")
        self.assertIn(f"group: [{', '.join(runner.GROUPS)}]", workflow)
        checks = runner.find_checks(root)
        directories = {path.name for path in (root / "formal").iterdir() if path.is_dir()}
        self.assertEqual({name.partition("/")[0] for name in checks}, directories)
        self.assertEqual({group for group, _ in checks.values()}, set(runner.GROUPS))


if __name__ == "__main__":
    unittest.main()
