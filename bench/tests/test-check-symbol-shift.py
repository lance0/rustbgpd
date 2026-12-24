#!/usr/bin/env python3
"""Self-test for bench/check-symbol-shift.py using made-up symbol tables."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECKER = Path(__file__).resolve().parents[1] / "check-symbol-shift.py"


def run_checker(base_lines, relinked_lines=None, *extra):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / "base.nm"
        base.write_text("".join(line + "\n" for line in base_lines), encoding="utf-8")
        args = [sys.executable, str(CHECKER), "--symbol", "foo", *extra]
        if relinked_lines is not None:
            relinked = Path(tmp) / "relinked.nm"
            relinked.write_text(
                "".join(line + "\n" for line in relinked_lines), encoding="utf-8"
            )
            args.extend([str(base), str(relinked)])
        else:
            args.append(str(base))
        return subprocess.run(args, capture_output=True, text=True)


class SymbolShiftTest(unittest.TestCase):
    def test_shifted_by_non_multiple_passes(self):
        result = run_checker(
            ["0000000000001000 T foo"],
            ["0000000000001010 T foo"],
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("delta=+16 (mod 64=16)", result.stdout)

    def test_not_shifted_fails(self):
        result = run_checker(
            ["0000000000001000 T foo"],
            ["0000000000001000 T foo"],
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not move by a non-multiple of 64", result.stderr)

    def test_shifted_by_exactly_64_fails(self):
        result = run_checker(
            ["0000000000001000 T foo"],
            ["0000000000001040 T foo"],
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not move by a non-multiple of 64", result.stderr)

    def test_missing_function_fails(self):
        result = run_checker(
            ["0000000000001000 T bar"],
            ["0000000000001010 T bar"],
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("function missing in base symbol table: foo", result.stderr)

    def test_missing_matching_name_fails_even_when_another_moved(self):
        result = run_checker(
            [
                "0000000000001000 T foo",
                "0000000000002000 T foo_vpn",
            ],
            ["0000000000002010 T foo_vpn"],
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("function missing in relinked symbol table: foo", result.stderr)

    def test_mixed_shift_fails_when_any_instance_stays(self):
        for unchanged in ("0000000000002000", "0000000000002040"):
            with self.subTest(unchanged=unchanged):
                result = run_checker(
                    [
                        "0000000000001000 T foo",
                        "0000000000002000 T foo_vpn",
                    ],
                    [
                        "0000000000001010 T foo",
                        f"{unchanged} T foo_vpn",
                    ],
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "foo_vpn: did not move by a non-multiple of 64", result.stderr
                )

    def test_expect_aligned_accepts_and_rejects(self):
        good = run_checker(
            ["0000000000001000 T foo"],
            None,
            "--expect-aligned",
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        bad = run_checker(
            ["0000000000001010 T foo"],
            None,
            "--expect-aligned",
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("not 64-byte aligned", bad.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
