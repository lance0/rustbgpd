#!/usr/bin/env python3
"""Runner contracts for the M37 local-origination churn soak."""

import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).parent
RUNNER = (HERE / "run-m37-local-origination-churn-soak.sh").read_text()
START = RUNNER.index("rb_local_fdb_count() {")
FUNCTION = RUNNER[START:RUNNER.index("\n}\n", START) + 3]


class M37RunnerContracts(unittest.TestCase):
    def count(self, docker_body):
        result = subprocess.run(
            ["bash", "-c",
             f"RUSTBGPD=rustbgpd VETH_PORT=veth100\n"
             f"docker() {{ {docker_body}; }}\n{FUNCTION}\nrb_local_fdb_count"],
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_failed_bridge_query_is_unavailable_not_zero(self):
        self.assertEqual(self.count("return 19"), "nan\n")
        self.assertEqual(
            self.count("printf '02:37:00:00:00:01 dev veth100\\n'; return 19"),
            "nan\n",
        )

    def test_successful_bridge_query_counts_local_rows(self):
        self.assertEqual(
            self.count("printf '02:37:00:00:00:01 dev veth100\\nother\\n'"),
            "1\n",
        )
        self.assertEqual(self.count("printf 'other\\n'"), "0\n")


if __name__ == "__main__":
    unittest.main()
