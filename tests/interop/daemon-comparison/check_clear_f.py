"""Require immediate removal on a returning OPEN with F clear (RFC 4724 §4.2).

Run with a new output path. Both observers must retain the Ethernet A-D
route at session loss and remove it on reconnect, before family EOR.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from lifecycle import evpn_communities


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--binary", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    inputs = args.output / "events.json"
    attrs = dict(nh="10.234.127.11", path=[65101, 64496], origin=0, lp=100, ext=evpn_communities(1, 3))
    events = [
        ["change", "a", "evpn", [["1:3", 0]], [], attrs],
        ["down", "a"],
        ["recover", "a", "none", "no-f"],
    ]
    inputs.write_text(json.dumps(events, indent=2))
    out = args.output / "comparison"
    cmd = [sys.executable, str(Path(__file__).with_name("compare.py")), "evpn", str(out),
           "--sessions", "--daemons", "rust", "--events", str(inputs), "--strict"]
    if args.binary:
        cmd.extend(["--binary", str(args.binary)])
    subprocess.run(cmd, check=True)
    with (out / "0/tables.jsonl").open() as stream:
        checks = [row for row in map(json.loads, stream) if "event" in row]
    if [row["event"] for row in checks] != events or any(row["active"] for row in checks):
        raise SystemExit("expected A-D at x and y until reconnect, then withdrawal before EOR")
    print("Both observers retained A-D at loss and removed it on reconnect before EOR.")


if __name__ == "__main__":
    main()
