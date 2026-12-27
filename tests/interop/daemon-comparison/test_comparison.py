"""Run with python3 -m unittest tests/interop/daemon-comparison/test_comparison.py."""

import asyncio
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wire  # noqa: E402
from known import canonical  # noqa: E402
from lifecycle import TAG  # noqa: E402
from sessions import SessionRun  # noqa: E402
from speaker import Run  # noqa: E402

KEY = "10.1.1.0/24"
PEERS = {name: f"192.0.2.{i}" for i, name in enumerate("abcxyz", 11)}


def start(cls, role, daemon, scenario=None):
    addresses = {"rust": "192.0.2.21", daemon: "192.0.2.22"}
    run = cls(dict(role=role, peers=PEERS, addresses=addresses), None, io.StringIO())
    run.settle = AsyncMock()
    for s in run.select("abcxyz"):
        s.pump = object()
        s.caps = dict(restart=120, llgr={"v4": 6})
        s.send = lambda frame: None
        s.close = AsyncMock()
    if cls is SessionRun:
        run.connect_all = AsyncMock()
        run.routes = {p: {} for p in "abc"}
        run.stale = {}
        run.long_stale = run.deny = False
        run.phase = run.paused = None
        run.scenario = scenario
    return run


def step(run, event):
    """Return the number of new and of known differences."""
    with patch("asyncio.sleep", AsyncMock()):
        asyncio.run(run.step_event(event))
    row = json.loads(run.log.getvalue().splitlines()[-1])
    return len(row["new"]), len(row.get("known", {}))


def change(peer, pid=0, *, key=KEY, **attrs):
    route = [[key, pid]]
    if not attrs:
        return ["change", peer, "v4", [], route, {}]
    return [
        "change",
        peer,
        "v4",
        route,
        [],
        dict(nh=PEERS[peer], path=[], origin=0, lp=100, **attrs),
    ]


class KnownDifferences(unittest.TestCase):
    def lose_with_cleared_forwarding(self, scenario):
        run = start(SessionRun, "rr", "frr", scenario)
        run.change(change("a", med=1))
        kept = canonical(run.routes["a"]["v4", KEY, 0])
        for s in run.select("xyz"):
            s.table["v4", KEY, 0] = kept
        self.assertEqual(step(run, ["down", "a"]), (0, 0))
        # FRR removes the path. rustbgpd keeps it on all three receivers.
        for s in run.sessions["frr"].values():
            s.table.clear()
        labels = {"rust-clear-f": "test"}
        with patch("speaker.KNOWN", labels):
            self.assertEqual(step(run, ["recover", "a", "none", "no-f"]), (3, 3))
            self.assertEqual(step(run, change("b", key="10.1.2.0/24")), (0, 0))
            yield run

    def test_kept_paths_are_reported_again_after_expiry(self):
        for scenario in ("no-f", "llgr"):
            with self.subTest(scenario=scenario):
                for run in self.lose_with_cleared_forwarding(scenario):
                    self.assertEqual(step(run, ["expire", "a", "gr"]), (3, 0))

    def test_kept_paths_are_reported_again_after_end_of_rib(self):
        for run in self.lose_with_cleared_forwarding("no-f"):
            self.assertEqual(step(run, ["eor", "a", "v6"]), (0, 0))
            self.assertEqual(step(run, ["eor", "a", "v4"]), (3, 0))

    def test_denied_replacement_is_known_until_the_source_withdraws_it(self):
        run = start(SessionRun, "add", "go", "reload")
        run.change(change("a", 1, med=1))
        old = canonical(run.routes["a"]["v4", KEY, 1])
        run.deny = True
        run.sessions["go"]["x"].table["v4", KEY, 1] = old
        self.assertEqual(step(run, change("a", 1, comm=[TAG])), (1, 1))
        self.assertEqual(step(run, change("b", 1, key="10.1.2.0/24")), (0, 0))
        self.assertEqual(step(run, change("a", 1, med=2, comm=[TAG])), (0, 0))
        self.assertEqual(step(run, change("a", 1)), (1, 0))

    def test_reference_route_is_reported_again_after_its_source_withdraws(self):
        run = start(Run, "rs", "frr")
        event = change("b", med=1, comm=[0xFFFFFF02])
        run.sessions["frr"]["x"].table["v4", KEY, 0] = canonical(event[5])
        self.assertEqual(step(run, event), (1, 1))
        self.assertEqual(step(run, change("a", key="10.1.2.0/24")), (0, 0))
        self.assertEqual(step(run, change("b")), (1, 0))

    def test_former_client_path_stays_known_while_the_nonclient_wins(self):
        run = start(Run, "rr", "go")
        path = {p: canonical(dict(oid=PEERS[p], med=1)) for p in "ac"}
        for ss in run.sessions.values():
            ss["y"].table["v4", KEY, 0] = path["a"]
        self.assertEqual(step(run, change("b", key="10.1.2.0/24")), (0, 0))
        for ss in run.sessions.values():
            ss["x"].table["v4", KEY, 0] = path["c"]
        run.settle.side_effect = lambda _: run.sessions["rust"]["y"].table.clear()
        self.assertEqual(step(run, change("c", med=1)), (1, 1))
        self.assertEqual(step(run, change("b", key="10.1.3.0/24")), (0, 0))
        for ss in run.sessions.values():
            ss["x"].table.clear()
        self.assertEqual(step(run, change("c")), (1, 0))


class UnknownAttributes(unittest.TestCase):
    def test_length_packing_is_ignored_and_partial_is_not(self):
        def read(flags, length):
            value = bytes([flags, 241]) + length + b"\x11"
            return wire._read_attrs(wire._Reader(value))[0]["unknown"]

        self.assertEqual(read(0xC0, b"\x01"), [[0xC0, 241, "11"]])
        self.assertEqual(read(0xD0, b"\x00\x01"), [[0xC0, 241, "11"]])
        self.assertEqual(read(0xF0, b"\x00\x01"), [[0xE0, 241, "11"]])


if __name__ == "__main__":
    unittest.main()
