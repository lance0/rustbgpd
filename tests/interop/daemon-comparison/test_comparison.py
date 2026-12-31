"""Run with python3 -m unittest tests/interop/daemon-comparison/test_comparison.py."""

import asyncio
import io
import json
from pathlib import Path
import socket
import sys
import threading
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wire  # noqa: E402
from histories import ROUTER, RT  # noqa: E402
from known import canonical, table_difference  # noqa: E402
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
    def test_early_withdrawal_without_restart_does_not_prove_clear_f(self):
        run = start(SessionRun, "evpn", "frr", "no-f")
        run.sessions["rust"]["a"].caps["restart"] = None
        with self.assertRaisesRegex(ValueError, "Graceful Restart"):
            step(run, ["down", "a"])

    def test_kept_paths_fail_at_reconnect_with_forwarding_clear(self):
        run = start(SessionRun, "rr", "frr", "no-f")
        run.change(change("a", med=1))
        kept = canonical(run.routes["a"]["v4", KEY, 0])
        for s in run.select("xyz"):
            s.table["v4", KEY, 0] = kept
        self.assertEqual(step(run, ["down", "a"]), (0, 0))
        # FRR removes the path. rustbgpd keeps it on all three receivers.
        for s in run.sessions["frr"].values():
            s.table.clear()
        self.assertEqual(step(run, ["recover", "a", "none", "no-f"]), (3, 0))

    def test_retained_add_path_export_after_denial_is_unexplained(self):
        run = start(SessionRun, "add", "go", "reload")
        run.change(change("a", 1, med=1))
        old = canonical(run.routes["a"]["v4", KEY, 1])
        run.deny = True
        run.sessions["go"]["x"].table["v4", KEY, 1] = old
        self.assertEqual(step(run, change("a", 1, comm=[TAG])), (1, 0))

    def test_denied_reannouncement_after_withdrawal_is_unexplained(self):
        run = start(SessionRun, "add", "go", "reload")
        run.deny = True
        run.change(change("a", 1, med=1))
        route = ("v4", KEY, 1)
        table = run.sessions["go"]["x"].table
        old = table[route] = canonical(run.routes["a"][route])
        denied = change("a", 1, comm=[TAG])
        self.assertEqual(step(run, denied), (1, 0))
        table.clear()
        self.assertEqual(step(run, change("a", 1)), (0, 0))
        table[route] = old
        self.assertEqual(step(run, denied), (1, 0))

    def test_frr_extra_path_is_unexplained_after_rtc_resubscription(self):
        for peer, subscription in (("y", "65000|65000:1"), ("z", "*")):
            with self.subTest(peer=peer):
                run = start(Run, "vpn", "frr")
                route = ("vpn", f"65000:1|100|{KEY}", 0)
                path = canonical(dict(ext=[RT], nh=PEERS["a"]))
                for s in run.select("x"):
                    s.table[route] = path
                subscribe = ["change", peer, "rtc", [[subscription, 0]], [],
                             dict(nh=PEERS[peer], path=[], origin=0, lp=100)]
                if peer == "y":
                    self.assertEqual(step(run, subscribe), (0, 0))
                    event = ["change", peer, "rtc", [], [[subscription, 0]], {}]
                else:
                    run.sessions["rust"][peer].connect = AsyncMock()
                    run.sessions["frr"][peer].connect = AsyncMock()
                    event = ["join", peer]
                run.sessions["frr"][peer].table[route] = path
                self.assertEqual(step(run, event), (1, 1))
                self.assertEqual(step(run, subscribe), (1, 0))

    def test_reference_route_is_reported_again_after_its_source_withdraws(self):
        run = start(Run, "rs", "go")
        event = change("a", med=1, aset=[64501, 64502])
        run.sessions["go"]["x"].table["v4", KEY, 0] = canonical(event[5])
        self.assertEqual(step(run, event), (1, 1))
        self.assertEqual(step(run, change("b", key="10.1.2.0/24")), (0, 0))
        self.assertEqual(step(run, change("a")), (1, 0))

    def test_withholding_a_client_no_advertise_is_unexplained(self):
        run = start(Run, "rs", "frr")
        event = change("b", med=1, comm=[0xFFFFFF02])
        run.sessions["frr"]["x"].table["v4", KEY, 0] = canonical(event[5])
        self.assertEqual(step(run, event), (1, 0))

    def test_former_client_path_after_nonclient_wins_is_unexplained(self):
        run = start(Run, "rr", "go")
        path = {p: canonical(dict(oid=PEERS[p], med=1)) for p in "ac"}
        for ss in run.sessions.values():
            ss["y"].table["v4", KEY, 0] = path["a"]
        self.assertEqual(step(run, change("b", key="10.1.2.0/24")), (0, 0))
        for ss in run.sessions.values():
            ss["x"].table["v4", KEY, 0] = path["c"]
        run.settle.side_effect = lambda _: run.sessions["rust"]["y"].table.clear()
        self.assertEqual(step(run, change("c", med=1)), (1, 0))

    def test_partial_bit_difference_is_explained_only_for_route_server(self):
        for role, reflected in (("rr", True), ("rs", False)):
            with self.subTest(role=role):
                run = start(Run, role, "go")
                attrs = dict(
                    nh=PEERS["b"], path=[65101, 64496], origin=0, lp=100,
                    unknown=[[0xC0, 241, "1100ff"]],
                )
                run.sessions["rust"]["b"].sent["v4", KEY, 0] = attrs
                path = dict(attrs, oid=PEERS["b"], cluster=[ROUTER]) if reflected else attrs
                row = (
                    "go", "y", "v4", KEY,
                    [canonical(dict(path, unknown=[[0xE0, 241, "1100ff"]]))],
                    [canonical(path)],
                )
                expected = None if reflected else "go-partial"
                self.assertEqual(table_difference(run, ["change", "b"], row), expected)


class OpenDetails(unittest.TestCase):
    def test_logged_open_details_are_json_compatible(self):
        families = ["v4", "v6", "lu4", "lu6", "vpn", "vpn6", "evpn", "ls", "lsvpn"]
        kind, body = wire.parse_msg(
            wire.open_msg(
                64512,
                PEERS["x"],
                families,
                True,
                restart=120,
                forwarding=["v4", "vpn6"],
                llgr=600,
                enhanced=True,
                hold=600,
            )
        )
        self.assertEqual(kind, 1)
        details = wire.parse_open(body, details=True)[-1]
        pairs = sorted(wire.FAMILIES[name] for name in families)
        self.assertEqual(details["family_pairs"], pairs)
        run = Run(dict(role="rr", peers=PEERS, addresses={}), None, io.StringIO())
        run.record(open=["rust", "x", True, True, details])
        logged = json.loads(run.log.getvalue().splitlines()[-1])
        as_json = [list(pair) for pair in pairs]
        self.assertEqual(logged["open"][4]["family_pairs"], as_json)
        probe = json.dumps({"side": {"a": {"caps": details}}})
        self.assertEqual(json.loads(probe)["side"]["a"]["caps"]["family_pairs"], as_json)


class ExactRead(unittest.TestCase):
    def read(self, tail):
        ours, theirs = socket.socketpair()

        def finish():
            theirs.sendall(tail)
            theirs.shutdown(socket.SHUT_WR)

        with ours, theirs:
            ours.settimeout(5)
            theirs.sendall(b"abc")
            later = threading.Timer(0.05, finish)
            later.start()
            try:
                return wire.exact(ours, 5)
            finally:
                later.join()

    def test_a_message_in_two_parts_is_read_whole(self):
        self.assertEqual(self.read(b"de"), b"abcde")

    def test_a_connection_closed_inside_a_message_is_refused(self):
        with self.assertRaises(EOFError):
            self.read(b"d")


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
