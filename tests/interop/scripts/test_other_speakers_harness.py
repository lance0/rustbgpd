#!/usr/bin/env python3
"""Regression checks for the other-speakers lab harness."""

import socket
import struct
import sys
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "other-speakers"))
sys.path.insert(1, str(HERE))
import lab  # noqa: E402
import raw_peer  # noqa: E402
import run as other_run  # noqa: E402


class PasswordSerialization(unittest.TestCase):
    def test_quoted_password_round_trips_in_both_config_shapes(self):
        password = 'quote"slash\\newline\n\U00010400\x7f\x01'
        peer = SimpleNamespace(ip="192.0.2.1", asn=65001, other=64512,
                               remote="192.0.2.2", remote6="2001:db8::2",
                               families=["ipv4_unicast"], gtsm=False,
                               password=password)
        for peers_open in (False, True):
            with self.subTest(peers_open=peers_open):
                config = tomllib.loads(lab.rustbgpd_config([peer], peers_open=peers_open))
                if peers_open:
                    actual = config["peer_groups"]["lab"]["md5_password"]
                else:
                    actual = config["neighbors"][0]["md5_password"]
                self.assertEqual(actual, password)


class FragmentedStream(unittest.TestCase):
    def test_timeout_keeps_partial_header_and_body(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        left.settimeout(.05)
        reader = raw_peer.Reader(left)
        frame = raw_peer.msg(2, b"fragment")
        at = 0
        for cut in (5, 17, 24):
            right.sendall(frame[at:cut])
            at = cut
            with self.assertRaises(socket.timeout):
                reader.message()
        right.sendall(frame[at:])
        self.assertEqual(reader.message(), (2, b"fragment"))

    def test_coalesced_messages_stay_separate(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        reader = raw_peer.Reader(left)
        right.sendall(raw_peer.msg(4) + raw_peer.msg(3, b"xy"))
        self.assertEqual(reader.message(), (4, b""))
        self.assertEqual(reader.message(), (3, b"xy"))

    def test_extended_message_length_is_accepted(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        reader = raw_peer.Reader(left)
        body = b"x" * 5000
        right.sendall(raw_peer.msg(2, body))
        self.assertEqual(reader.message(), (2, body))


class WireRoutesWithdrawals(unittest.TestCase):
    def routes(self, *bodies, add_send=()):
        events = [("10.0.0.2", "10.0.0.3", 0, 0, body) for body in bodies]
        peer = SimpleNamespace(server="10.0.0.2", ip="10.0.0.3",
                               add_send=set(add_send), routes={})
        node = SimpleNamespace(exec=lambda cmd: "")
        with mock.patch.object(other_run.wire, "events", return_value=events):
            return other_run.wire_routes(node, peer)

    def test_ipv4_and_ipv6_announcements_are_withdrawn(self):
        v4_announce = b"\x00\x00\x00\x00\x18\xc6\x33\x64"
        v4_withdraw = b"\x00\x04\x18\xc6\x33\x64\x00\x00"
        v6_nlri = b"\x40" + bytes.fromhex("20010db8feed0001")
        v6_reach = (struct.pack("!HBB", 2, 1, 16) + b"\x20" * 16 + b"\x00" + v6_nlri)
        v6_attr = bytes([0x80, 14, len(v6_reach)]) + v6_reach
        v6_announce = b"\x00\x00" + struct.pack("!H", len(v6_attr)) + v6_attr
        v6_unreach = struct.pack("!HB", 2, 1) + v6_nlri
        v6_attr = bytes([0x80, 15, len(v6_unreach)]) + v6_unreach
        v6_withdraw = b"\x00\x00" + struct.pack("!H", len(v6_attr)) + v6_attr
        self.assertEqual(self.routes(v4_announce, v4_withdraw), set())
        self.assertEqual(self.routes(v6_announce, v6_withdraw), set())

    def test_ipv6_add_path_withdrawal_keeps_other_path(self):
        prefix = b"\x40" + bytes.fromhex("20010db8feed0001")
        def nlri(path_id):
            return struct.pack("!I", path_id) + prefix
        next_hop = b"\x20" * 16 + b"\x00"
        reach = struct.pack("!HBB", 2, 1, 16) + next_hop + nlri(1) + nlri(2)
        v6_attr = bytes([0x80, 14, len(reach)]) + reach
        v6_announce = b"\x00\x00" + struct.pack("!H", len(v6_attr)) + v6_attr
        unreach = struct.pack("!HB", 2, 1) + nlri(1)
        v6_attr = bytes([0x80, 15, len(unreach)]) + unreach
        v6_withdraw = b"\x00\x00" + struct.pack("!H", len(v6_attr)) + v6_attr
        self.assertEqual(
            self.routes(v6_announce, v6_withdraw, add_send={"ipv6_unicast"}),
            {"2001:db8:feed:1::/64"},
        )

    def test_withdrawal_then_announcement_in_one_update_keeps_prefix(self):
        nlri = b"\x18\xc6\x33\x64"
        body = b"\x00\x04" + nlri + b"\x00\x00" + nlri
        self.assertEqual(self.routes(body), {"198.51.100.0/24"})


if __name__ == "__main__":
    unittest.main()
