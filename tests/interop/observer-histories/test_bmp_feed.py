#!/usr/bin/env python3
"""Offline checks for the BMP collector's Loc-RIB OPEN family scope."""

import sys
import unittest
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "daemon-comparison"))
sys.path.insert(0, str(HERE.parent / "everything-on"))

import bmp_feed  # noqa: E402
import wire  # noqa: E402


def open_frame(pairs):
    caps = b"".join(pack("!BBHBB", 1, 4, afi, 0, safi) for afi, safi in pairs)
    caps += b"\x02\x00\x41\x04" + pack("!I", 65000)
    options = bytes([2 + len(caps), 2, len(caps)]) + caps
    header = pack("!BHH4s", 4, 65000, 90, IPv4Address("127.0.0.1").packed)
    return wire.msg(1, header + options)


def loc_rib_peer_up(sent, received):
    """A BMP Loc-RIB Peer Up carrying the two OPEN frames."""
    opens = open_frame(sent) + open_frame(received)
    return bytes([3, 0]) + bytes(24) + bytes(16) + bytes(20) + opens


def collector():
    instance = bmp_feed.Collector.__new__(bmp_feed.Collector)
    instance.loc_up = False
    return instance


class LocRibOpenScope(unittest.TestCase):
    def test_parse_open_keeps_raw_family_pairs(self):
        pairs = sorted(bmp_feed.LOC_PAIRS) + [(1, 134)]
        details = wire.parse_open(open_frame(pairs)[19:], details=True)[-1]
        self.assertEqual(set(details["family_pairs"]), set(bmp_feed.LOC_PAIRS) | {(1, 134)})
        self.assertEqual(wire.parse_open(open_frame(pairs)[19:])[2], bmp_feed.LOC_FAMILIES)

    def test_loc_rib_compares_raw_family_pairs(self):
        pairs = [(1, 1), (2, 1), (1, 128), (2, 128)]
        instance = collector()
        instance.apply(3, loc_rib_peer_up(pairs, pairs))
        self.assertTrue(instance.loc_up)
        instance = collector()
        with self.assertRaises(AssertionError):
            instance.apply(3, loc_rib_peer_up(pairs, pairs + [(1, 134)]))


if __name__ == "__main__":
    unittest.main()
