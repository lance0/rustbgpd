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
    instance.peers = {"127.83.0.1": 1}
    instance.adj = {1: ({}, {}, {}, False)}
    return instance


def route_monitoring(peer, update, flags):
    address = bytes(12) + IPv4Address(peer).packed
    header = (bytes([0, flags]) + bytes(8) + address + pack("!I", 65000)
              + IPv4Address(peer).packed + bytes(8))
    return header + update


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

    def test_route_monitoring_routes_pre_post_and_out_by_flags(self):
        attrs = dict(origin=0, path=[65101], nh="192.0.2.1", med=77)
        update = wire.update("v4", [("10.70.0.0/24", 0)], [], attrs)
        for flags, index in ((0, 0), (0x40, 1), (0x50, 2)):
            instance = collector()
            instance.apply(0, route_monitoring("127.83.0.1", update, flags))
            tables = instance.adj[1]
            self.assertEqual(tables[index][("v4", "10.70.0.0/24", 0)]["med"], 77)
            for other in ({0, 1, 2} - {index}):
                self.assertEqual(tables[other], {})


if __name__ == "__main__":
    unittest.main()
