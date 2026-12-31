#!/usr/bin/env python3
"""TCP retransmissions in the vendor-client capture decoder."""

from pathlib import Path
import tempfile
import unittest
from unittest import mock

import vendor_wire

# A Cease / Administrative Reset with one byte of data.
NOTIFICATION = b"\xff" * 16 + b"\x00\x16\x03\x06\x04\x00"


class VendorChecks(unittest.TestCase):
    def verify(self, planned="0602", afi=1, safi=1):
        lan = "10.0.72."
        server = lan + "1"
        events = []
        for peer in (lan + "2", lan + "3", lan + "4"):
            for src, dst in ((server, peer), (peer, server)):
                outgoing = src == server
                event = dict(time=0, src=src, dst=dst)
                events.append(dict(event, caps={65: []}, hold=30 if outgoing else 45,
                                   ao="8" if outgoing else "3", md5=True))
                if peer == lan + "4":
                    events.extend(dict(event, refresh=n, afi=1, safi=1) for n in (1, 2))
            family = (afi, safi) if peer == lan + "2" else (1, 1)
            events.append(dict(time=1, src=server, dst=peer, refresh=0, afi=family[0], safi=family[1]))
        events.append(dict(time=0, src=server, dst=lan + "2",
                           attrs={250: [0xe0, b"vendor-stimulus".hex()], 9: [], 10: []}))
        times = ["Junos transport loss", "route refresh", "deny"]
        for start, end, host, wire in [
                ("planned", "planned rejoined", "3", planned), ("BFD interruption", "BFD rejoined", "4", "060a"),
                ("reset", "reset recovered", "3", "0604"), ("disable", "disable recovered", "3", "0602"),
                ("limit", "unlimit", "4", "0601"), ("remove", "wrong-as", "3", "06090603"),
                ("wrong-as", "correct-as", "3", "0202")]:
            if times[-1] != start:
                times.append(start)
            events.append(dict(time=len(times) - 1, src=server, dst=lan + host,
                               notification=wire.removeprefix("0609")[:4], wire=wire))
            times.append(end)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(vendor_wire, "controls", return_value=events):
            root = Path(tmp)
            (root / "events").write_text("".join(f"{i} {name}\n" for i, name in enumerate(times)))
            vendor_wire.verify(root, lan)

    def test_planned_shutdown_is_not_a_hard_reset(self):
        self.verify(planned="06020141")
        with self.assertRaisesRegex(ValueError, "planned"):
            self.verify(planned="06090602")

    def test_only_ipv4_unicast_refresh_counts(self):
        self.verify()
        for afi, safi in ((2, 1), (1, 128)):
            with self.subTest(afi=afi, safi=safi), self.assertRaisesRegex(ValueError, "no refresh request"):
                self.verify(afi=afi, safi=safi)


class Retransmissions(unittest.TestCase):
    def controls(self, *segments):
        rows = "".join(f"0\t10.0.0.1\t10.0.0.2\t\t\t{seq}\t{stamp}\t\t\t{payload.hex()}\n"
                       for seq, stamp, payload in segments)
        with mock.patch("subprocess.check_output", return_value=rows):
            return list(vendor_wire.controls("capture", "10.0.0.3", 0.0))

    def test_longer_copy_completes_the_message_at_its_first_time(self):
        for order in ((20, 22), (22, 20), (20, 20, 22)):
            with self.subTest(order=order):
                events = self.controls(*((1, float(i), NOTIFICATION[:n]) for i, n in enumerate(order, 5)))
                self.assertEqual([(e["time"], e["notification"]) for e in events], [(5.0, "0604")])

    def test_copy_with_other_bytes_is_refused(self):
        other = NOTIFICATION[:-2] + b"\x02\x00"
        for second in (other, other[:-1]):
            with self.assertRaisesRegex(ValueError, "conflicting TCP"):
                self.controls((1, 5.0, NOTIFICATION), (1, 6.0, second))


if __name__ == "__main__":
    unittest.main()
