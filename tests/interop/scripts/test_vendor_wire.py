#!/usr/bin/env python3
"""TCP retransmissions in the vendor-client capture decoder."""

import unittest
from unittest import mock

import vendor_wire

# A Cease / Administrative Reset with one byte of data.
NOTIFICATION = b"\xff" * 16 + b"\x00\x16\x03\x06\x04\x00"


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
