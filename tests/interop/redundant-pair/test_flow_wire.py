"""Check how the capture observer follows a TCP stream.

Run: python3 -B -m unittest discover -s tests/interop/redundant-pair
"""

import unittest

import flow_wire

KEEPALIVE = flow_wire.MARKER + b"\0\x13\x04"
OPEN = flow_wire.MARKER + b"\0\x13\x01"
END = 2**32


def kinds(*segments):
    """Return the message types that these (sequence, payload) segments deliver."""
    observer = flow_wire.WireObserver.__new__(flow_wire.WireObserver)
    observer.streams, seen = {}, []
    observer._message = lambda slot, kind, body: seen.append(kind)
    for seq, payload in segments:
        observer._consume("flow", "slot", seq % END, payload)
    return seen


class Streams(unittest.TestCase):
    def test_resend_is_ignored_across_the_sequence_wrap(self):
        base = END - 19
        self.assertEqual(kinds((base, OPEN), (base + 19, KEEPALIVE), (base, OPEN), (base + 19, KEEPALIVE),
                               (base + 38, KEEPALIVE)), [1, 4, 4])

    def test_gap_is_an_error(self):
        for base in (100, END - 19):
            with self.subTest(base=base), self.assertRaises(flow_wire.WireError):
                kinds((base, KEEPALIVE), (base + 38, KEEPALIVE))

    def test_new_connection_on_the_same_ports_starts_over(self):
        for start in (0, 50, 5000, 2**31 + 1100, END - 19):
            with self.subTest(start=start):
                self.assertEqual(kinds((1000, OPEN), (1019, KEEPALIVE[:7]), (start, OPEN), (start, OPEN),
                                       (start + 19, KEEPALIVE)), [1, 1, 4])


if __name__ == "__main__":
    unittest.main()
