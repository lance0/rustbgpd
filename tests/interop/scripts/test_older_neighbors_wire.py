#!/usr/bin/env python3
"""The older-neighbor lab reads its capture while it is still written."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "older-neighbors"))
import wire

KEEPALIVE = wire.MARKER + b"\0\x13\4"
CEASE = wire.MARKER + b"\0\x15\3\6\2"


def capture(*segments):
    """A capture with one line per TCP segment."""
    text, at = "ready\n", 1
    for segment in segments:
        text += f"10.0.0.3 10.0.0.2 00b3c000 {at} 255 {segment.hex()}\n"
        at += len(segment)
    return text


def kinds(text):
    return [kind for *_, kind, _ in wire.events(text, (3, 4))]


class RunningCapture(unittest.TestCase):
    def test_every_cut_of_the_last_message(self):
        for cut in range(1, len(CEASE)):
            self.assertEqual(kinds(capture(KEEPALIVE, CEASE[:cut])), [4], cut)
        for cut in range(1, len(CEASE)):
            self.assertEqual(kinds(capture(KEEPALIVE + CEASE[:cut], CEASE[cut:])), [4, 3], cut)

    def test_every_cut_of_the_last_line(self):
        text = capture(KEEPALIVE, CEASE)
        first = len(capture(KEEPALIVE))
        for cut in range(first, len(text)):
            self.assertEqual(kinds(text[:cut]), [4], cut)

    def test_a_malformed_message_is_still_an_error(self):
        bad_marker = b"\0" + CEASE[1:]
        long = wire.MARKER + b"\xff\xff\3"
        short = wire.MARKER + b"\0\x12\3"
        for bad in (bad_marker, bad_marker[:5], long, short, short[:18]):
            for stream in ([KEEPALIVE + bad], [bad, KEEPALIVE], [KEEPALIVE, bad]):
                with self.subTest(stream=stream), self.assertRaises(ValueError):
                    kinds(capture(*stream))


if __name__ == "__main__":
    unittest.main()
