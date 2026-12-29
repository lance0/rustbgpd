#!/usr/bin/env python3
"""Offline checks for the M114 wire oracle on synthetic tshark PDML."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import m114_wire_oracle as oracle  # noqa: E402

ORACLE = Path(__file__).resolve().parent / "m114_wire_oracle.py"
EXPECTED = [("10.114.1.2", "198.51.100.0/24", "10.114.0.1")]


def update(*attrs: tuple[str, str | None], nlri: tuple[str, ...] = ("198.51.100.0/24",)) -> str:
    """One BGP UPDATE: attrs are (type code, next hop or None); nlri goes in the body."""
    body = "".join(
        '<field name="bgp.update.path_attribute">'
        f'<field name="bgp.update.path_attribute.type_code" show="{code}"/>'
        + (f'<field name="bgp.update.path_attribute.next_hop" show="{hop}"/>' if hop else "")
        + "</field>"
        for code, hop in attrs
    )
    prefixes = "".join(
        f'<field name="bgp.prefix_length" show="{p.split("/")[1]}"/>'
        f'<field name="bgp.nlri_prefix" show="{p.split("/")[0]}"/>'
        for p in nlri
    )
    nlri_field = f'<field name="bgp.update.nlri" show="">{prefixes}</field>' if nlri else ""
    return f'<proto name="bgp"><field name="bgp.type" show="2"/>{body}{nlri_field}</proto>'


def pdml(*messages: str, dst: str = "10.114.1.2") -> ET.Element:
    ip = f'<proto name="ip"><field name="ip.dst" show="{dst}"/></proto>'
    return ET.fromstring(f"<pdml><packet>{ip}{''.join(messages)}</packet></pdml>")


def verdicts(root: ET.Element) -> list[str]:
    return [line.split(" ", 1)[0] for line in oracle.judge(root, EXPECTED)]


def message(kind: int, code: int | None = None, subcode: int | None = None) -> str:
    """A BGP message; a NOTIFICATION carries code and subcode as tshark names them."""
    body = f'<field name="bgp.type" show="{kind}"/>'
    if code is not None:
        minor = {5: "state", 6: "cease"}[code]
        body += f'<field name="bgp.notify.major_error" show="{code}"/>'
        body += f'<field name="bgp.notify.minor_error_{minor}" show="{subcode}"/>'
    return f'<proto name="bgp">{body}</proto>'


def segment(src: str, sport: int, dst: str, dport: int, *messages: str) -> str:
    """One TCP segment between two BGP speakers, carrying messages."""
    return (
        '<packet><proto name="frame"><field name="frame.time_epoch" show="0"/></proto>'
        f'<proto name="ip"><field name="ip.src" show="{src}"/><field name="ip.dst" show="{dst}"/></proto>'
        f'<proto name="tcp"><field name="tcp.srcport" show="{sport}"/>'
        f'<field name="tcp.dstport" show="{dport}"/></proto>' + "".join(messages) + "</packet>"
    )


def notification_scenarios(
    local: str, source: str, receiver: str
) -> dict[str, tuple[str, list[str]]]:
    """The decoded NOTIFICATION verdict line and segments for each case.

    Every case but one keeps a source connection that reaches Established
    (KEEPALIVE both ways); the NOTIFICATION is on a second connection or after
    that. Only a 6/7 Cease on an identified connection before Established
    passes.
    """
    up = [
        segment(source, 50000, local, 179, message(1)),
        segment(local, 179, source, 50000, message(1), message(4)),
        segment(source, 50000, local, 179, message(4)),
    ]

    def opened(peer: str) -> list[str]:
        # rustbgpd's own connection: OPEN and KEEPALIVE out, OPEN back, no KEEPALIVE back.
        return [
            segment(local, 40000, peer, 179, message(1)),
            segment(peer, 179, local, 40000, message(1)),
            segment(local, 40000, peer, 179, message(4)),
        ]

    def fail(*decoded: str, allowed: tuple[str, ...] = ()) -> str:
        return (
            f"FAIL {len(decoded)} unexpected NOTIFICATION message(s) captured: {list(decoded)}"
            + (f"; allowed collision Cease before Established: {list(allowed)}" if allowed else "")
        )

    def allowed(decoded: str) -> str:
        return (
            "PASS 0 unexpected NOTIFICATION message(s) captured; "
            f"allowed collision Cease before Established: ['{decoded}']"
        )

    fsm_error = [
        segment(receiver, 55242, local, 179, message(1)),
        segment(local, 179, receiver, 55242, message(1), message(4)),
        segment(receiver, 55242, local, 179, message(3, 5, 0)),
    ]
    source_collision = f"{source}:179 -> {local}:40000 code 6/7 before Established"
    return {
        "pre-Established source collision Cease": (
            allowed(source_collision),
            opened(source) + up + [segment(source, 179, local, 40000, message(3, 6, 7))],
        ),
        "pre-Established collision Cease sent by rustbgpd": (
            allowed(f"{local}:179 -> {source}:50000 code 6/7 before Established"),
            opened(source)[:2]
            + up[:1]
            + [segment(local, 179, source, 50000, message(3, 6, 7))],
        ),
        "pre-Established collision Cease coalesced after OPEN": (
            allowed(f"{local}:179 -> {source}:50000 code 6/7 before Established"),
            opened(source)[:2]
            + [segment(local, 179, source, 50000, message(1), message(3, 6, 7))],
        ),
        "pre-Established collision Cease coalesced after OPEN with no other connection": (
            fail(f"{local}:179 -> {source}:50000 code 6/7 before Established"),
            [segment(local, 179, source, 50000, message(1), message(3, 6, 7))],
        ),
        "pre-Established collision Cease with no simultaneous OPEN": (
            fail(f"{local}:179 -> {source}:50000 code 6/7 before Established"),
            up[:1] + [segment(local, 179, source, 50000, message(3, 6, 7))],
        ),
        "collision Cease with both OPENs on one connection": (
            fail(f"{source}:50000 -> {local}:179 code 6/7 before Established"),
            [
                segment(source, 50000, local, 179, message(1)),
                segment(local, 179, source, 50000, message(1)),
                segment(source, 50000, local, 179, message(3, 6, 7)),
            ],
        ),
        "collision Cease before the second connection's OPEN": (
            fail(f"{source}:179 -> {local}:40000 code 6/7 before Established"),
            opened(source)[:2]
            + [segment(source, 179, local, 40000, message(3, 6, 7))]
            + up,
        ),
        "collision Cease with two connections from the same side": (
            fail(f"{source}:179 -> {local}:40000 code 6/7 before Established"),
            opened(source)[:2]
            + [
                segment(local, 40001, source, 179, message(1)),
                segment(source, 179, local, 40001, message(1)),
            ]
            + [segment(source, 179, local, 40000, message(3, 6, 7))],
        ),
        "receiver collision Cease": (
            allowed(f"{receiver}:179 -> {local}:40000 code 6/7 before Established"),
            up
            + opened(receiver)
            + [
                segment(receiver, 50001, local, 179, message(1)),
                segment(local, 179, receiver, 50001, message(1), message(4)),
                segment(receiver, 50001, local, 179, message(4)),
            ]
            + [segment(receiver, 179, local, 40000, message(3, 6, 7))],
        ),
        "receiver FSM error before Established": (
            fail(f"{receiver}:55242 -> {local}:179 code 5/0 before Established"),
            up + fsm_error,
        ),
        "other Cease subcode before Established": (
            fail(f"{source}:179 -> {local}:40000 code 6/2 before Established"),
            opened(source) + up + [segment(source, 179, local, 40000, message(3, 6, 2))],
        ),
        "post-Established source Cease": (
            fail(f"{source}:50000 -> {local}:179 code 6/2 after Established"),
            up + [segment(source, 50000, local, 179, message(3, 6, 2))],
        ),
        "post-Established collision Cease": (
            fail(f"{source}:50000 -> {local}:179 code 6/7 after Established"),
            up + [segment(source, 50000, local, 179, message(3, 6, 7))],
        ),
        "collision Cease beside an FSM error": (
            fail(
                f"{receiver}:55242 -> {local}:179 code 5/0 before Established",
                allowed=(source_collision,),
            ),
            opened(source)
            + up
            + [segment(source, 179, local, 40000, message(3, 6, 7))]
            + fsm_error,
        ),
        "collision Cease without TCP ports": (
            fail(f"{source}:? -> {local}:? code 6/7 before Established"),
            up
            + [
                segment(source, 179, local, 40000, message(3, 6, 7)).replace(
                    '<proto name="tcp">', '<proto name="x">'
                )
            ],
        ),
    }


class M114WireOracleTests(unittest.TestCase):
    def test_one_expected_next_hop_passes(self) -> None:
        root = pdml(update(("1", None), ("2", None), ("3", "10.114.0.1")))
        self.assertEqual(verdicts(root), ["PASS", "PASS", "PASS"])

    def test_received_next_hop_fails(self) -> None:
        root = pdml(update(("3", "10.114.0.2")))
        self.assertEqual(verdicts(root)[0], "FAIL")

    def test_duplicate_next_hop_fails(self) -> None:
        root = pdml(update(("3", "10.114.0.1"), ("3", "10.114.0.1")))
        self.assertEqual(verdicts(root)[0], "FAIL")

    def test_missing_announcement_fails(self) -> None:
        self.assertEqual(verdicts(pdml())[0], "FAIL")

    def test_mp_reach_only_announcement_fails(self) -> None:
        root = pdml(update(("1", None), ("14", None), nlri=()))
        self.assertEqual(verdicts(root)[1], "FAIL")

    def test_mp_unreach_beside_body_announcement_fails(self) -> None:
        root = pdml(update(("3", "10.114.0.1")), update(("15", None), nlri=()))
        self.assertEqual(verdicts(root), ["PASS", "FAIL", "PASS"])

    def test_notification_fails(self) -> None:
        notification = '<proto name="bgp"><field name="bgp.type" show="3"/></proto>'
        root = pdml(update(("3", "10.114.0.1")), notification)
        self.assertEqual(verdicts(root)[2], "FAIL")

    def test_every_notification_decoded(self) -> None:
        cases = notification_scenarios("10.114.0.1", "10.114.0.2", "10.114.1.2")
        for name, (want, segments) in cases.items():
            with self.subTest(name):
                root = ET.fromstring(f"<pdml>{''.join(segments)}</pdml>")
                self.assertEqual(oracle.judge(root, EXPECTED)[2], want)

    def test_truncated_pdml_exits_non_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m114.pdml"
            path.write_text('<pdml><packet><proto name="ip">')
            result = subprocess.run(
                [sys.executable, str(ORACLE), str(path), *EXPECTED[0]],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
