#!/usr/bin/env python3
"""M114 wire oracle: judge receiver-bound UPDATEs in a tshark PDML export.

Usage: m114_wire_oracle.py PDML RECEIVER PREFIX NEXT_HOP [RECEIVER PREFIX NEXT_HOP ...]

Each <proto name="bgp"> element is one BGP message. The lab is IPv4 unicast
only, so any MP_REACH_NLRI or MP_UNREACH_NLRI toward a receiver is a failure
in its own right; an announcement hidden there cannot slip past the body-NLRI
checks. Prints one PASS/FAIL line per expectation, then one for MP attributes
and one for NOTIFICATIONs, each decoded. A malformed PDML raises and exits
non-zero.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET

NEXT_HOP = "3"
MP_CODES = ("14", "15")


def fields(node: ET.Element, name: str) -> list[ET.Element]:
    return [f for f in node.iter("field") if f.get("name") == name]


def show(node: ET.Element | None, name: str) -> str | None:
    found = fields(node, name) if node is not None else []
    return found[0].get("show") if found else None


def initiator(conn: frozenset) -> str | None:
    """The IP that opened this TCP connection, from the ephemeral client port."""
    if len(conn) != 2:
        return None
    (ip_a, port_a), (ip_b, port_b) = conn
    if port_a != "179" and port_b == "179":
        return ip_a
    if port_b != "179" and port_a == "179":
        return ip_b
    return None


def simultaneous_open(
    conn: frozenset,
    ip_src: str | None,
    ip_dst: str | None,
    index: int,
    opens: dict[frozenset, list[int]],
) -> bool:
    """True when this connection and an oppositely opened one both sent OPEN first."""
    primary = initiator(conn)
    if primary is None or not any(at < index for at in opens.get(conn, ())):
        return False
    peers = {ip_src, ip_dst} - {None}
    return any(
        other != conn
        and {ip for ip, _ in other} == peers
        and any(at < index for at in times)
        and initiator(other) not in (None, primary)
        for other, times in opens.items()
    )


def notification_verdict(root: ET.Element) -> str:
    """One PASS/FAIL line covering every NOTIFICATION in the capture.

    Each is listed with its TCP connection, direction, code/subcode, and
    whether its connection had reached Established (KEEPALIVE or UPDATE seen
    in both directions), so a failure says what was sent. Any NOTIFICATION
    fails except Cease / Connection Collision Resolution (6/7) on a connection
    with known TCP ports that never reached Established, when both that
    connection and a distinct, oppositely initiated connection to the same
    peers had already sent OPEN before the Cease was captured: simultaneous
    open is the only event RFC 4271 section 6.8 resolves with that code. Those
    are listed separately as allowed.
    """
    sent: dict[frozenset, set] = {}
    opens: dict[frozenset, list[int]] = {}
    notifications: list[tuple[str, str, str | None, str | None, frozenset, int, str]] = []
    order = 0
    for packet in root.iter("packet"):
        protos = {p.get("name"): p for p in reversed(list(packet.iter("proto")))}
        ip, tcp = protos.get("ip"), protos.get("tcp")
        ip_src, ip_dst = show(ip, "ip.src"), show(ip, "ip.dst")
        sport, dport = show(tcp, "tcp.srcport"), show(tcp, "tcp.dstport")
        src = f"{ip_src or '?'}:{sport or '?'}"
        dst = f"{ip_dst or '?'}:{dport or '?'}"
        conn = frozenset(((ip_src or "?", sport or "?"), (ip_dst or "?", dport or "?")))
        senders = sent.setdefault(frozenset((src, dst)), set())
        for bgp in (p for p in packet.iter("proto") if p.get("name") == "bgp"):
            order += 1
            index = order
            kind = show(bgp, "bgp.type")
            if (kind == "1" and ip_src and ip_dst and sport and dport
                    and "?" not in ip_src + ip_dst + sport + dport):
                opens.setdefault(conn, []).append(index)
            if kind in ("2", "4"):
                senders.add(src)
            if kind != "3":
                continue
            major = show(bgp, "bgp.notify.major_error") or "?"
            minor = next(
                (
                    f.get("show")
                    for f in bgp.iter("field")
                    if (f.get("name") or "").startswith("bgp.notify.minor_error")
                    and (f.get("show") or "").isdigit()
                ),
                "?",
            )
            when = "after" if len(senders) == 2 else "before"
            notifications.append(
                (src, dst, ip_src, ip_dst, conn, index, f"{major}/{minor} {when}")
            )
    found: list[str] = []
    collisions: list[str] = []
    for src, dst, ip_src, ip_dst, conn, index, code_when in notifications:
        code, when = code_when.split(" ", 1)
        line = f"{src} -> {dst} code {code} {when} Established"
        known_ports = "?" not in src + dst
        collision = (code == "6/7" and when == "before" and known_ports
                     and simultaneous_open(conn, ip_src, ip_dst, index, opens))
        (collisions if collision else found).append(line)
    return (
        ("PASS " if not found else "FAIL ")
        + f"{len(found)} unexpected NOTIFICATION message(s) captured"
        + (f": {found}" if found else "")
        + (f"; allowed collision Cease before Established: {collisions}" if collisions else "")
    )


def judge(root: ET.Element, expected: list[tuple[str, str, str]]) -> list[str]:
    receivers = {dst for dst, _, _ in expected}
    seen: dict[tuple[str, str], list[tuple[int, list[str]]]] = {
        (dst, prefix): [] for dst, prefix, _ in expected
    }
    mp_updates: list[str] = []
    for packet in root.iter("packet"):
        ip = next((p for p in packet.iter("proto") if p.get("name") == "ip"), None)
        if ip is None:
            continue
        dst = fields(ip, "ip.dst")[0].get("show")
        for bgp in (p for p in packet.iter("proto") if p.get("name") == "bgp"):
            kind = fields(bgp, "bgp.type")
            if not kind:
                continue
            if kind[0].get("show") != "2" or dst not in receivers:
                continue
            codes = [f.get("show") for f in fields(bgp, "bgp.update.path_attribute.type_code")]
            if any(code in MP_CODES for code in codes):
                mp_updates.append(dst)
            prefixes = {
                f"{p.get('show')}/{n.get('show')}"
                for nlri in fields(bgp, "bgp.update.nlri")
                for p, n in zip(fields(nlri, "bgp.nlri_prefix"), fields(nlri, "bgp.prefix_length"))
            }
            next_hops = [f.get("show") for f in fields(bgp, "bgp.update.path_attribute.next_hop")]
            for key, updates in seen.items():
                if key[0] == dst and key[1] in prefixes:
                    updates.append((codes.count(NEXT_HOP), next_hops))

    lines = []
    for dst, prefix, next_hop in expected:
        updates = seen[(dst, prefix)]
        detail = (
            f"to {dst} {prefix}: {len(updates)} UPDATE(s), NEXT_HOP counts "
            f"{[u[0] for u in updates]}, next hops {sorted({h for u in updates for h in u[1]})}"
        )
        good = bool(updates) and all(u[0] == 1 and u[1] == [next_hop] for u in updates)
        suffix = "" if good else f"; expected one NEXT_HOP {next_hop} per UPDATE"
        lines.append(("PASS " if good else "FAIL ") + detail + suffix)
    lines.append(
        ("PASS " if not mp_updates else "FAIL ")
        + f"{len(mp_updates)} receiver-bound UPDATE(s) carry MP_REACH_NLRI or MP_UNREACH_NLRI"
        + (f" (to {sorted(set(mp_updates))})" if mp_updates else "")
    )
    lines.append(notification_verdict(root))
    return lines


def main(argv: list[str]) -> int:
    if len(argv) < 4 or (len(argv) - 1) % 3:
        print(__doc__, file=sys.stderr)
        return 2
    path, *flat = argv
    expected = [(flat[i], flat[i + 1], flat[i + 2]) for i in range(0, len(flat), 3)]
    for line in judge(ET.parse(path).getroot(), expected):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
