"""Correlate one import denial, one export denial, and one delivery by prefix."""

import json
import socket
import subprocess
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from struct import unpack

from changes import decisions
from lab import SOURCE, SINK, announce, attributes, check, pair, route, settle, stats, wire


def bmp(stream):
    version, length, kind = unpack("!BIB", stream.read(6))
    check(version, 3, "BMP version")
    body = stream.read(length - 6)
    return kind, str(IPv4Address(body[22:26])) if kind in (0, 3) else None, body


def mrt(cli):
    path = Path(json.loads(cli("mrt-dump"))["file_path"])
    data = wire._Reader(path.read_bytes())
    rows, peers = {}, []
    while data:
        data.take(4)
        check(data.num(2), 13, "TABLE_DUMP_V2")
        subtype = data.num(2)
        entry = wire._Reader(data.block(4))
        if subtype == 1:
            entry.take(4)
            entry.block(2)
            for _ in range(entry.num(2)):
                flags = entry.num()
                entry.take(4)
                peers.append(str(ip_address(entry.take(16 if flags & 1 else 4))))
                entry.take(4 if flags & 2 else 2)
            check(bool(entry), False, "peer index")
            continue
        entry.take(4)
        if subtype == 6:
            check(entry.take(3), b"\0\x19\x46", "EVPN")
            prefix = bytes([entry.num()]) + wire._block(entry.block())
        else:
            mask = entry.num()
            network = entry.take((mask + 7) // 8)
            prefix = f"{ip_address(network.ljust({2: 4, 4: 16}[subtype], bytes(1)))}/{mask}"
        check(entry.num(2), 1, "MRT paths")
        check(peers[entry.num(2)], SOURCE, "MRT source")
        entry.take(4)
        # TABLE_DUMP_V2 omits AFI, SAFI and NLRI from MP_REACH (RFC 6396 §4.3.4).
        raw = wire._Reader(entry.block(2))
        attrs = {}
        while raw:
            flags, code = raw.num(), raw.num()
            value = raw.block(2 if flags & 16 else 1)
            if code == 14:
                check(value[0], len(value) - 1, "MRT MP hop length")
                attrs["nh"] = str(ip_address(value[1:]))
            else:
                field, _ = wire._read_attrs(wire._Reader(wire._attr(flags & ~16, code, value)))
                attrs.update(field)
        check((bool(entry), prefix in rows), (False, False), prefix)
        rows[prefix] = attrs
    return rows


def run():
    config = """[[bmp.collectors]]
address = "127.0.0.6:11019"
monitor = ["rib_in_pre", "rib_out_post"]
[mrt]
output_dir = "/tmp/rib"
"""
    rules = """policy ingress {
term first { if route.med == 1 { reject } }
term rest { set med 50; accept }
}
policy out {
term hide { if route.prefix == 10.1.2.0/24 { reject } }
term rest { set med 70; accept }
}"""
    with (
        socket.create_server(("127.0.0.6", 11019)) as listener,
        pair(config, rules, outgoing="out") as (_, cli, source, sink),
    ):
        listener.settimeout(5)
        conn, _ = listener.accept()
        conn.settimeout(5)
        with conn, conn.makefile("rb") as stream:
            up = set()
            while up != {SOURCE, SINK}:
                kind, peer, _ = bmp(stream)
                if kind == 3:
                    up.add(peer)
            rows = {route(i): attributes(i) for i in (1, 2, 3)}
            admitted = {route(i): attributes(i) | {"med": 50} for i in (2, 3)}
            delivered = {route(3): attributes(3) | {"med": 70}}
            announce(source, rows)
            settle([sink], [{}], [delivered])
            pre, post = {}, {}
            while True:
                if len(pre) == 3 and post:
                    # Drain any additional copies, including a late erroneous export.
                    conn.settimeout(0.2)
                    try:
                        if not stream.peek(1):
                            raise EOFError("collector closed")
                    except TimeoutError:
                        break
                kind, peer, body = bmp(stream)
                if kind != 0:
                    continue
                msg_type, update = wire.parse_msg(body[42:])
                check(msg_type, 2, "BMP UPDATE")
                for _, prefix, _, attrs in wire.parse_update(update):
                    if prefix:
                        check(body[1] & 0x50, 0 if peer == SOURCE else 0x50, "BMP policy flags")
                        assert peer is not None
                        table = {SOURCE: pre, SINK: post}[peer]
                        check(prefix in table, False, "duplicate BMP copy")
                        table[prefix] = attrs
            check((pre, post), (rows, delivered), "BMP")
        check(mrt(cli), admitted, "post-import MRT")
        decisions(cli, rows, admitted)
        (rejected,) = json.loads(cli("rib", "received", SOURCE, "--rejected"))["rejected_routes"]
        check(
            (rejected["prefix"], rejected["reason_detail"]),
            (route(1), "ingress:first"),
            "rejected policy",
        )
        try:
            cli("rib", "--prefix", route(1), "--explain", stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as e:
            if f"no paths for prefix {route(1)}".encode() not in e.stderr:
                raise
        else:
            raise AssertionError("denied path reached selection")
        for p in admitted:
            result = json.loads(cli("rib", "--prefix", p, "--explain"))
            best = result["best_route"]
            check(
                (best["prefix"], best["peer_address"], best["med"], result["best_reason"]),
                (p, SOURCE, 50, "only_path"),
                "selection",
            )
            out = json.loads(
                cli("policy", "explain", "--prefix", p, "--neighbor", SINK, "--direction", "export")
            )
            check(out["decision"], "advertise" if p in delivered else "deny", p)
            if p not in delivered and not any(
                "out:hide" in row["message"] for row in out["reasons"]
            ):
                raise AssertionError(out)
        events = [json.loads(line) for line in cli("events").splitlines()]
        check(
            sorted((e["prefix"], e["peer_address"]) for e in events if e["event_type"] == "added"),
            [(p, SOURCE) for p in admitted],
            "added events",
        )
        check(
            [
                (e["prefix"], e["peer_address"], e["target_peer_address"], e["reason"])
                for e in events
                if e["event_type"] == "policy_filtered"
            ],
            [(route(2), SOURCE, SINK, "policy_denied")],
            "export events",
        )
        check(stats(cli, "import", SOURCE), (3, [1, 2]), "import")
        check(stats(cli, "export", SINK), (2, [1, 1]), "export")
        print("BMP, MRT, rejected routes, events, counters and explanations agree", flush=True)
