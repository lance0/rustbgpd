"""Compare reflector UPDATEs including the NLRI, labels and MP next-hop bytes."""

import importlib
import json
import subprocess
from ipaddress import ip_address
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from cases import policy
from lab import SINK, SOURCE, check, config, connect, neighbor, running, settle, stats, wire
from observations import mrt
from reference import Walk

evpn_communities = importlib.import_module("lifecycle").evpn_communities

FAMILIES = {
    "v6": ("ipv6_unicast", "ipv6-unicast"),
    "v4": ("ipv4_unicast", "ipv4-unicast"),
    "lu4": ("ipv4_labeled_unicast", "ipv4-labeled-unicast"),
    "lu6": ("ipv6_labeled_unicast", "ipv6-labeled-unicast"),
    "vpn": ("l3vpn_ipv4_unicast", "vpnv4"),
    "vpn6": ("l3vpn_ipv6_unicast", "vpnv6"),
    "flow": ("ipv4_flowspec", "ipv4-flowspec"),
    "flow6": ("ipv6_flowspec", "ipv6-flowspec"),
    "evpn": ("l2vpn_evpn", "evpn"),
}
ENHE = bytes.fromhex("0506000100010002")
FLOW = {"flow": bytes.fromhex("010400010085"), "flow6": bytes.fromhex("010400020085")}


def decode(body):
    reader = wire._Reader(body)
    check(reader.block(2), b"", "withdrawals")
    attrs, mp = wire._read_attrs(wire._Reader(reader.block(2)))
    if not mp:
        return wire.parse_update(body)
    check(bool(reader), False, "trailing NLRI")
    if 15 in mp:
        check(bool(mp[15][1]), False, "unexpected withdrawal")
        check(len(mp), 1, "mixed EOR")
        return []
    family, data = mp[14]
    nh = data.block()
    check(data.num(), 0, "reserved")
    return [(family, data.take(len(data.data) - data.pos), 0, attrs | {"hop": nh})]


def inputs(f, kind, n, *, long_flow=False):
    v6 = f in ("v6", "vpn6", "lu6", "flow6")
    prefix = f"2001:db8:{n}::/48" if v6 else f"10.5.{n}.0/24"
    hop = "2001:db8::1" if v6 else "192.0.2.1"
    attrs: dict = dict(origin=0, path=[64500], lp=100, med=n, comm=[64500 * 65536 + 1])
    if f in FLOW:
        nlri = bytes([9, 1, 48, 0, 32, 1, 13, 184, 0, n]) if v6 else bytes([5, 1, 24, 10, 5, n])
        if long_flow:
            # RFC 8955 §4: a 241-octet rule needs the two-octet length f0 f1.
            # Five destination octets, port type, 116 small ports and one u16.
            ports = b"".join(bytes([1, port]) for port in range(1, 117))
            nlri = b"\xf0\xf1" + nlri[1:] + b"\x04" + ports + b"\x91\x01\xbb"
        attrs["ext"] = ["8006000000000000"]
        mp = pack("!HBBB", 2 if v6 else 1, 133, 0, 0) + nlri
        return (
            prefix,
            None,
            attrs,
            nlri,
            wire._update(b"", wire._attributes(attrs, False) + wire._attr(128, 14, mp), b""),
        )
    key = prefix
    if f == "evpn":
        key = f"{kind}:{n}"
        attrs["ext"] = evpn_communities(kind, n)
        if kind != 5:
            prefix = None
        if kind == 3:
            attrs["unknown"] = [
                [
                    192,
                    22,
                    (
                        b"\x00\x06"
                        + ((1000 + n) << 4).to_bytes(3, "big")
                        + bytes([198, 51, 100, n])
                    ).hex(),
                ]
            ]
    elif f.startswith(("vpn", "lu")):
        key = f"100|{prefix}"
        if f.startswith("vpn"):
            key = "65000:1|" + key
            attrs["ext"] = ["0002fde800000001"]
    msg = wire.update(f, [(key, 0)], [], attrs | {"nh": hop})
    return prefix, hop, attrs, wire._nlri(f, key, False), msg


def rules(f, kind):
    family = FAMILIES[f][1]
    checks = [
        ("family", "==", family),
        ("as-path", "contains", 64500),
        ("route-type", "==", "internal"),
        ("local-pref", "==", 100),
        ("communities", "has", "64500:1"),
    ]
    if kind:
        checks.append(("evpn-route-type", "==", kind))
    if kind and kind < 5:
        checks.append(("", "not", ("prefix", "in", "allnets")))
    else:
        checks.append(("prefix", "in", "allnets"))
    if kind and kind != 4 or f.startswith("vpn"):
        checks.append(("ext-communities", "has", "RT:65000:1"))
    if f in FLOW:
        checks.append(("", "not", ("next-hop", "exists", None)))
    if f in ("v4", "v6"):
        checks.append(("next-hop", "==", "192.0.2.1" if f == "v4" else "2001:db8::1"))
    incoming = ["set local-pref 200", "add large-community 64500:1:2"]
    outgoing = [
        "set med 91",
        "remove community 64500:1",
        "add community 64500:2",
        "add ext-community RT:64500:9",
        "prepend as 64501 1",
    ]
    if f not in ("v4", "v6"):
        incoming += ["set next-hop 192.0.2.99", "set next-hop self"]
    if f in ("v4", "v6") or f in FLOW:
        outgoing.append("set next-hop 2001:db8::9")
    if f == "v6":
        outgoing.append("set next-hop 192.0.2.99")
    return {
        "ingress": (
            [(("med", "==", 1), ["reject"]), (("", "and", tuple(checks)), incoming + ["accept"])],
            "reject",
        ),
        "egress": (
            [
                (("med", "==", 2), ["reject"]),
                (
                    (
                        "",
                        "and",
                        (
                            ("family", "==", family),
                            ("large-communities", "has", "64500:1:2"),
                            ("local-pref", "==", 200),
                        ),
                    ),
                    outgoing + ["accept"],
                ),
            ],
            "reject",
        ),
    }


def trial(root, f, kind=0):
    label, family = FAMILIES[f]
    policies = rules(f, kind)
    nets = ["0.0.0.0/0 le 32", "::/0 le 128"]
    text = (
        "prefix-set allnets { "
        + ", ".join(nets)
        + " }\n"
        + "".join(policy(*p) for p in policies.items())
    )
    names = [label] + (["ipv6_unicast"] if f == "v4" else [])
    options = "families = " + json.dumps(names)
    if f != "v4":
        options += "\ndisable_ipv4_unicast = true"
    extra = "127.0.0.4"
    peers = (
        f'[mrt]\noutput_dir = "{root}/mrt"\n'
        + neighbor(SOURCE, 65000, "ingress", options=options)
        + neighbor(SINK, 65000, outgoing="egress", options=options)
    )
    if f == "v4":
        peers += neighbor(extra, 65000, outgoing="egress", options=options)
    if f.startswith(("vpn", "lu", "evpn")):
        for operand in ("self", "192.0.2.9"):
            invalid = text.replace("set med 91", f"set next-hop {operand}; set med 91")
            p = subprocess.run(
                ["/lab/rustbgpd", "--check", config(root, peers, invalid)],
                capture_output=True,
                text=True,
            )
            error = p.stderr + p.stdout
            if not p.returncode or "egress" not in error or f"set_next_hop to {label}" not in error:
                raise AssertionError((f, operand, error))
        policies["egress"][0].insert(
            0, (("family", "==", "ipv6-unicast"), ["set next-hop self", "accept"])
        )
        text = text[: text.index("policy egress")] + policy("egress", policies["egress"])
    with running(root, config(root, peers, text)) as (stack, daemon, cli):
        caps = ENHE if f == "v4" else FLOW.get(f, b"")
        fam = ["v4", "v6"] if f == "v4" else [] if f in FLOW else [f]
        sinks = [connect(stack, daemon, SINK, 65000, fam, caps)]
        if f == "v4":
            sinks.append(connect(stack, daemon, extra, 65000, fam))
        source = connect(stack, daemon, SOURCE, 65000, fam, caps)
        expected = [{} for _ in sinks]
        stored = {}
        for n in range(1, 4):
            prefix, hop, attrs, nlri, msg = inputs(f, kind, n, long_flow=f == "flow" and n == 3)
            source.sendall(msg)
            route = {
                "prefix": prefix,
                "next-hop": hop,
                "family": family,
                "evpn-route-type": kind,
                "local-pref": 100,
                "med": n,
                "as-path": "64500",
                "route-type": "internal",
                "communities": ["64500:1"],
                "ext-communities": ["RT:65000:1"]
                if "0002fde800000001" in attrs.get("ext", [])
                else [],
            }
            route = {k: v for k, v in route.items() if v is not None}
            before = Walk(route, policies, {"allnets": nets}).run(["ingress"])
            if before.verdict == "reject":
                continue
            route.update(
                {
                    "local-pref": before.changes["local-pref"],
                    "large-communities": [v for (_, v), add in before.tags.items() if add],
                }
            )
            if f in ("v4", "v6", "evpn"):
                stored[nlri if kind else prefix] = (n, route["local-pref"], [[64500, 1, 2]], hop)
            after = Walk(route, policies, {}).run(["egress"])
            if after.verdict == "reject":
                continue
            result = attrs | dict(
                lp=route["local-pref"],
                med=after.changes["med"],
                path=after.prepend + attrs["path"],
                oid="192.0.2.2",
                cluster=["192.0.2.254"],
                comm=[64500 * 65536 + 2],
                large=[[64500, 1, 2]],
                ext=sorted(attrs.get("ext", []) + ["0002fbf400000009"]),
            )
            nh = after.changes["next-hop"] if f in ("v6", "v4") else hop
            raw = ip_address(nh).packed if nh else b""
            expected[0][nlri] = result | {"hop": (bytes(8) if f.startswith("vpn") else b"") + raw}
            if f == "v4":
                expected[1][prefix] = result | {"nh": hop}
        check(len(expected[0]), 1, family)
        settle(sinks, [{} for _ in sinks], expected, decode, family=f)
        dump = mrt(cli)
        check(
            {p: (a["med"], a["lp"], a["large"], a["nh"]) for p, a in dump.items()},
            stored,
            "MRT " + family,
        )
        check(stats(cli, "import", SOURCE), (3, [1, 2]), family)
        # IPv6 followed by IPv4 lowers to two rows to preserve the last applicable hop.
        hits = [1, 1, 1] if f == "v6" else [1, 1]
        if f.startswith(("vpn", "lu", "evpn")):
            hits.insert(0, 0)
        check(stats(cli, "export", SINK), (2, hits), family)
        print("reflected", family, kind, flush=True)


def evpn_external(root):
    """Compare the same EVPN attributes at a member and an ordinary external peer."""
    options = 'families = ["l2vpn_evpn"]\ndisable_ipv4_unicast = true'
    external = "127.0.0.4"
    peers = neighbor(SOURCE, 65101, options=options) + neighbor(SINK, 65102, options=options)
    peers += f"""
[[neighbors]]
address = "{external}"
remote_asn = 65103
import_policy_chain = ["pass"]
export_policy_chain = ["pass"]
{options}
"""
    with running(root, config(root, peers)) as (stack, daemon, _):
        member, edge, source = [
            connect(stack, daemon, addr, asn, ["evpn"])
            for addr, asn in [(SINK, 65102), (external, 65103), (SOURCE, 65101)]
        ]
        # RT, VXLAN encapsulation (type 8), non-transitive Link Bandwidth.
        common = ["0002fde800000001", "030c000000000008"]
        both = common + ["4004fe4d49742400"]
        a = dict(origin=0, path=[65101], nh="192.0.2.1", ext=both)
        nlri = wire._nlri("evpn", "5:1", False)
        source.sendall(wire.update("evpn", [("5:1", 0)], [], a))

        def attributes(body):
            for family, key, pid, values in decode(body):
                yield family, key, pid, (values["hop"], values["ext"])

        hop = ip_address(a["nh"]).packed
        settle(
            [member, edge], [{}, {}], [{nlri: (hop, both)}, {nlri: (hop, common)}],
            attributes, family="evpn",
        )
        print("EVPN external encapsulation and link bandwidth passed", flush=True)


def received_extended_hop(root):
    options = 'families = ["ipv4_unicast", "ipv6_unicast"]'
    peers = neighbor(SOURCE, 65000, "via", options=options) + neighbor(SINK, 65000, options=options)
    rules = """policy via {
term match { if route.family == ipv4-unicast && route.next-hop == 2001:db8::1 {
    set med 42; accept
} }
term deny { reject }
}"""
    with running(root, config(root, peers, rules)) as (stack, daemon, cli):
        sink, src = [
            connect(stack, daemon, addr, 65000, ["v4", "v6"], ENHE) for addr in (SINK, SOURCE)
        ]
        _, _, attrs, nlri, _ = inputs("v4", 0, 1)
        hop = ip_address("2001:db8::1").packed

        def send(nh):
            mp = b"\0\1\1" + wire._block(nh) + b"\0" + nlri
            src.sendall(
                wire._update(b"", wire._attributes(attrs, False) + wire._attr(128, 14, mp), b"")
            )

        table = {}
        expected = attrs | dict(oid="192.0.2.2", cluster=["192.0.2.254"], hop=hop, med=42)
        send(hop)
        settle([sink], [table], [{nlri: expected}], decode)
        send(ip_address("2001:db8::2").packed)
        # MP_REACH carrying IPv4 unicast can be withdrawn by a classic UPDATE.
        settle([sink], [{"10.5.1.0/24": expected}], [{}])
        check(stats(cli, "import", SOURCE), (2, [1, 1]), "received extended next hop")
        print("received IPv4 with IPv6 next hop, replacement denied", flush=True)


def vpn_flow(root, afi):
    label = "l3vpn_ipv4_flowspec" if afi == 1 else "l3vpn_ipv6_flowspec"
    family = "vpnv4-flowspec" if afi == 1 else "vpnv6-flowspec"
    ordinary = FAMILIES["flow" if afi == 1 else "flow6"][1]
    rules = f"""policy scoped {{
term global {{ if route.family == {ordinary} {{ reject }} }}
term scoped {{ if route.family == {family} && route.ext-communities has RT:65000:1 {{
    remove ext-community RT:65000:1; add ext-community RT:65000:9
    set med 88; set next-hop self; accept
}} }}
term other {{ reject }}
}}"""
    options = f'families = ["{label}"]\ndisable_ipv4_unicast = true'
    peers = neighbor(SINK, 65000, outgoing="scoped", options=options) + neighbor(
        SOURCE, 65000, options=options
    )
    wire._NAMES[afi, 134] = family
    caps = pack("!BBHBB", 1, 4, afi, 0, 134)
    with running(root, config(root, peers, rules)) as (stack, daemon, cli):
        sink = connect(stack, daemon, SINK, 65000, [], caps)
        src = connect(stack, daemon, SOURCE, 65000, [], caps)
        expected = {}
        for n in (1, 2, 3):
            prefix, _, attrs, raw, _ = inputs("flow" if afi == 1 else "flow6", 0, n)
            nlri = wire._block(wire._admin("65000:1") + raw[1:])
            if n == 3:
                # Received VPN rules are discarded, even when the export RT matches.
                attrs["ext"].append("0002fde800000001")
                mp = pack("!HBBB", afi, 134, 0, 0) + nlri
                src.sendall(
                    wire._update(b"", wire._attributes(attrs, False) + wire._attr(128, 14, mp), b"")
                )
            else:
                cli(
                    "flowspec",
                    "add",
                    "--family",
                    label,
                    "--rd",
                    "65000:1",
                    "--route-target",
                    f"65000:{n}",
                    "--match",
                    f"dest={prefix}",
                    "--action",
                    "drop",
                )
                if n == 1:
                    expected[nlri] = dict(
                        origin=0,
                        path=[],
                        lp=100,
                        med=88,
                        hop=b"",
                        ext=["0002fde800000009", "8006000000000000"],
                    )
        settle([sink], [{}], [expected], decode, family=family)
        check(stats(cli, "export", SINK), (2, [0, 1, 1]), family)
        print("originated", family, flush=True)


def run():
    wire._NAMES[1, 133] = "flow"
    wire._NAMES[2, 133] = "flow6"
    with TemporaryDirectory() as folder:
        received_extended_hop(Path(folder))
    with TemporaryDirectory() as folder:
        evpn_external(Path(folder))
    for afi in (1, 2):
        with TemporaryDirectory() as folder:
            vpn_flow(Path(folder), afi)
    for f in FAMILIES:
        for kind in range(1, 6) if f == "evpn" else [0]:
            with TemporaryDirectory() as folder:
                trial(Path(folder), f, kind)
