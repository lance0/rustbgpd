"""MP families on peers 7, 8 and 9: VPN/labeled/EVPN, default RTC and FlowSpec."""

from ipaddress import IPv4Network
from struct import pack

import wire
from orr import LINKS, NODES, _tlv

wire.FAMILIES["flow"] = (1, 133)
wire._NAMES[(1, 133)] = "flow"


def _es_import(route):
    """ES-Import Route Target derived from the MAC-based ESI in a Type 4 NLRI."""
    raw = wire._evpn(route)
    # Type and length (2 bytes), RD (8 bytes), then the 10-byte ESI.
    esi = raw[10:20]
    if esi[0] != 3:
        raise ValueError(f"ES-Import needs a MAC-based ESI, got {esi.hex()}")
    return (b"\x06\x02" + esi[1:7]).hex()


RT = "0002fde800000001"
ES_ROUTE = "4:5"
DROP = "8006000000000000"
TAG = 65000 << 16 | 666
_NUMERIC = {3, 4, 5, 6, 7, 8, 10, 11, 13}
_NUMERIC_HEX = _NUMERIC


def _flow_nlri(key):
    """Encode the readable rule key, e.g. 1:10.91.0.0/24|3:==6."""
    components = bytearray()
    for part in key.split("|"):
        kind, value = part.split(":", 1)
        kind = int(kind)
        if kind in (1, 2):
            net = IPv4Network(value)
            raw = net.network_address.packed[: (net.prefixlen + 7) // 8]
            components += bytes([kind, net.prefixlen]) + raw
        elif kind in _NUMERIC:
            if not value.startswith("=="):
                raise ValueError(f"unsupported FlowSpec numeric term {value}")
            number = int(value[2:], 0)
            width = 0 if number < 256 else 1 if number < 65536 else 2 if number < 2**32 else 3
            op = 0x80 | (width << 4) | 0x01
            components += bytes([kind, op]) + number.to_bytes(1 << width, "big")
        else:
            raise ValueError(f"unsupported FlowSpec component {kind}")
    body = bytes(components)
    if not body or len(body) > 4095:
        raise ValueError("invalid FlowSpec NLRI length")
    if len(body) < 240:
        return bytes([len(body)]) + body
    return (0xF000 | len(body)).to_bytes(2, "big") + body


def _flow_key(raw):
    """Decode one FlowSpec rule body into its readable key form."""
    parts, pos = [], 0
    while pos < len(raw):
        kind = raw[pos]
        pos += 1
        if kind in (1, 2):
            bits = raw[pos]
            pos += 1
            size = (bits + 7) // 8
            address = raw[pos : pos + size].ljust(4, b"\x00")
            pos += size
            parts.append(f"{kind}:{IPv4Network((address, bits), strict=False)}")
        elif kind in _NUMERIC:
            op = raw[pos]
            pos += 1
            width = 1 << ((op >> 4) & 3)
            if not op & 0x80 or op & 0x40 or (op & 0x0F) != 1:
                raise ValueError("unsupported FlowSpec numeric operator")
            value = int.from_bytes(raw[pos : pos + width], "big")
            pos += width
            parts.append(f"{kind}:=={value}")
        else:
            raise ValueError(f"unsupported FlowSpec component {kind}")
    if pos != len(raw):
        raise ValueError("truncated FlowSpec component")
    return "|".join(parts)


def _split_flow(data):
    rows, pos = [], 0
    while pos < len(data):
        if data[pos] >= 240:
            if pos + 2 > len(data):
                raise ValueError("truncated FlowSpec length")
            length = int.from_bytes(data[pos : pos + 2], "big") & 0x0FFF
            pos += 2
        else:
            length = data[pos]
            pos += 1
        if not length or pos + length > len(data):
            raise ValueError("truncated or empty FlowSpec NLRI")
        rows.append(_flow_key(data[pos : pos + length]))
        pos += length
    return rows


def flow_update(key, attrs_or_None):
    """Return a BGP UPDATE frame for a FlowSpec announcement or withdrawal."""
    if key == "" and attrs_or_None is None:
        return wire.eor("flow")
    nlri = _flow_nlri(key)
    if attrs_or_None is None:
        mp = wire._attr(0x80, 15, pack("!HB", 1, 133) + nlri)
        return wire._update(b"", mp, b"")
    common = wire._attributes(attrs_or_None, False)
    mp = wire._attr(0x80, 14, pack("!HBBB", 1, 133, 0, 0) + nlri)
    return wire._update(b"", mp + common, b"")


def flow_parse(body):
    """Return parse_update rows for FlowSpec, or None for any other UPDATE."""
    wire._check_size(2, 19 + len(body))
    data = wire._Reader(body)
    withdrawn = data.block(2)
    attrs, mp = wire._read_attrs(wire._Reader(data.block(2)))
    if not any(family == "flow" for family, _ in mp.values()):
        return None
    rows = []
    if 15 in mp:
        family, gone = mp[15]
        if family != "flow":
            return None
        nlri = gone.data[gone.pos :]
        if not nlri:
            wire._need(
                not withdrawn and not data and not attrs and 14 not in mp, "mixed flow EOR"
            )
            return [("flow", "", 0, None)]
        wire._need(not withdrawn and not data, "mixed flow withdrawal")
        rows.extend(("flow", key, 0, None) for key in _split_flow(nlri))
    if 14 in mp:
        family, came = mp[14]
        if family != "flow":
            return None
        wire._need(not withdrawn and not data, "mixed flow announcement")
        wire._need("origin" in attrs and "path" in attrs, "missing ORIGIN or AS_PATH")
        hop = came.take(came.num())
        wire._need(not hop, "FlowSpec next hop must be empty")
        wire._need(came.num() == 0, "nonzero FlowSpec reserved byte")
        nlri = came.data[came.pos :]
        wire._need(nlri, "empty flow MP_REACH")
        rows.extend(("flow", key, 0, attrs) for key in _split_flow(nlri))
    wire._need(rows, "UPDATE without flow NLRI")
    return rows


def flow_key(entry):
    """Build the same key from an API FlowSpecRouteEntry or component iterable."""
    components = getattr(entry, "components", entry)
    return "|".join(
        f"{c.type}:{c.prefix if c.type in (1, 2) else c.value}" for c in components
    )


def _check_es_import(route, attrs):
    if not route.startswith("4:"):
        return
    want = _es_import(route)
    got = sorted(c.lower() for c in attrs.get("ext", ()) if c.lower().startswith("0602"))
    if got != [want]:
        raise ValueError(f"Type 4 ES-Import {got} does not match ESI {want}")


def _canonical(family, send_key, send_attrs):
    if family == "evpn":
        _check_es_import(send_key, send_attrs)
    frame = wire.update(family, [(send_key, 0)], [], send_attrs)
    return wire.parse_update(frame[19:])[0]


def _route(i, path, **extra):
    return dict(dict(origin=0, path=path, lp=100, nh=f"192.0.2.{i}"), **extra)


def special(s):
    """Populate s.sent[7], s.sent[8] and s.sent[9] with canonical MP routes."""
    present = set(s.sent)
    for peer in (7, 8, 9):
        if peer in present:
            s.sent.setdefault(peer, {})
    path_a, path_b = [65400], [65400, 65401]
    if 10 in present:
        for edge, cost in [('xb', 1), ('xc', 20)]:
            for direction in (edge, edge[::-1]):
                metric = _tlv(1095, pack('!H', cost)).hex()
                s.sent[10]['ls', LINKS[direction], 0] = _route(10, [], unknown=[[128, 29, metric]])
    for i, exit_node in [(7, 'c'), (9, 'b')]:
        if i in present:
            s.sent[i]['v4', '10.60.0.0/24', 0] = dict(origin=0, path=path_a, lp=100, nh=NODES[exit_node])

    # Peer 7: VPNv4/v6, labeled unicast and EVPN types 1-5.
    routes7 = [
        ("vpn", "65000:1|100|10.81.0.0/24", _route(7, path_a, ext=[RT], comm=[TAG])),
        ("vpn", "65000:1|101|10.81.1.0/24", _route(7, path_b, ext=[RT])),
        ("vpn6", "65000:2|100|2001:db8:810::/64", _route(7, path_a, nh='2001:db8::7', ext=[RT], comm=[TAG])),
        ("vpn6", "65000:2|101|2001:db8:811::/64", _route(7, path_b, nh='2001:db8::7', ext=[RT])),
        ("lu4", "200|10.82.0.0/24", _route(7, path_a, comm=[TAG])),
        ("lu4", "201|10.82.1.0/24", _route(7, path_b)),
        ("lu6", "200|2001:db8:820::/64", _route(7, path_a, nh='2001:db8::7', comm=[TAG])),
        ("lu6", "201|2001:db8:821::/64", _route(7, path_b, nh='2001:db8::7')),
        ("evpn", "1:1", _route(7, path_a, ext=[RT], comm=[TAG])),
        ("evpn", "1:2", _route(7, path_b, ext=[RT])),
        ("evpn", "2:3", _route(7, path_a, ext=[RT], comm=[TAG])),
        ("evpn", "3:4", _route(7, path_b, ext=[RT], comm=[TAG])),
        ("evpn", ES_ROUTE, _route(7, path_a, ext=[RT, _es_import(ES_ROUTE)], comm=[TAG])),
        ("evpn", "5:6", _route(7, path_b, ext=[RT], comm=[TAG])),
        ("rtc", "*", _route(7, path_a)),
    ]
    # Peer 8: RT default plus overlapping and distinct MP routes.
    routes8 = [
        ("vpn", "65000:1|102|10.81.0.0/24", _route(8, path_b, ext=[RT])),
        ("vpn6", "65000:2|103|2001:db8:812::/64", _route(8, path_b, nh='2001:db8::8', ext=[RT])),
        ("lu4", "210|10.82.2.0/24", _route(8, path_a)),
        ("lu6", "210|2001:db8:822::/64", _route(8, path_a, nh='2001:db8::8')),
        ("evpn", "2:8", _route(8, path_b, ext=[RT])),
        ("evpn", "5:9", _route(8, path_a, ext=[RT])),
        ("rtc", "*", _route(8, path_a)),
    ]
    # Peer 9: IPv4 FlowSpec rules.
    routes9 = [
        ("flow", "1:10.91.0.0/24", dict(origin=0, path=path_a, lp=100, ext=[DROP])),
        ("flow", "1:10.91.1.0/24|3:==6", dict(origin=0, path=path_b, lp=100, ext=[DROP])),
        (
            "flow",
            "1:10.91.2.0/24|3:==17|5:==53",
            dict(origin=0, path=path_a, lp=100, ext=[DROP]),
        ),
    ]
    for peer, routes in ((7, routes7), (8, routes8), (9, routes9)):
        if peer not in present:
            continue
        for family, send_key, send_attrs in routes:
            if family == "flow":
                frame = flow_update(send_key, send_attrs)
                row = flow_parse(frame[19:])[0]
            else:
                row = _canonical(family, send_key, send_attrs)
            _, key, pid, attrs = row
            s.sent[peer][(family, key, pid)] = attrs
