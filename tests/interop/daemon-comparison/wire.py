"""BGP wire format for the comparison peers (AS4, ordinary message sizes)."""

from ipaddress import IPv4Address, IPv4Network, IPv6Network, ip_address
from struct import iter_unpack, pack, unpack

FAMILIES = {
    "v4": (1, 1),
    "v6": (2, 1),
    "lu4": (1, 4),
    "lu6": (2, 4),
    "vpn": (1, 128),
    "vpn6": (2, 128),
    "rtc": (1, 132),
    "evpn": (25, 70),
    "ls": (16388, 71),
    "lsvpn": (16388, 72),
}
_NAMES = {pair: name for name, pair in FAMILIES.items()}
_MARKER = b"\xff" * 16


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def exact(sock, size):
    """Read size bytes. MSG_WAITALL can return early on a socket with a timeout."""
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError(f"{sock.getsockname()} closed after {len(data)} of {size} bytes")
        data += part
    return data


class _Reader:
    """Each length-delimited field has its own boundary, including nested TLVs."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def __bool__(self):
        return self.pos < len(self.data)

    def take(self, size):
        start = self.pos
        self.pos += size
        _need(self.pos <= len(self.data), "truncated BGP field")
        return self.data[start : self.pos]

    def num(self, width=1):
        return int.from_bytes(self.take(width), "big")

    def block(self, width=1):
        return self.take(self.num(width))


def _block(data, width=1):
    return len(data).to_bytes(width, "big") + data


def _check_size(kind, length):
    _need(1 <= kind <= 5, "unsupported BGP message type")
    _need((0, 29, 23, 21, 19, 23)[kind] <= length <= 4096, "invalid BGP length")
    if kind in (4, 5):
        _need(length == (19 if kind == 4 else 23), "invalid KEEPALIVE or ROUTE-REFRESH")


def msg(kind, body=b""):
    """For NOTIFICATION use msg(3, bytes([code, subcode]) + data)."""
    length = 19 + len(body)
    _check_size(kind, length)
    return _MARKER + pack("!HB", length, kind) + body


def parse_msg(frame):
    _need(len(frame) >= 19 and frame[:16] == _MARKER, "invalid BGP header")
    length, kind = unpack("!HB", frame[16:19])
    _check_size(kind, length)
    _need(length == len(frame), "BGP frame length mismatch")
    return kind, frame[19:]


def open_msg(
    asn,
    rid,
    families,
    add,
    *,
    restart=0,
    restarting=False,
    forwarding=(),
    llgr=0,
    enhanced=False,
    hold=90,
    role=None,
):
    """Timers are in seconds. Either timer enables GR; forwarding sets F in both capabilities."""
    _need(type(restart) is int and 0 <= restart <= 0xFFF, "invalid GR restart time")
    _need(type(llgr) is int and 0 <= llgr <= 0xFFFFFF, "invalid LLGR stale time")
    _need(type(restarting) is bool and type(enhanced) is bool, "invalid OPEN flag")
    pairs = sorted(FAMILIES[f] for f in families)
    caps = b"".join(pack("!BBHBB", 1, 4, afi, 0, safi) for afi, safi in pairs)
    caps += b"\x02\x00\x41\x04" + pack("!I", asn)  # Route Refresh, AS4
    if role is not None:
        _need(role in range(5), "invalid BGP role")
        caps += bytes([9, 1, role])
    if add and pairs:
        caps += b"\x45" + _block(b"".join(pack("!HBB", a, s, 3) for a, s in pairs))
    if enhanced:
        caps += b"\x46\x00"
    if restart or llgr:
        # RFC 9494 §4.1 permits a zero GR restart time to skip straight to LLGR.
        forwarding = set(forwarding)
        _need(forwarding.issubset(_NAMES[p] for p in pairs), "unadvertised forwarding family")
        rows = [pack("!HBB", *p, 0x80 if _NAMES[p] in forwarding else 0) for p in pairs]
        state = pack("!H", restart | (0x8000 if restarting else 0))
        caps += b"\x40" + _block(state + b"".join(rows))
        if llgr:
            stale = llgr.to_bytes(3, "big")
            caps += b"\x47" + _block(b"".join(row + stale for row in rows))
    else:
        _need(not restarting and not forwarding, "restart flags without GR")
    header = pack("!BHH4s", 4, asn if asn <= 65535 else 23456, hold, IPv4Address(rid).packed)
    return msg(1, header + _block(b"\x02" + _block(caps)))


def parse_open(body, details=False):
    """With details, append the peer's restart and enhanced refresh capabilities."""
    _check_size(1, 19 + len(body))
    version, short_as, hold, rid, size = unpack("!BHH4sB", body[:10])
    _need(version == 4 and hold not in (1, 2), "invalid OPEN version or hold time")
    options = _Reader(body[10:])
    if size and body[10:11] == b"\xff":  # RFC 9072 extended optional parameters
        options.take(1)
        size, width = options.num(2), 2
    else:
        width = 1
    _need(size == len(options.data) - options.pos, "OPEN parameter length mismatch")
    families, family_pairs, both = set(), set(), set()
    add_path = {}
    mp = refresh_ok = enhanced = False
    asn = gr_value = role = None
    llgr_values = []
    while options:
        _need(options.num() == 2, "unsupported OPEN parameter")
        caps = _Reader(options.block(width))
        while caps:
            code, value = caps.num(), caps.block()
            if code == 1:
                _need(len(value) == 4, "invalid MP capability")
                mp = True
                pair = unpack("!HxB", value)
                family_pairs.add(pair)
                if pair in _NAMES:
                    families.add(_NAMES[pair])
            elif code == 2:
                _need(not value, "invalid Route Refresh capability")
                refresh_ok = True
            elif code == 9:
                _need(len(value) == 1 and value[0] < 5 and role is None, "invalid Role capability")
                role = value[0]
            elif code == 64:
                gr_value = value  # RFC 4724 §3: only the last instance counts.
            elif code == 65:
                _need(len(value) == 4, "invalid AS4 capability")
                remote = int.from_bytes(value, "big")
                _need(asn is None or asn == remote, "conflicting AS4 capabilities")
                asn = remote
            elif code == 69:
                _need(value and len(value) % 4 == 0, "invalid Add-Path capability")
                for afi, safi, mode in iter_unpack("!HBB", value):
                    _need(mode in (1, 2, 3), "invalid Add-Path direction")
                    if (afi, safi) in _NAMES:
                        family = _NAMES[afi, safi]
                        add_path[family] = mode
                        if mode == 3:
                            both.add(family)
            elif code == 70:
                _need(not value, "invalid Enhanced Route Refresh capability")
                enhanced = True
            elif code == 71:
                llgr_values.append(value)
    # parse_update always reads four-octet ASNs; never guess the segment width.
    _need(asn and short_as == (asn if asn <= 65535 else 23456), "missing or inconsistent AS4")
    restart, restarting = None, False
    gr, llgr = {}, {}
    if gr_value is not None:
        _need(len(gr_value) % 4 == 2, "invalid GR capability")
        state = int.from_bytes(gr_value[:2], "big")
        restart, restarting = state & 0xFFF, bool(state & 0x8000)
        for afi, safi, flags in iter_unpack("!HBB", gr_value[2:]):
            family = _NAMES.get((afi, safi))
            if family:
                preserved = bool(flags & 0x80)
                _need(gr.setdefault(family, preserved) == preserved, "conflicting GR flags")
        # RFC 9494 §§4.1, 4.2: LLGR requires GR, but their family sets may differ.
        for value in llgr_values:
            _need(len(value) % 7 == 0, "invalid LLGR capability")
            for afi, safi, stale in iter_unpack("!HBx3s", value):
                family = _NAMES.get((afi, safi))
                if family:
                    seconds = int.from_bytes(stale, "big")
                    _need(llgr.setdefault(family, seconds) == seconds, "conflicting LLGR times")
    result = asn, str(IPv4Address(rid)), families if mp else {"v4"}, both, refresh_ok
    if not details:
        return result
    extra = dict(
        restart=restart,
        restarting=restarting,
        gr=gr,
        llgr=llgr,
        enhanced=enhanced,
        hold=hold,
        add_path=add_path,
        family_pairs=sorted(family_pairs),
    )
    if role is not None:
        extra["role"] = role
    return (*result, extra)


def refresh(family, subtype=0):
    """RFC 7313: normal request (0), beginning (1), or end (2) of refresh."""
    _need(type(subtype) is int and subtype in (0, 1, 2), "invalid ROUTE-REFRESH subtype")
    afi, safi = FAMILIES[family]
    return msg(5, pack("!HBB", afi, subtype, safi))


def _attr(flags, code, value):
    if len(value) > 255:
        flags |= 0x10
    return bytes([flags, code]) + _block(value, 2 if flags & 0x10 else 1)


def _update(withdrawn, attributes, announced):
    return msg(2, _block(withdrawn, 2) + _block(attributes, 2) + announced)


def eor(family):
    attrs = b"" if family == "v4" else _attr(0x80, 15, pack("!HB", *FAMILIES[family]))
    return _update(b"", attrs, b"")


def _admin(text, subtype=0):
    """RD or Route Target, with an ASN or IPv4 administrator."""
    admin, local = text.split(":")
    if "." in admin:
        return pack("!BB4sH", 1, subtype, IPv4Address(admin).packed, int(local))
    if int(admin) > 65535:
        return pack("!BBIH", 2, subtype, int(admin), int(local))
    return pack("!BBHI", 0, subtype, int(admin), int(local))


def _read_admin(raw, subtype=0):
    _need(raw[1] == subtype and raw[0] <= 2, "unsupported RD or Route Target")
    if raw[0] == 0:
        admin, local = unpack("!HI", raw[2:])
    elif raw[0] == 1:
        admin, local = str(IPv4Address(raw[2:6])), int.from_bytes(raw[6:], "big")
    else:
        admin, local = unpack("!IH", raw[2:])
        if admin <= 65535:  # Distinct from the two-octet ASN encoding.
            return "as4:" + f"{admin}:{local}"
    return f"{admin}:{local}"


def _evpn(route):
    kind, i = map(int, route.split(":"))
    _need(1 <= kind <= 5 and 1 <= i <= 200, "unsupported EVPN route")
    rd = pack("!HHI", 0, 65000, i)
    tag = pack("!I", i)
    label = ((1000 + i) << 4).to_bytes(3, "big")
    if kind in (1, 4):
        # MAC-based ESI, with the same system MAC in the ES-Import RT.
        esi = bytes([3, 2, 0, 0, 0, 0, i, 0, 0, 1])
        if kind == 1 and i & 2:
            tag, label = b"\xff" * 4, bytes(3)  # per-ES, RFC 7432 §8.2.1
        body = rd + esi + (tag + label if kind == 1 else bytes([32, 198, 51, 100, i]))
    elif kind == 2:
        mac = bytes([2, 0, 0, 0, 0, i])
        body = rd + bytes(10) + tag + b"\x30" + mac + bytes([32, 192, 0, 2, i]) + label
    elif kind == 3:
        body = rd + tag + bytes([32, 198, 51, 100, i])
    else:
        body = rd + bytes(10) + tag + bytes([24, 10, 5, i, 0]) + bytes(4) + label
    return bytes([kind]) + _block(body)


def _nlri(family, route, withdrawing):
    if family == "evpn":
        return _evpn(route)
    if family in ("ls", "lsvpn"):
        # RFC 9552 §5.2: the RD, if present, is inside the NLRI length.
        raw = bytes.fromhex(route)
        _need(len(raw) >= 4 and int.from_bytes(raw[2:4], "big") == len(raw) - 4, "invalid LS NLRI")
        _need(family != "lsvpn" or len(raw) >= 12, "missing LS VPN RD")
        return raw
    if family == "rtc":
        if route == "*":
            return b"\x00"
        origin, rt = route.split("|")
        return pack("!BI", 96, int(origin)) + _admin(rt, 2)
    afi, safi = FAMILIES[family]
    header = b""
    if safi == 128:
        rd, route = route.split("|", 1)
        header = _admin(rd)
    if safi in (4, 128):
        label, route = route.split("|")
        # RFC 8277 §2.4: the compatibility field replaces the whole label stack.
        word = 0x800000 if withdrawing else (int(label) << 4) | 1
        header = word.to_bytes(3, "big") + header
    net = (IPv6Network if afi == 2 else IPv4Network)(route)
    bits = net.prefixlen
    return bytes([bits + 8 * len(header)]) + header + net.network_address.packed[: (bits + 7) // 8]


def _routes(family, rows, add, withdrawing):
    data = bytearray()
    for route, path_id in rows:
        if add:
            data.extend(pack("!I", path_id))
        else:
            _need(path_id == 0, "path ID without Add-Path")
        data.extend(_nlri(family, route, withdrawing))
    return bytes(data)


def _as_path(path, aset):
    data = bytearray()
    for start in range(0, len(path), 255):
        chunk = path[start : start + 255]
        data.extend(pack(f"!BB{len(chunk)}I", 2, len(chunk), *chunk))
    if aset:
        _need(len(aset) <= 255, "AS_SET cannot be split")
        data.extend(pack(f"!BB{len(aset)}I", 1, len(aset), *aset))
    return bytes(data)


_FLAGS = {
    1: 0x40,
    2: 0x40,
    3: 0x40,
    4: 0x80,
    5: 0x40,
    8: 0xC0,
    9: 0x80,
    10: 0x80,
    14: 0x80,
    15: 0x80,
    16: 0xC0,
    32: 0xC0,
}
_FIELDS = {
    "origin",
    "path",
    "aset",
    "nh",
    "med",
    "lp",
    "comm",
    "oid",
    "cluster",
    "ext",
    "large",
    "unknown",
}


def _attributes(attrs, classic):
    _need(attrs.keys() <= _FIELDS, "unsupported attribute name")
    _need(attrs["origin"] in (0, 1, 2), "invalid ORIGIN")
    values = {1: bytes([attrs["origin"]]), 2: _as_path(attrs["path"], attrs.get("aset"))}
    if classic:
        values[3] = IPv4Address(attrs["nh"]).packed
    for code, name in ((4, "med"), (5, "lp")):
        if name in attrs:
            values[code] = pack("!I", attrs[name])
    if attrs.get("comm"):
        values[8] = b"".join(pack("!I", c) for c in attrs["comm"])
    if "oid" in attrs:
        values[9] = IPv4Address(attrs["oid"]).packed
    if attrs.get("cluster"):
        values[10] = b"".join(IPv4Address(c).packed for c in attrs["cluster"])
    if attrs.get("ext"):
        _need(all(len(c) == 16 for c in attrs["ext"]), "invalid extended community")
        values[16] = b"".join(bytes.fromhex(c) for c in attrs["ext"])
        _need(len(values[16]) == 8 * len(attrs["ext"]), "invalid extended community")
    if attrs.get("large"):
        values[32] = b"".join(pack("!III", *c) for c in attrs["large"])
    encoded = bytearray()
    for code, value in values.items():
        encoded.extend(_attr(_FLAGS[code], code, value))
    seen = set(_FLAGS)
    for flags, code, value in attrs.get("unknown", ()):
        _need(code not in seen, "duplicate or typed attribute in unknown")
        seen.add(code)
        encoded.extend(_attr(flags, code, bytes.fromhex(value)))
    return bytes(encoded)


def update(family, announce, withdraw, attrs, add=False):
    pair = FAMILIES[family]
    gone = _routes(family, withdraw, add, True)
    came = _routes(family, announce, add, False)
    if not gone and not came:
        return eor(family)
    common = _attributes(attrs, family == "v4") if came else b""
    if family == "v4":
        return _update(gone, common, came)
    af = pack("!HB", *pair)
    mp = b""
    if came:
        nh = ip_address(attrs["nh"]).packed
        _need(pair[0] != 2 or len(nh) == 16, "IPv6 next hop required")
        if family in ("vpn", "vpn6", "lsvpn"):
            nh = bytes(8) + nh
        mp = _attr(0x80, 14, af + _block(nh) + b"\x00" + came)
    if gone:
        mp += _attr(0x80, 15, af + gone)
    return _update(b"", mp + common, b"")


def _read_evpn(reader, attrs):
    kind, body = reader.num(), reader.block()
    # For A-D and ES the ESI is part of the key (RFC 7432 §§7.1, 7.4).
    if kind == 1:
        _need(len(body) == 25, "invalid EVPN Type 1")
        if attrs is not None:
            attrs = dict(attrs, labels=[int.from_bytes(body[-3:], "big")])
        return "1:" + body[:-3].hex(), attrs
    if kind == 4:
        _need(len(body) in (23, 35) and body[18] == (len(body) - 19) * 8, "invalid EVPN Type 4")
        return "4:" + body.hex(), attrs
    # Labels, ESI and gateway can be zeroed in withdrawals. Keep them on the
    # path, not in the table key (RFC 7432 sections 7.2-3, RFC 9136 section 3).
    if kind == 3:
        _need(len(body) in (17, 29) and body[12] == (len(body) - 13) * 8, "invalid EVPN Type 3")
        return "3:" + body.hex(), attrs
    if kind == 2:
        _need(
            len(body) >= 33 and body[22] == 48 and body[29] in (0, 32, 128), "invalid EVPN Type 2"
        )
        end = 30 + body[29] // 8
        _need(len(body) - end in (3, 6), "invalid EVPN Type 2 labels")
    elif kind == 5:
        _need(len(body) in (34, 58), "invalid EVPN Type 5 length")
        width = (len(body) - 26) // 2
        _need(body[22] <= width * 8, "invalid EVPN Type 5 prefix length")
        end = 23 + width
    else:
        raise ValueError(f"unsupported EVPN type {kind}")
    if attrs is not None:
        attrs = dict(attrs, esi=body[8:18].hex())
        if kind == 5:
            attrs["gw"] = str(ip_address(body[end:-3]))
        labels = body[end:] if kind == 2 else body[-3:]
        attrs["labels"] = [int.from_bytes(label, "big") for (label,) in iter_unpack("!3s", labels)]
    return f"{kind}:" + (body[:8] + body[18:end]).hex(), attrs


def _read_route(reader, family, attrs):
    if family == "evpn":
        return _read_evpn(reader, attrs)
    if family in ("ls", "lsvpn"):
        start = reader.pos
        reader.take(2)  # Type
        size = reader.num(2)
        _need(family != "lsvpn" or size >= 8, "missing LS VPN RD")
        reader.take(size)
        return reader.data[start : reader.pos].hex(), attrs
    bits = reader.num()
    if family == "rtc":
        if not bits:
            return "*", attrs
        _need(bits == 96, "only full RT memberships and default are supported")
        return f"{reader.num(4)}|{_read_admin(reader.take(8), 2)}", attrs
    afi, safi = FAMILIES[family]
    width, network = (16, IPv6Network) if afi == 2 else (4, IPv4Network)
    prefix = ""
    if safi in (4, 128):
        bits -= 88 if safi == 128 else 24
        _need(0 <= bits <= width * 8, "invalid single-label NLRI length")
        word = reader.num(3)
        if attrs is not None:
            # No Multiple Labels capability: ignore Rsrv and S (RFC 8277 §2.2).
            attrs = dict(attrs, label=word >> 4)
        if safi == 128:
            prefix = _read_admin(reader.take(8)) + "|"
    else:
        _need(bits <= width * 8, "invalid unicast prefix length")
    address = reader.take((bits + 7) // 8).ljust(width, b"\x00")
    return prefix + str(network((address, bits), strict=False)), attrs


def _read_routes(reader, family, attrs, add):
    while reader:
        path_id = reader.num(4) if add else 0
        key, values = _read_route(reader, family, attrs)
        yield family, key, path_id, values


def _read_path(value, attrs):
    reader = _Reader(value)
    attrs["path"] = []
    while reader:
        kind, count = reader.num(), reader.num()
        _need(
            count and kind in (1, 2) and "aset" not in attrs,
            "expected AS_SEQUENCEs and at most one final AS_SET",
        )
        members = unpack(f"!{count}I", reader.take(count * 4))
        if kind == 2:
            attrs["path"].extend(members)
        else:
            attrs["aset"] = sorted(members)


def _read_attrs(reader):
    attrs, mp, seen = {}, {}, set()
    while reader:
        flags, code = reader.num(), reader.num()
        value = reader.block(2 if flags & 0x10 else 1)
        _need(code not in seen, f"duplicate attribute {code}")
        seen.add(code)
        if code not in _FLAGS:
            # Extended Length only describes how the sender packed the length.
            flags &= ~0x10
            if code == 29:
                _need(flags == 0x80, "invalid BGP-LS attribute flags")
            attrs.setdefault("unknown", []).append([flags, code, value.hex()])
            continue
        expected = _FLAGS[code]
        _need(
            flags & ~(0x30 if expected == 0xC0 else 0x10) == expected,
            f"invalid flags on attribute {code}",
        )
        if flags & 0x20:
            attrs.setdefault("partial", []).append(code)
        if code == 1:
            _need(len(value) == 1 and value[0] <= 2, "invalid ORIGIN")
            attrs["origin"] = value[0]
        elif code == 2:
            _read_path(value, attrs)
        elif code in (3, 9):
            attrs["nh" if code == 3 else "oid"] = str(IPv4Address(value))
        elif code in (4, 5):
            _need(len(value) == 4, "invalid MED or LOCAL_PREF length")
            attrs["med" if code == 4 else "lp"] = int.from_bytes(value, "big")
        elif code in (14, 15):
            data = _Reader(value)
            pair = data.num(2), data.num()
            _need(pair in _NAMES, f"unsupported MP family {pair}")
            mp[code] = _NAMES[pair], data
        else:
            width = {8: 4, 10: 4, 16: 8, 32: 12}[code]
            _need(value and len(value) % width == 0, f"invalid length on attribute {code}")
            if code == 8:
                attrs["comm"] = sorted(c for (c,) in iter_unpack("!I", value))
            elif code == 10:
                attrs["cluster"] = [str(IPv4Address(c)) for (c,) in iter_unpack("!4s", value)]
            elif code == 16:
                attrs["ext"] = sorted(c.hex() for (c,) in iter_unpack("!8s", value))
            else:
                attrs["large"] = sorted(list(c) for c in iter_unpack("!III", value))
    for name in ("unknown", "partial"):
        if name in attrs:
            attrs[name].sort()
    return attrs, mp


def _read_hop(family, data):
    raw = data.block()
    _need(data.num() == 0, "nonzero MP_REACH reserved byte")
    if family in ("vpn", "vpn6", "lsvpn"):
        # RFC 9552 §5.5 prepends one RD to the pair, RFC 4659 §3.2.1 one per hop.
        sizes = (12, 24, 40) if family == "lsvpn" else (12, 24, 48)
        _need(len(raw) in sizes and raw[:8] == bytes(8), "invalid VPN next hop")
        if len(raw) == 48:
            _need(raw[24:32] == bytes(8), "invalid VPN link-local RD")
            raw = raw[8:24] + raw[32:]
        else:
            raw = raw[8:]
    _need(len(raw) in (4, 16, 32), "invalid MP next hop")
    _need(FAMILIES[family][0] != 2 or len(raw) != 4, "IPv6 next hop required")
    _need(family != "evpn" or len(raw) != 32, "invalid EVPN next hop")
    hop = {"nh": str(ip_address(raw[:16]))}
    if len(raw) == 32:
        hop["nh_ll"] = str(ip_address(raw[16:]))
    return hop


def parse_update(body, add=False):
    """Return withdrawals first, then announcements. Treat shared attrs as read-only.

    BGP-LS keys are the entire NLRI in hex, including type, length and any RD.
    Labeled unicast keys are prefixes, VPN keys RD|prefix; labels are 20-bit
    path values rather than part of either key. EVPN keys are type:hex
    of the identifying fields; labels are the full 24-bit words (also for VNIs).
    Path IDs are unmodified, or zero without Add-Path. Only an EOR has key ''.
    """
    _check_size(2, 19 + len(body))
    data = _Reader(body)
    withdrawn = _Reader(data.block(2))
    attrs, mp = _read_attrs(_Reader(data.block(2)))
    if not withdrawn and not data and not attrs and not mp:
        return [("v4", "", 0, None)]
    rows = list(_read_routes(withdrawn, "v4", None, add))
    if 15 in mp:
        family, gone = mp[15]
        if not gone:
            _need(not rows and not data and not attrs and 14 not in mp, "mixed MP End-of-RIB")
            return [(family, "", 0, None)]
        rows.extend(_read_routes(gone, family, None, add))
    if data or 14 in mp:
        _need("origin" in attrs and "path" in attrs, "missing ORIGIN or AS_PATH")
    if data:
        _need("nh" in attrs, "missing IPv4 NEXT_HOP")
        rows.extend(_read_routes(data, "v4", attrs, add))
    if 14 in mp:
        family, came = mp[14]
        hop = _read_hop(family, came)
        _need(came, "empty MP_REACH")
        if "nh" in attrs:
            hop["classic_nh"] = attrs["nh"]
        rows.extend(_read_routes(came, family, attrs | hop, add))
    _need(rows, "UPDATE without NLRI or End-of-RIB")
    return rows
