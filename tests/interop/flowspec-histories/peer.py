"""Independent loopback BGP receiver/source for the FlowSpec histories.

Decodes UPDATE bytes with tests/interop/daemon-comparison/wire.py plus the
RFC 4271/4760/8955/8956 NLRI grammar here. It does not share daemon code.
"""

import select
import socket
import time
from ipaddress import IPv4Address
from pathlib import Path
from struct import iter_unpack, unpack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "daemon-comparison"))
import wire

# AddressFamily enum values used by the FlowSpec controller role.
IPV4_UNICAST = 1
IPV6_UNICAST = 2
IPV4_FLOWSPEC = 3
IPV6_FLOWSPEC = 4

PAIRS = {
    IPV4_UNICAST: (1, 1),
    IPV6_UNICAST: (2, 1),
    IPV4_FLOWSPEC: (1, 133),
    IPV6_FLOWSPEC: (2, 133),
}
BY_PAIR = {pair: family for family, pair in PAIRS.items()}
WIRE_NAMES = {
    IPV4_UNICAST: "v4",
    IPV6_UNICAST: "v6",
    IPV4_FLOWSPEC: "fs4",
    IPV6_FLOWSPEC: "fs6",
}
CONFIG_NAMES = {
    IPV4_UNICAST: "ipv4_unicast",
    IPV6_UNICAST: "ipv6_unicast",
    IPV4_FLOWSPEC: "ipv4_flowspec",
    IPV6_FLOWSPEC: "ipv6_flowspec",
}
wire.FAMILIES.update({"fs4": (1, 133), "fs6": (2, 133)})
wire._NAMES.update({(1, 133): "fs4", (2, 133): "fs6"})


def family_check(family):
    assert family in PAIRS, family


def noun(reader, width=1):
    return int.from_bytes(reader.take(width), "big")


def parse_attrs(block):
    """Return (raw_by_code, decoded, order) for one UPDATE attribute block."""
    raw = {}
    order = []
    reader = wire._Reader(block)
    while reader:
        flags = noun(reader)
        code = noun(reader)
        length = noun(reader, 2) if flags & 0x10 else noun(reader)
        value = reader.take(length)
        order.append(code)
        raw[code] = value
    decoded = {"order": order, "raw": raw}
    if 1 in raw:
        decoded["origin"] = raw[1][0]
    if 2 in raw:
        segments = []
        pos = 0
        data = raw[2]
        while pos < len(data):
            kind, count = data[pos], data[pos + 1]
            pos += 2
            width = 4 if len(data[pos:]) >= count * 4 else 2
            values = []
            for _ in range(count):
                values.append(int.from_bytes(data[pos : pos + width], "big"))
                pos += width
            segments.append((kind, values))
        decoded["as_path"] = segments
    if 3 in raw:
        assert len(raw[3]) == 4, raw[3]
        decoded["next_hop"] = str(IPv4Address(raw[3]))
    if 4 in raw:
        decoded["med"] = noun(wire._Reader(raw[4]), 4)
    if 5 in raw:
        decoded["local_pref"] = noun(wire._Reader(raw[5]), 4)
    if 8 in raw:
        assert len(raw[8]) % 4 == 0, raw[8]
        decoded["communities"] = list(iter_unpack("!I", raw[8]))
        decoded["communities"] = [v for (v,) in decoded["communities"]]
    if 16 in raw:
        decoded["extended_communities"] = [
            raw[16][pos : pos + 8] for pos in range(0, len(raw[16]), 8)
        ]
    if 25 in raw:
        decoded["ipv6_extended_communities"] = [
            raw[25][pos : pos + 20] for pos in range(0, len(raw[25]), 20)
        ]
    if 32 in raw:
        decoded["large_communities"] = [
            tuple(int.from_bytes(v, "big") for v in (raw[32][pos : pos + 4],
                 raw[32][pos + 4 : pos + 8], raw[32][pos + 8 : pos + 12]))
            for pos in range(0, len(raw[32]), 12)
        ]
    if 14 in raw:
        mp = wire._Reader(raw[14])
        afi, safi = noun(mp, 2), noun(mp)
        nh_len = noun(mp)
        nh = mp.take(nh_len)
        reserved = noun(mp)
        assert reserved == 0, ("MP_REACH reserved", reserved)
        decoded["mp_reach"] = {"afi": afi, "safi": safi, "next_hop": nh.hex()}
    if 15 in raw:
        mp = wire._Reader(raw[15])
        afi, safi = noun(mp, 2), noun(mp)
        decoded["mp_unreach"] = {"afi": afi, "safi": safi}
    # Independent RFC 8955/8956/10085 action decode from extended communities.
    actions = []
    for ec in decoded.get("extended_communities", []):
        high = int.from_bytes(ec[0:2], "big")
        subtype = ec[1]
        if high == 0x8006 and subtype == 0x06:
            actions.append(("rate_bytes", unpack("!f", ec[4:8])[0]))
        elif high == 0x800C:
            actions.append(("rate_packets", unpack("!f", ec[4:8])[0]))
        elif high == 0x8007 and subtype == 0x07:
            actions.append(("traffic_action", ec[7]))
        elif high == 0x8009 and subtype == 0x09:
            actions.append(("marking", ec[7] & 0x3F, ec[7] >> 6))
        elif (high & 0xFF00) in (0x8000, 0x8100, 0x8200) and subtype == 0x08:
            actions.append(("redirect_ec", ec.hex()))
    for ec in decoded.get("ipv6_extended_communities", []):
        if ec[1] == 0x0C:
            actions.append(("ipv6_target", ec.hex()))
    decoded["actions"] = actions
    return decoded


def _flowspec_nlri(reader):
    first = noun(reader)
    if first < 240:
        size = first
    else:
        size = (first - 240) * 256 + noun(reader)
    return reader.take(size)


def _prefix_nlri(reader):
    bits = noun(reader)
    size = (bits + 7) // 8
    return bytes([bits]) + reader.take(size)


def parse_nlri(reader, family, add_path=False):
    out = []
    while reader:
        if add_path:
            noun(reader, 4)
        if family in (IPV4_FLOWSPEC, IPV6_FLOWSPEC):
            out.append(_flowspec_nlri(reader))
        else:
            out.append(_prefix_nlri(reader))
    return out


def update_key(family, raw_nlri):
    return (family, raw_nlri)


class Peer:
    def __init__(self, address, families, log, *, restart=30, enhanced=True, hold=90):
        self.address = address
        self.families = tuple(families)
        for family in self.families:
            family_check(family)
        self.log = log
        self.restart = restart
        self.enhanced = enhanced
        self.hold = hold
        self.sock = None
        self.connected = False
        self.table = {}
        self.eor = set()
        self.refreshing = None
        self.updates_seen = 0
        self.notifications = []
        self.daemon_open = None
        self.last = 0.0
        self.close_reason = None

    # --------------------------------------------------------------- transport
    def _read(self):
        assert self.sock is not None
        head = b""
        while len(head) < 19:
            part = self.sock.recv(19 - len(head))
            if not part:
                raise EOFError(self.address)
            head += part
        length = int.from_bytes(head[16:18], "big")
        body = b""
        while len(body) < length - 19:
            part = self.sock.recv(length - 19 - len(body))
            if not part:
                raise EOFError(self.address)
            body += part
        kind, body = wire.parse_msg(head + body)
        if kind == 2:
            self.updates_seen += 1
            self.log.write(f"{self.address} {(head + body).hex()}\n")
            self.log.flush()
        return kind, body

    def connect(self, port, *, eor=True, timeout=5):
        deadline = time.monotonic() + timeout
        names = [WIRE_NAMES[f] for f in self.families]
        while True:
            self.table.clear()
            self.eor.clear()
            self.refreshing = None
            try:
                self.sock = socket.create_connection(("127.0.0.1", port), 4, (self.address, 0))
                self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.sock.sendall(wire.open_msg(64512, self.address, names, False,
                                                restart=self.restart, hold=self.hold,
                                                enhanced=self.enhanced))
                kind, body = self._read()
                if kind != 1:
                    raise AssertionError(("expected OPEN", kind, body[:20]))
                asn, _, offered, _, refresh, caps = wire.parse_open(body, details=True)
                assert asn == 64512 and refresh, (asn, refresh)
                assert offered >= set(names), (offered, names)
                if self.enhanced:
                    assert caps["enhanced"], caps
                self.daemon_open = caps
                assert self._read()[0] == 4
                blob = wire.msg(4) + (b"".join(wire.eor(f) for f in names) if eor else b"")
                self.sock.sendall(blob)
                self.connected = True
                self.notifications = []
                self.last = time.monotonic()
                self.close_reason = None
                return
            except (OSError, EOFError, ConnectionResetError, AssertionError):
                if self.sock:
                    self.sock.close()
                    self.sock = None
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None
        self.connected = False
        self.table.clear()
        self.eor.clear()

    def leave(self, cease):
        assert self.sock is not None
        if cease:
            self.sock.sendall(wire.msg(3, bytes([6, 2])))
        self.close()
        self.notifications = []

    def stopped(self, without_notification):
        """Daemon stops: expected notification mode was announced beforehand."""
        assert self.sock is not None
        self.updates_seen = 0
        try:
            while True:
                kind, body = self._read()
                if kind == 3:
                    assert not without_notification, (
                        "unexpected Cease on prepared restart", body.hex())
                    assert body[0] == 6, body.hex()
                    self.notifications.append(body)
                    break
                if kind == 2:
                    self._update(body)
        except EOFError:
            assert without_notification, "missing Cease on daemon stop"
        self.close()

    # ------------------------------------------------------------------ frames
    def send_update(self, family, announce=(), withdraw=(), attrs=None, add=False):
        assert self.sock is not None
        family_check(family)
        attrs = attrs or {"origin": 0, "path": [], "nh": "192.0.2.1"}
        age = time.monotonic()
        self.sock.sendall(wire.update(WIRE_NAMES[family], list(announce), list(withdraw), attrs, add))
        self.last = age

    def refresh(self, family, subtype=0):
        assert self.sock is not None
        self.refreshing = (family, 1)
        self.sock.sendall(wire.refresh(WIRE_NAMES[family], subtype))

    def _update(self, body):
        packet = wire._Reader(body)
        withdrawn = packet.block(2)
        attributes = packet.block(2)
        tail = packet.data[packet.pos :]
        if withdrawn:
            family = IPV4_UNICAST
            for raw in parse_nlri(wire._Reader(withdrawn), family):
                self.table.pop(update_key(family, raw), None)
        attrs = parse_attrs(attributes) if attributes else {"order": [], "raw": {}}
        reach = attrs.get("mp_reach")
        unreach = attrs.get("mp_unreach")
        if unreach:
            family = BY_PAIR[unreach["afi"], unreach["safi"]]
            # Empty MP_UNREACH is the family End-of-RIB marker.
            mp = wire._Reader(attrs["raw"][15])
            noun(mp, 3)
            if not mp:
                self.eor.add(family)
            else:
                for raw in parse_nlri(mp, family):
                    self.table.pop(update_key(family, raw), None)
        if reach:
            family = BY_PAIR[reach["afi"], reach["safi"]]
            mp = wire._Reader(attrs["raw"][14])
            noun(mp, 3)
            nh_len = noun(mp)
            mp.take(nh_len)
            assert noun(mp) == 0
            nlr = parse_nlri(mp, family)
            if not nlr:
                self.eor.add(family)
            for raw in nlr:
                self.table[update_key(family, raw)] = attrs
        if tail:
            family = IPV4_UNICAST
            for raw in parse_nlri(wire._Reader(tail), family):
                self.table[update_key(family, raw)] = attrs
        if not withdrawn and not attributes and not reach and not unreach and not tail:
            # Classic IPv4 End-of-RIB: a header with empty fields.
            self.eor.add(IPV4_UNICAST)

    def drain(self):
        if not self.sock:
            return
        if time.monotonic() - self.last > 20:
            try:
                self.sock.sendall(wire.msg(4))
            except OSError:
                self.close()
                return
            self.last = time.monotonic()
        while True:
            if not select.select([self.sock], [], [], 0)[0]:
                return
            try:
                kind, body = self._read()
            except (EOFError, ConnectionResetError):
                self.connected = False
                return
            if kind == 2:
                self._update(body)
            elif kind == 3:
                self.notifications.append(body)
                self.connected = False
            elif kind == 5:
                afi, subtype, safi = unpack("!HBB", body)
                family = BY_PAIR[afi, safi]
                if subtype == 1:
                    self.refreshing = (family, 2)
                elif subtype == 2:
                    self.refreshing = None
            else:
                assert kind == 4, (kind, body)

    def pending(self):
        return self.sock is not None and bool(select.select([self.sock], [], [], 0)[0])
