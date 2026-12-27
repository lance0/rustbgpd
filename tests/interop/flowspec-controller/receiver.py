"""A receiving iBGP peer. Keep the table keyed by the actual NLRI bytes."""

import select
import socket
import sys
import time
from pathlib import Path
from struct import unpack

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'daemon-comparison'))
import wire

PAIRS = {3: (1, 133), 4: (2, 133), 13: (1, 134), 14: (2, 134)}
FAMILY = {pair: f for f, pair in PAIRS.items()}
wire.FAMILIES.update(PAIRS)
wire._NAMES.update(FAMILY)


class Receiver:
    def __init__(self, address, families, log):
        self.address, self.families, self.log = address, families, log
        self.table, self.stale, self.count = {}, set(), 0
        self.sock = None

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None
        self.table.clear()
        self.stale.clear()

    def take(self, size):
        assert self.sock
        data = b''
        while len(data) < size:
            part = self.sock.recv(size - len(data))
            if not part:
                raise EOFError(self.address)
            data += part
        return data

    def read(self):
        head = self.take(19)
        body = self.take(int.from_bytes(head[16:18], 'big') - 19)
        kind, body = wire.parse_msg(head + body)
        if kind == 2:
            self.count += 1
            print(self.address, (head + body).hex(), file=self.log)
        return kind, body

    def connect(self, port):
        end = time.monotonic() + 5
        while True:
            self.sock = socket.create_connection(('127.0.0.1', port), 4, (self.address, 0))
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock.sendall(wire.open_msg(64512, self.address, self.families, False,
                                           restart=30, enhanced=True))
            try:
                kind, body = self.read()
                break
            except (EOFError, ConnectionResetError):  # Previous session still closing
                self.sock.close()
                if time.monotonic() >= end:
                    raise
                time.sleep(.02)
        assert kind == 1, (kind, body)
        asn, _, offered, _, refresh, caps = wire.parse_open(body, details=True)
        assert asn == 64512 and offered >= set(self.families) and refresh and caps['enhanced']
        assert self.read()[0] == 4
        self.sock.sendall(wire.msg(4) + b''.join(wire.eor(f) for f in self.families))
        self.eor = set()
        self.refreshing = None
        self.last = time.monotonic()

    def update(self, body):
        packet = wire._Reader(body)
        assert not packet.block(2)
        fields = wire._Reader(packet.block(2))
        assert not packet
        attrs = {}
        while fields:
            flags, code = fields.num(), fields.num()
            assert code not in attrs
            attrs[code] = fields.block(2 if flags & 16 else 1)
        for code in (15, 14):
            if code not in attrs:
                continue
            mp = wire._Reader(attrs[code])
            f = FAMILY[mp.num(2), mp.num()]
            assert f in self.families
            if code == 14:
                assert not mp.block() and mp.num() == 0
            elif not mp:
                self.eor.add(f)
                self.sweep(f)
            while mp:
                size = mp.num()
                if size >= 240:
                    size = (size - 240) * 256 + mp.num()
                k = f, mp.take(size)
                self.stale.discard(k)
                if code == 15:
                    self.table.pop(k, None)
                else:
                    self.table[k] = tuple(attrs.get(n, b'') for n in (8, 16, 25))

    def sweep(self, family):
        for k in list(self.stale):
            if k[0] == family:
                self.stale.remove(k)
                self.table.pop(k, None)

    def refresh(self, f):
        assert self.sock
        self.refreshing = (f, 1)
        self.sock.sendall(wire.refresh(f))

    def drain(self):
        if not self.sock:
            return
        if time.monotonic() - self.last > 20:
            self.sock.sendall(wire.msg(4))
            self.last = time.monotonic()
        while select.select([self.sock], [], [], 0)[0]:
            kind, body = self.read()
            if kind == 2:
                self.update(body)
            elif kind == 5:
                afi, subtype, safi = unpack('!HBB', body)
                f = FAMILY[afi, safi]
                assert self.refreshing == (f, subtype), (self.refreshing, body)
                if subtype == 1:
                    self.stale.update(k for k in self.table if k[0] == f)
                    self.refreshing = (f, 2)
                else:
                    self.sweep(f)
                    self.refreshing = None
            else:
                assert kind == 4, (kind, body)

    def stopped(self, planned):
        assert self.sock
        self.count = 0
        try:
            while True:
                kind, body = self.read()
                if kind == 3:
                    assert not planned and body[0] == 6, body
                    self.close()
                    return
                if kind == 2:
                    self.update(body)
        except EOFError:
            assert planned, 'missing Cease'
            self.stale.update(self.table)
            self.sock.close()
            self.sock = None
