"""Loopback eBGP speakers. Check every UPDATE, not just the last table."""

import select
import socket
import struct
from functools import lru_cache

import wire

ASN = {11: 64511, 12: 64522, 13: 64513, 14: 64514}
COUNT = 20_000
BASE = 20 << 24
EXTRA = 21 << 24


def addr(n):
    return f'127.0.0.{n}'


@lru_cache(None)
def batch(n, withdraw=False):
    base = BASE if n == 11 else EXTRA
    attrs = wire._attributes(dict(origin=0, path=[ASN[n]], nh=f'192.0.2.{n}'), True)
    frames = []
    for offset in range(0, COUNT, 800):
        nlri = b''.join(struct.pack('!BI', 32, base + i) for i in range(offset, offset + 800))
        frames.append(wire._update(nlri, b'', b'') if withdraw else wire._update(b'', attrs, nlri))
    if n == 11:
        frames.append(wire._update(b'', attrs, b'\x20\x16\x00\x00\x01'))
    return tuple(frames)


class Peer:
    def __init__(self, n, port):
        self.n = n
        self.table = {}
        self.refreshes = self.requests = self.announced = 0
        self.eor = self.refresh_pending = False
        self.paused = False
        self.sock = socket.create_connection(('127.0.0.1', port), 5, (addr(n), 0))
        self.next_hop = self.sock.getpeername()[0]
        self.send(wire.open_msg(ASN[n], f'192.0.2.{n}', ['v4'], False, restart=3, enhanced=True))
        kind, body = self.read()
        assert kind == 1
        self.open = wire.parse_open(body, details=True)[-1]
        assert self.read()[0] == 4
        self.send(wire.msg(4))

    def send(self, data):
        self.sock.sendall(data)

    def read(self):
        header = wire.exact(self.sock, 19)
        return wire.parse_msg(header + wire.exact(self.sock, int.from_bytes(header[16:18], 'big') - 19))

    def pump(self, limit=128):
        for _ in range(limit):
            if self.paused or not select.select([self.sock], [], [], 0)[0]:
                break
            kind, body = self.read()
            if kind == 2:
                self.update(body)
            elif kind == 5:
                assert body in (b'\0\1\0\1', b'\0\1\1\1', b'\0\1\2\1'), body
                self.requests += body[2] == 0
                self.refreshes += body[2] == 2
            else:
                assert kind == 4, (self.n, kind, body.hex())

    def update(self, body):
        data = wire._Reader(body)
        gone, fields = data.block(2), data.block(2)
        for width, key in struct.iter_unpack('!BI', gone):
            assert self.n == 12 and width == 32
            assert BASE <= key < BASE + COUNT or EXTRA <= key < EXTRA + COUNT, key
            self.table.pop(key, None)
        if not fields:
            assert not data
            if not gone:
                self.eor = True
            return
        attrs, mp = wire._read_attrs(wire._Reader(fields))
        assert self.n == 12 and not mp and data, (self.n, attrs, mp)
        assert attrs['origin'] == 0 and attrs['nh'] == self.next_hop, attrs
        assert attrs.get('comm', []) in ([], [0xffff0000]), attrs
        for width, key in struct.iter_unpack('!BI', data.take(len(body) - data.pos)):
            source = 11 if BASE <= key < BASE + COUNT else 13
            assert width == 32 and (source == 11 or EXTRA <= key < EXTRA + COUNT), (key, attrs)
            assert attrs['path'] == [64512, ASN[source]], attrs
            self.table[key] = fields
            self.announced += 1

    def close(self):
        self.sock.close()
