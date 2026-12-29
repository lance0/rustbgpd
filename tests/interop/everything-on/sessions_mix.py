"""Loopback AS4 peers. The sender and receiver share only the wire codec."""
import select
import socket
import time

from layout import add, asn, families, gr, ip
import special
import wire


def encode_key(f, key, attrs):
    if f in ('lu4', 'lu6'):
        return f"{attrs['label']}|{key}"
    if f in ('vpn', 'vpn6'):
        return key.replace('|', f"|{attrs['label']}|")
    if f == 'evpn':
        kind, raw = key.split(':')
        return f'{kind}:{int(raw[8:16], 16)}'  # wire's fixture index is the RD local part
    return key


class Peer:
    def __init__(self, s, i, restarting=False):
        self.i, self.s = i, s
        self.buf = bytearray()
        self.sock = socket.create_connection((s.host, s.bgp), 10, source_address=(ip(i), 0))
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.write(wire.open_msg(asn(i), ip(i), families(i), add(i), restart=30 if gr(i) else 0,
                                 restarting=restarting, forwarding=families(i) if restarting else ()))
        kind, body = self.frame()
        if kind != 1:
            raise RuntimeError((i, kind, body))
        remote, _, offered, both, _, caps = wire.parse_open(body, details=True)
        if remote != 65000 or not set(families(i)) <= offered or (add(i) and 'v4' not in both):
            raise RuntimeError((i, remote, offered, caps))
        self.recovered = caps['restarting']
        if gr(i) and 'v4' not in caps['gr']:
            raise RuntimeError((i, caps))
        self.write(wire.msg(4))
        if self.frame() != (4, b''):
            raise RuntimeError(f'peer {i}: missing KEEPALIVE')

    def frame(self):
        while len(self.buf) < 19 or len(self.buf) < int.from_bytes(self.buf[16:18], 'big'):
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError(self.i)
            self.buf.extend(chunk)
        size = int.from_bytes(self.buf[16:18], 'big')
        frame = bytes(self.buf[:size])
        del self.buf[:size]
        return wire.parse_msg(frame)

    def write(self, data):
        self.sock.sendall(data)
        self.last = time.monotonic()

    def send(self, entries, withdraw=False):
        # The bulk source shares one attribute object for the entire table.
        groups = {}
        for (f, key, pid), attrs in entries.items():
            if f == 'flow':
                self.write(special.flow_update(key, None if withdraw else attrs))
                continue
            groups.setdefault((f, id(attrs)), (attrs, []))[1].append((encode_key(f, key, attrs), pid))
        for (f, _), (attrs, keys) in groups.items():
            # Labels, ESI and gateway ride in the NLRI, not the attributes.
            common = {k: v for k, v in attrs.items()
                      if k in ('origin', 'path', 'aset', 'nh', 'med', 'lp', 'comm',
                               'oid', 'cluster', 'ext', 'large', 'unknown')}
            for offset in range(0, len(keys), 200):
                batch = keys[offset:offset+200]
                ann, gone = ([], batch) if withdraw else (batch, [])
                self.write(wire.update(f, ann, gone, common, add(self.i)))

    def eor(self):
        for f in families(self.i):
            self.write(wire.eor(f))

    def read(self):
        if time.monotonic() - self.last > 20:
            self.write(wire.msg(4))
        while self.buf or select.select([self.sock], [], [], 0)[0]:
            kind, body = self.frame()
            if kind == 2:
                flow = special.flow_parse(body) if 'flow' in families(self.i) else None
                yield from flow if flow is not None else wire.parse_update(body, add(self.i))
            elif kind == 5:
                f = wire._NAMES[int.from_bytes(body[:2], 'big'), body[3]]
                self.send({k: a for k, a in self.s.sent[self.i].items() if k[0] == f})
                self.write(wire.eor(f))
            elif kind != 4:
                raise RuntimeError((self.i, kind, body))

    def close(self):
        self.sock.close()
