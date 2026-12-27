"""Loopback BGP senders, passive sinks and a wire-to-wire latency probe."""
import asyncio as a
from ipaddress import IPv4Address
from struct import pack, unpack
from time import monotonic

HOST = '127.100.0.1'
NH = IPv4Address('192.0.2.1').packed
PROBE = b'\x20\xc6\x33\x64\x09'


def address(i):
    return str(IPv4Address('127.101.0.0') + i)


def frame(kind, body=b''):
    return b'\xff' * 16 + pack('!HB', len(body) + 19, kind) + body


def update(attrs, routes=b''):
    return frame(2, pack('!HH', 0, len(attrs)) + attrs + routes)


def feed(attrs, count, family):
    rd = pack('!HHI', 0, 65000, 1)
    for start in range(0, count, 400):
        ids = range(start, min(count, start + 400))
        if family == (1, 1):
            yield update(attrs + b'\x40\x03\x04' + NH + b'\xc0\x08\x04\xfc\x00\x00\x2a',
                         b''.join(pack('!IBI', 1, 32, 0x0a000000 + i) for i in ids))
            continue
        # Type 2 MAC-only and VPNv4, one label (100, bottom of stack).
        vp = family == (1, 128)
        for offset in range(0, len(ids), 80):
            reach = pack('!HB', *family) + (b'\x0c' + bytes(8) if vp else b'\x04') + NH + b'\0'
            for i in ids[offset:offset + 80]:
                if vp:
                    reach += b'\x78\x00\x06\x41' + rd + pack('!I', 0x0a000000 + i)
                else:
                    reach += b'\x02\x21' + rd + bytes(14) + b'\x30\x02\x00' + pack('!I', i) + b'\0\0\x06\x41'
            rt = b'\xc0\x10\x08\x00\x02' + rd[2:]
            yield update(attrs + rt + pack('!BBH', 0x90, 14, len(reach)) + reach)


class Peers:
    def __init__(self, role, port, rows):
        self.role, self.port, self.rows = role, port, rows
        self.up, self.waits = {}, []
        self.ready, self.ack = a.Event(), a.Event()
        self.seq, self.tag, self.received = 0, b'', {}

    async def session(self, i):
        asn = 65000 if self.role == 'rr' else (65001 if i in (1, 3) else 65002)
        caps = b'\x02\x00\x41\x04' + pack('!I', asn) + b'\x01\x04\x00\x01\x00\x01'
        if i in (1, 5):
            caps += bytes.fromhex('010400010080010400190046')
        if i == 1:
            caps += bytes.fromhex('450400010102')
        hello = pack('!BHHIBBB', 4, asn, 0, 0xc0000200 + i, len(caps) + 2, 2, len(caps)) + caps
        attrs = b'\x40\x01\x01\0\x40\x02\x06\x02\x01' + pack('!I', 64513 if asn == 65000 else asn)
        if asn == 65000:
            attrs += bytes.fromhex('40050400000064')
        reader, writer = await a.open_connection(HOST, self.port, local_addr=(address(i), 0))
        writer.write(frame(1, hello))
        try:
            while True:
                size, kind = unpack('!16xHB', await reader.readexactly(19))
                body = await reader.readexactly(size - 19)
                if kind == 1:
                    writer.write(frame(4))
                elif kind == 3:
                    raise ConnectionError(f'peer {i} NOTIFICATION {body.hex()}')
                elif kind == 4 and i not in self.up:
                    self.up[i] = writer, attrs
                    self.received[i] = 0
                    if i == 1:
                        await self.ready.wait()
                        if self.rows == 10000:
                            # The small RS has fewer MACs than the history ring.
                            for n in range(4):
                                for msg in feed(attrs + pack('!BBBI', 0xc0, 8, 4, 500+n), 1000, (25, 70)):
                                    writer.write(msg)
                                await writer.drain()
                        for fam in [(1, 128), (25, 70), (1, 1)]:
                            await self.send(fam)
                elif kind == 5 and i == 1:
                    await self.send(unpack('!HxB', body[:4]))
                elif kind == 5 and i == 3 and self.tag:
                    self.probe()
                elif kind == 2:
                    withdrawn = int.from_bytes(body[:2])
                    start = 4 + withdrawn + int.from_bytes(body[2 + withdrawn:4 + withdrawn])
                    if i == 2 and body.endswith(PROBE) and self.tag in body:
                        self.ack.set()
                    # Count bulk /32s separately from the changing probe.
                    if body[start:start+2] == b'\x20\x0a':
                        self.received[i] += (len(body) - start) // 5
        finally:
            self.up.pop(i, None)
            writer.close()

    async def send(self, family):
        writer, attrs = self.up[1]
        for msg in feed(attrs, self.rows if family == (1, 1) else self.rows // 10, family):
            writer.write(msg)
            await writer.drain()

    def probe(self):
        writer, attrs = self.up[3]
        writer.write(update(attrs + b'\x40\x03\x04' + NH + b'\xc0\x08\x04' + self.tag, PROBE))

    async def tick(self):
        self.seq += 1
        self.tag = pack('!HH', 64514, self.seq % 65536)
        self.ack.clear()
        start = monotonic()
        self.probe()
        await a.wait_for(self.ack.wait(), 90)
        self.waits.append(round(1000 * (monotonic() - start), 3))
