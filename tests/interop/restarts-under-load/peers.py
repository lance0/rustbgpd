"""Active small peers and a passive observer on the private vendor link."""
import asyncio
import socket
import struct
import sys
from pathlib import Path
from time import monotonic

from oracle import SOURCE, VENDORS

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'daemon-comparison'))
import wire


def address(key, base):
    return (base if key in VENDORS else '127.82.0.') + str(key)


def asn(key, role):
    return 65000 if role == 'rr' else 65100 + key


class Feed:
    def __init__(self, role, base, seed):
        self.role = role
        self.start = monotonic()
        self.seed = seed
        self.attrs = dict(origin=0, path=[65103], nh=base + '3')
        if role == 'rr':
            self.attrs['lp'] = 100
        self.table = []
        for start in range(0, 99998, 800):
            batch = [(f'20.{i >> 16}.{i >> 8 & 255}.{i & 255}/32', 0)
                     for i in range(start, min(start + 800, 99998))]
            self.table.append(wire.update('v4', batch, [], self.attrs))

    def tick(self):
        # The source clock keeps advancing even without a usable connection.
        return self.seed + int((monotonic() - self.start) * 20)

    async def send(self, writer, view, epoch):
        writer.write(wire.update('v4', [(f'21.0.{epoch // 256}.{epoch % 256}/32', 0)], [], self.attrs))
        last = None
        for batch in self.table:
            writer.write(batch)
            await writer.drain()
        while True:
            tick = self.tick()
            if tick != last:
                writer.write(wire.update('v4', [('22.0.0.1/32', 0)], [], dict(self.attrs, med=tick)))
                if last is None:
                    writer.write(wire.eor('v4'))
                    view.frame(False, 2, bytes(4))
                last = tick
                await writer.drain()
            await asyncio.sleep(.01)

    async def connect(self, view, epoch):
        key = view.key
        ip = address(key, '')
        while True:
            try:
                reader, writer = await asyncio.open_connection('127.0.0.1', 1179, local_addr=(ip, 0))
                break
            except ConnectionRefusedError:
                await asyncio.sleep(.01)
        sender = None
        try:
            hello = wire.open_msg(asn(key, self.role), f'192.0.2.{key}', ['v4'], False,
                                  restart=0 if key == 6 else 30, llgr=60 if key == 5 else 0,
                                  role=2 if self.role == 'rs' else None)
            writer.write(hello)
            view.frame(False, 1, hello[19:])
            while True:
                try:
                    header = await asyncio.wait_for(reader.readexactly(19), 15)
                except TimeoutError:
                    writer.write(wire.msg(4))
                    await writer.drain()
                    continue
                size = int.from_bytes(header[16:18], 'big')
                kind, body = wire.parse_msg(header + await reader.readexactly(size - 19))
                view.frame(True, kind, body)
                if kind == 1 or kind == 4 and 'sent_eor' in view.events:
                    writer.write(wire.msg(4))
                    view.frame(False, 4, b'')
                elif kind == 4 and sender is None:
                    if key == SOURCE:
                        sender = asyncio.create_task(self.send(writer, view, epoch))
                    else:
                        writer.write(wire.eor('v4'))
                        view.frame(False, 2, bytes(4))
        except (asyncio.IncompleteReadError, ConnectionError):
            view.events['closed'] = monotonic()
        finally:
            writer.close()
            if sender:
                sender.cancel()
                try:
                    await sender
                except (asyncio.CancelledError, ConnectionError):
                    pass


class Stream:
    """Reassemble a single direction. Fail on a capture gap rather than infer EOR."""
    def __init__(self):
        self.seq = None
        self.buf = bytearray()

    def frames(self, seq, data):
        end = (seq + len(data)) % 2**32
        if self.seq is not None:
            delta = (self.seq - seq) % 2**32
            if delta > 2**31:
                raise ValueError('gap in BGP capture')
            data = data[delta:]
            if not data:
                return
        self.seq = end
        self.buf.extend(data)
        while len(self.buf) >= 19:
            if self.buf[:16] != b'\xff' * 16:
                raise ValueError('bad BGP marker')
            size, kind = struct.unpack_from('!HB', self.buf, 16)
            if size < 19:
                raise ValueError('bad BGP length')
            if size > len(self.buf):
                break
            yield kind, bytes(self.buf[19:size])
            del self.buf[:size]


async def observe(views):
    streams = {}
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as tap:
        tap.bind(('eth0', 0))
        tap.setblocking(False)
        while True:
            raw = await loop.sock_recv(tap, 131072)
            if raw[12:14] != b'\x08\x00' or raw[23] != 6:
                continue
            packet = raw[14:]
            src, dst = packet[15], packet[19]
            key = dst if src == 2 else src
            tcp = packet[(packet[0] & 15)*4:int.from_bytes(packet[2:4], 'big')]
            a, b, seq = struct.unpack_from('!HHI', tcp)
            if key not in VENDORS or 179 not in (a, b):
                continue
            flow = (src, dst, a, b)
            if tcp[13] & 2:
                streams[flow] = Stream()
            payload = tcp[(tcp[12] >> 4)*4:]
            if payload:
                for kind, body in streams[flow].frames(seq, payload):
                    views[key].frame(src == 2, kind, body)
            if tcp[13] & 5:
                streams.pop(flow, None)
                if src == 2:
                    views[key].events['closed'] = monotonic()
