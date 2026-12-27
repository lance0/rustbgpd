"""Four active speakers. Each prefix has one owner; paths identify the sender."""

import asyncio
import os
import socket
import struct
import time

import wire

LAN = os.environ['LAN4']
ROUTER = '192.0.2.1'
BURST = [f'10.212.0.{i}/32' for i in range(256)]
OVERFLOW = [f'10.213.{i}.0/24' for i in range(25)]


async def read(reader):
    async with asyncio.timeout(9):
        head = await reader.readexactly(19)
        size, kind = struct.unpack('!HB', head[16:])
        assert head[:16] == b'\xff' * 16 and 19 <= size <= 4096
        body = await reader.readexactly(size - 19)
        if kind == 3:
            raise ConnectionAbortedError(body.hex())
        return kind, body


class Peer:
    def __init__(self, index, drops):
        self.addr = LAN + str(11 + index)
        self.rs = index < 2
        self.gr = index == 0
        self.asn = 65101 + index if self.rs else 65000
        self.attrs = dict(origin=0, path=[65101 + index], nh=self.addr)
        if not self.rs:
            self.attrs['lp'] = 100
        self.pool = [f'10.200.{index * 20 + i}.0/24' for i in range(16)]
        self.desired = {self.pool[0]}
        self.seen = set(self.desired)
        self.table = {}
        self.drops = drops
        self.writer = None
        self.restarting = False
        self.reconnect = asyncio.Event()
        self.reconnect.set()
        self.config = f'''
[[neighbors]]
address = "{self.addr}"
remote_asn = {self.asn}
hold_time = 9
families = ["ipv4_unicast"]
{'route_server_client' if self.rs else 'route_reflector_client'} = true
graceful_restart = {str(self.gr).lower()}
gr_peer_restart_time_max = 2
'''
        if index == 3:
            self.config += 'max_prefixes = 20\nmax_prefix_restart_seconds = 1\n'

    def export(self, dest):
        out = {k: self.attrs[k] for k in ('origin', 'path', 'nh')}
        if not dest.rs:
            out['lp'] = 100
            if not self.rs:
                out.update(oid=self.addr, cluster=[ROUTER])
        return out

    def send(self, keys, withdraw=False):
        if not self.writer:  # reconnecting announces the desired routes
            return
        rows = [(key, 0) for key in sorted(keys)]
        if not withdraw:
            self.seen.update(keys)
        self.writer.write(wire.update('v4', [] if withdraw else rows, rows if withdraw else [], self.attrs))

    async def run(self, sources):
        while True:
            await self.reconnect.wait()
            writer = None
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(
                    LAN + '1', 179, local_addr=(self.addr, 0)), 2)
                writer.write(wire.open_msg(self.asn, self.addr, ['v4'], False, hold=9,
                                           restart=9 if self.gr else 0, restarting=self.restarting,
                                           forwarding=['v4'] if self.restarting else []))
                kind, body = await read(reader)
                assert kind == 1 and wire.parse_open(body)[:2] == (65000, ROUTER)
                assert int.from_bytes(body[3:5], 'big') == 9
                writer.write(wire.msg(4))
                assert await read(reader) == (4, b'')
                self.writer = writer
                self.opened = time.monotonic()
                self.restarting = False
                self.send(self.desired)
                writer.write(wire.eor('v4'))
                while True:
                    kind, body = await read(reader)
                    if kind == 5:
                        self.send(self.desired)
                    elif kind == 2:
                        for family, key, pid, attrs in wire.parse_update(body):
                            assert family == 'v4' and not pid
                            if attrs is None:
                                self.table.pop(key, None)
                            else:
                                src = sources.get(attrs['nh'])
                                assert src and src != self and key in src.seen, (self.addr, key, attrs)
                                assert attrs == src.export(self), (self.addr, key, attrs, src.export(self))
                                self.table[key] = attrs
                    else:
                        assert kind == 4 and not body
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                if self.writer:
                    self.drops.append((self.addr, time.monotonic()))
                    self.writer = None
                    self.table.clear()
                if writer:
                    writer.transport.abort()
            await asyncio.sleep(.25)


class Peers:
    def __init__(self):
        self.drops = []
        self.all = [Peer(i, self.drops) for i in range(4)]
        self.config = ''.join(p.config for p in self.all)

    async def start(self):
        sources = {p.addr: p for p in self.all}
        self.tasks = [asyncio.create_task(p.run(sources)) for p in self.all]
        self.tasks.append(asyncio.create_task(self.keepalives()))

    async def keepalives(self):
        while True:
            await asyncio.sleep(2)
            for p in self.all:
                if p.writer:
                    p.writer.write(wire.msg(4))

    def check(self):
        for task in self.tasks:
            if task.done():
                task.result()

    @property
    def best(self):
        return {key: p.addr for p in self.all for key in p.desired}

    def exact(self):
        for dest in self.all:
            table = {}
            for src in self.all:
                if src != dest:
                    table.update(dict.fromkeys(src.desired, src.export(dest)))
            if not dest.writer or dest.table != table:
                return False
        return True

    def overflow(self):
        self.all[3].send(OVERFLOW)

    def change(self, rng, burst=False, reset=False):
        if not burst:
            p = rng.choice(self.all)
            key = rng.choice(p.pool[1:])
            p.send([key], key in p.desired)
            p.desired ^= {key}
            return
        p = self.all[0]
        withdraw = BURST[0] in p.desired
        p.desired ^= set(BURST)
        p.send(BURST[:128] if reset else BURST, withdraw)
        if reset:
            p.restarting = True
            sock = p.writer.get_extra_info('socket')
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            p.writer.transport.abort()
