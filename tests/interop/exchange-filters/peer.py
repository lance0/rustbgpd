"""Observe actual member tables, including withdrawals and refresh requests."""

import asyncio as aio
import time

import wire
from cases import RS, host, server


class Peer:
    def __init__(self, case, member, port):
        self.ip = member.ip
        self.port = port
        self.family = f'v{case.v}'
        self.open = wire.open_msg(member.asn, server(4, host(self.ip)), [self.family], False)
        self.routes = {}
        self.announce(case)
        self.table = {}
        self.seen = []  # every announcement, for the check of intermediate states
        self.task = None

    def announce(self, case):
        gone, self.routes = self.routes.keys() - case.routes[self.ip], case.routes[self.ip]
        self.updates = b''.join(wire.update(self.family, [(p, 0)], [], attrs)
                                for p, attrs in self.routes.items()) + wire.eor(self.family)
        return b''.join(wire.update(self.family, [], [(p, 0)], {}) for p in sorted(gone)) + self.updates

    async def read(self):
        head = await self.reader.readexactly(19)
        size = int.from_bytes(head[16:18], 'big')
        kind, body = wire.parse_msg(head + await self.reader.readexactly(size - 19))
        return kind, body

    async def connect(self):
        async with aio.timeout(10):
            while True:
                self.reader, self.tx = await aio.open_connection(server(4, 2), 9000)
                self.tx.write(f'{self.ip} {self.port}\n'.encode() + self.open)
                try:
                    kind, body = await self.read()
                    assert kind == 1 and wire.parse_open(body)[0] == RS
                    self.tx.write(wire.msg(4))
                    assert await self.read() == (4, b'')
                    break
                except (aio.IncompleteReadError, ConnectionError):
                    self.tx.close()
                    await aio.sleep(.04)
        self.table.clear()
        self.tx.write(self.updates)
        self.changed = time.monotonic()
        self.task = aio.create_task(self.receive())

    async def receive(self):
        while True:
            kind, body = await self.read()
            if kind == 3:
                return body
            if kind == 5:
                assert body == wire.refresh(self.family)[19:]
                self.tx.write(self.updates)
            elif kind == 2:
                for family, net, _, attrs in wire.parse_update(body):
                    if not net:
                        continue
                    assert family == self.family
                    if attrs is None:
                        self.table.pop(net, None)
                    else:
                        self.table[net] = attrs
                        self.seen.append((net, attrs))
            else:
                assert kind == 4
            self.changed = time.monotonic()

    async def close(self):
        if self.task:
            self.tx.close()
            self.task.cancel()
            await aio.gather(self.task, return_exceptions=True)
