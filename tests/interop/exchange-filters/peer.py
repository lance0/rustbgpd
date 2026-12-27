"""Observe actual member tables, including withdrawals and refresh requests."""

import asyncio as aio
import time

import wire
from cases import RS, host, server


class Peer:
    def __init__(self, case, member, port):
        self.ip = member.ip
        self.port = port
        self.destination = getattr(member, 'destination', 1)
        self.family = 'v6' if ':' in self.ip else 'v4'
        self.families = {'v4', 'v6'} if hasattr(case, 'enhe') else {self.family}
        self.add_path = hasattr(member, 'cap')
        self.limit = min(8, member.cap) if self.add_path and port == 179 else None
        self.first_refusal = None
        self.gr = getattr(case, 'event', None) == 'cache' and port == 179
        self.open = wire.open_msg(member.asn, server(4, host(self.ip)), self.families, self.add_path,
                                  restart=60 if self.gr else 0)
        self.stale = set()
        self.wait_eor = False
        self.refreshes = 0
        cap = b''
        if self.add_path and port == 179:
            # Paths-Limit (76): AFI, SAFI, maximum number of paths.
            afi, safi = wire.FAMILIES[self.family]
            cap = bytes([76, 5, 0, afi, safi, 0, member.cap])
        elif self.ip in getattr(case, 'enhe', ()):
            cap = bytes([5, 6, 0, 1, 0, 1, 0, 2])
        if cap:
            body = bytearray(self.open[19:])
            body[9] += len(cap)
            body[11] += len(cap)
            self.open = wire.msg(1, body + cap)
        self.routes = set()
        self.announce(case)
        self.table = {}
        self.seen = []  # every announcement, for the check of intermediate states
        self.task = None

    def announce(self, case, withdraw_only=False):
        routes = case.routes[self.ip]
        gone, self.routes = self.routes - routes.keys(), set(routes)
        self.replay = {f: self.refresh_routes(f, routes) for f in sorted(self.families)}
        self.updates = b''.join(self.replay.values())
        withdrawals = b''.join(wire.update('v6' if ':' in p else 'v4', [], [(p, 0)], {})
                               for p in sorted(gone))
        return withdrawals if withdraw_only else withdrawals + self.updates

    def refresh_routes(self, family, routes):
        messages = []
        for p, attrs in routes.items():
            if (':' in p) != (family == 'v6'):
                continue
            if family == 'v4' and ':' in attrs['nh']:
                from extended2 import mp_update
                messages.append(mp_update(p, attrs))
            else:
                messages.append(wire.update(family, [(p, 0)], [], attrs))
        return b''.join(messages) + wire.eor(family)

    async def read(self):
        head = await self.reader.readexactly(19)
        size = int.from_bytes(head[16:18], 'big')
        kind, body = wire.parse_msg(head + await self.reader.readexactly(size - 19))
        return kind, body

    async def connect(self, retaining=False):
        async with aio.timeout(10):
            while True:
                self.reader, self.tx = await aio.open_connection(server(4, 2), 9000)
                self.tx.write(f'{self.ip} {self.port} {self.destination}\n'.encode() + self.open)
                try:
                    kind, body = await self.read()
                    assert kind == 1 and wire.parse_open(body)[0] == RS
                    if self.gr:
                        caps = wire.parse_open(body, details=True)[-1]
                        assert self.family in caps['gr']
                        if retaining:
                            assert caps['restarting'] and caps['gr'][self.family], caps
                    if self.add_path:
                        assert wire.parse_open(body, details=True)[-1]['add_path'][self.family] & 2
                    self.tx.write(wire.msg(4))
                    assert await self.read() == (4, b'')
                    break
                except (aio.IncompleteReadError, ConnectionError):
                    if self.first_refusal is None:
                        self.first_refusal = time.monotonic()
                    self.tx.close()
                    await aio.sleep(.04)
        self.established = time.monotonic()
        if retaining:
            self.stale = set(self.table)
            self.wait_eor = True
        else:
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
                family = next(f for f in self.families if wire.refresh(f)[19:] == body)
                self.refreshes += 1
                self.tx.write(self.replay[family])
            elif kind == 2:
                for family, net, path_id, attrs in wire.parse_update(body, self.add_path):
                    if not net:
                        if self.wait_eor and family == self.family:
                            self.wait_eor = False
                            for p in self.stale:
                                self.table.pop(p, None)
                            self.stale.clear()
                        continue
                    self.stale.discard(net)
                    assert family in self.families
                    key = (net, path_id) if self.add_path else net
                    if attrs is None:
                        self.table.pop(key, None)
                    else:
                        self.table[key] = attrs
                        if self.limit:
                            count = sum(p == net for p, _ in self.table)
                            assert count <= self.limit, ('transient path count', net, count, self.limit)
                        self.seen.append((net, attrs))
            else:
                assert kind == 4
            self.changed = time.monotonic()

    async def close(self):
        if self.task:
            self.tx.close()
            self.task.cancel()
            await aio.gather(self.task, return_exceptions=True)
