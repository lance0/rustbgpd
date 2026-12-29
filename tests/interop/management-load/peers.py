"""Keep BGP timing and the receiver oracle off the management clients' event loop."""

import asyncio
import json
import sys
from ipaddress import IPv4Address
from struct import iter_unpack, pack
from time import monotonic

import wire
from special import DROP, RT, flow_parse, flow_update

BASE = 10 << 24
FLOW = '203.0.113.254'
MP = {'vpn': '65000:1|100|10.5.1.0/24', 'evpn': '2:1'}
MP_ATTRS = dict(origin=0, path=[], lp=100, nh='192.0.2.51', ext=[RT])


async def message(reader):
    head = await reader.readexactly(19)
    return wire.parse_msg(head + await reader.readexactly(int.from_bytes(head[16:18], 'big') - 19))


def attrs(i):
    return dict(origin=0, path=[65000 + i], nh=f'192.0.2.{i}')


class Member:
    def __init__(self, i, count, sent, times):
        self.i, self.count, self.sent, self.times = i, count, sent, times
        self.rr = i > 50
        self.margin = 90
        self.tasks = []

    async def connect(self, group):
        i = self.i
        self.bulk = bytearray(self.count)
        self.keys, self.changes, self.reflected = set(), set(), set()
        self.reader, self.sock = await asyncio.open_connection('127.0.0.1', 1179, local_addr=(f'127.0.0.{i}', 0))
        families = set(MP) if self.rr else {'v4', 'flow'}
        self.sock.write(wire.open_msg(64512 if self.rr else 65000 + i, f'192.0.2.{i}', families, False))
        kind, body = await message(self.reader)
        assert kind == 1, (i, kind, body)
        asn, _, offered, _, _, info = wire.parse_open(body, details=True)
        assert asn == 64512 and offered >= families and info['hold'] == 90, (i, offered, info)
        assert (await message(self.reader))[0] == 4
        self.last = monotonic()
        self.sock.write(wire.msg(4))
        self.tasks = [group.create_task(f()) for f in (self.receive, self.keepalive)]
        if i < 50:
            self.sock.write(wire.update('v4', [('198.51.100.1/32', 0)], [], attrs(i)))
        if i == 51:
            for family, route in MP.items():
                self.sock.write(wire.update(family, [(route, 0)], [], MP_ATTRS))

    async def feed(self):
        common = wire._attributes(attrs(11), True)
        for start in range(0, self.count, 500):
            nlri = b''.join(pack('!BI', 32, BASE + j) for j in range(start, min(start + 500, self.count)))
            self.sock.write(wire._update(b'', common, nlri))
            await self.sock.drain()
            await asyncio.sleep(.003)
        self.sock.write(wire.update('v4', [('198.51.100.2/32', 0)], [], attrs(11)))
        self.sock.write(flow_update(f'1:{FLOW}/32', dict(origin=0, path=[65011], ext=[DROP])))

    async def keepalive(self):
        while True:
            await asyncio.sleep(20)
            self.sock.write(wire.msg(4))
            await self.sock.drain()

    def update(self, body, now):
        if self.rr:
            for family, key, _, a in wire.parse_update(body):
                if key:
                    assert self.i == 52 and a and a['nh'] == '192.0.2.51' and a['oid'] == '192.0.2.51'
                    original = wire.update(family, [(MP[family], 0)], [], MP_ATTRS)
                    assert key == wire.parse_update(original[19:])[0][1]
                    assert RT in a['ext'] and (family != 'vpn' or a['label'] == 100)
                    self.reflected.add(family)
            return
        data = wire._Reader(body)
        gone, fields = data.block(2), data.block(2)
        if not data and not gone:
            for _, key, _, a in flow_parse(body) or []:
                if key:
                    assert key.startswith('1:') and key.endswith('/32')
                    if a:
                        assert DROP in a['ext']
                    (self.keys.add if a else self.keys.discard)(key[2:-3])
            return
        # All classic NLRI in this fixture are /32. Track 8 million deliveries
        # in byte arrays instead of allocating a Python object per static key.
        for block, add in ((gone, False), (body[data.pos:], True)):
            for length, ip in iter_unpack('!BI', block):
                assert length == 32
                if BASE <= ip < BASE + self.count:
                    self.bulk[ip - BASE] = add
                elif ip >> 24 == 11:
                    assert add and ip in self.sent
                    if self.i == 12 and ip not in self.changes:
                        self.times.append(now - self.sent[ip])
                    self.changes.add(ip)
                elif ip != 0xc6336401:  # Shared explanation prefix.
                    assert ip >> 16 == 0xc612, str(IPv4Address(ip))
                    if add:
                        assert wire._read_attrs(wire._Reader(fields))[0]['nh'] == '192.0.2.100'
                    (self.keys.add if add else self.keys.discard)(str(IPv4Address(ip)))

    async def receive(self):
        while True:
            kind, body = await asyncio.wait_for(message(self.reader), 90)
            now = monotonic()
            self.sample(now)
            self.last = now
            assert kind in (2, 4), (self.i, kind, body[:50])
            if kind == 2:
                self.update(body, now)

    def sample(self, now):
        self.margin = min(self.margin, 90 - (now - self.last))

    async def close(self):
        self.sample(monotonic())
        for task in self.tasks:
            task.cancel()
        self.sock.close()
        await self.sock.wait_closed()


async def run(count):
    sent, times = {}, []
    peers = {i: Member(i, count, sent, times) for i in range(11, 53)}
    source, flap = peers[11], peers[50]

    def missing(accepted):
        return {i: [p.bulk.count(1), sorted(p.keys), len(p.changes), sorted(p.reflected)]
                for i, p in peers.items() if p.bulk.count(1) != (count if 12 <= i <= 50 else 0)
                or p.keys != (set() if p.rr else accepted | ({FLOW} if i != 11 else set()))
                or p.reflected != (set(MP) if i == 52 else set())
                or len(p.changes) != (len(sent) if 12 <= i <= 50 else 0)}

    async def converge(accepted):
        deadline = monotonic() + 120
        while diff := missing(accepted):
            assert monotonic() < deadline, diff
            if int(deadline - monotonic()) % 10 == 0 and len(diff) <= 2:
                print('waiting for', diff, file=sys.stderr)
            await asyncio.sleep(.1)

    async with asyncio.TaskGroup() as group:
        for peer in peers.values():
            await peer.connect(group)
        await source.feed()
        await converge(set())
        print('ready', flush=True)
        while True:
            command = (await asyncio.to_thread(sys.stdin.readline)).strip()
            if command == 'down':
                await flap.close()
            elif command == 'up':
                await flap.connect(group)
            elif command.startswith('['):
                await converge(set(json.loads(command)))
                break
            else:
                ip = int(IPv4Address(command))
                frame = wire.update('v4', [(command + '/32', 0)], [], attrs(11))
                sent[ip] = monotonic()
                source.sock.write(frame)
                await source.sock.drain()
        assert len(times) == len(sent) > 0
        for peer in peers.values():
            await peer.close()
    print(json.dumps([times, min(p.margin for p in peers.values())]))


if __name__ == '__main__':
    asyncio.run(run(int(sys.argv[1])))
