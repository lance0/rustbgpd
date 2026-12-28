"""Run inside the member namespace. One table per actual TCP session."""

import asyncio as aio
import gzip
import json
import socket
import sys
import time
import traceback
from pathlib import Path

import wire
from cases import BLACKHOLE, RS, server
from members import aliases
from peer import Peer
from xd_inputs import GUEST, SERVERS, prefix, routes

MARK = prefix(4, 16, 2)
SINK = '45.21.0.7/32'
DRAIN = 65535 << 16


class Session:
    read = Peer.read

    def __init__(self, slot, v, i, size):
        self.slot, self.v, self.i = slot, v, i
        self.family, self.ip = f'v{v}', server(v, i)
        self.table, self.tx, self.notice = {}, None, None
        self.enabled = i != GUEST
        self.restarting = False
        self.attrs = dict(origin=0, path=[20000 + i], med=i, nh=self.ip, large=[[20000 + i, 7, 9]])
        self.inputs = dict.fromkeys(routes(v, i, size), self.attrs)
        if i == 27:
            for j in (2, 3):
                self.inputs[prefix(v, i, j)] = self.attrs
        self.samples = {}
        self.task = aio.create_task(self.run())

    def change(self, net, attrs):
        if attrs is None:
            self.inputs.pop(net)
            if self.tx:
                self.tx.write(wire.update(self.family, [], [(net, 0)], {}))
        else:
            self.inputs[net] = attrs
            if self.tx:
                self.tx.write(wire.update(self.family, [(net, 0)], [], attrs))

    def replay(self):
        batch = []
        for net, attrs in self.inputs.items():
            if attrs is self.attrs:
                batch.append((net, 0))
            else:
                self.tx.write(wire.update(self.family, [(net, 0)], [], attrs))
        for j in range(0, len(batch), 400):
            self.tx.write(wire.update(self.family, batch[j:j + 400], [], self.attrs))
        self.tx.write(wire.eor(self.family))

    async def run(self):
        while True:
            if self.enabled:
                try:
                    self.reader, tx = await aio.open_connection(server(self.v, self.slot), 179,
                                                                local_addr=(self.ip, 0))
                    try:
                        await self.session(tx)
                    finally:
                        tx.close()
                        self.tx = None
                        self.table.clear()
                except (ConnectionError, aio.IncompleteReadError):
                    pass  # server replacement or deliberate session close
            await aio.sleep(.15)

    async def session(self, tx):
        if self.i == 24:
            tx.get_extra_info('socket').setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        gr = self.i == 14
        tx.write(wire.open_msg(20000 + self.i, server(4, self.i), [self.family], False,
                               restart=30 if gr else 0, restarting=self.restarting,
                               forwarding=[self.family] if self.restarting else []))
        kind, body = await self.read()
        if kind == 3:
            return
        assert kind == 1 and wire.parse_open(body)[0] == RS
        if gr:
            assert self.family in wire.parse_open(body, details=True)[-1]['gr']
        tx.write(wire.msg(4))
        if await self.read() != (4, b'') or not self.enabled:
            return
        self.tx, self.restarting = tx, False
        self.replay()
        while True:
            kind, body = await self.read()
            if kind == 3:
                self.notice = body.hex()
                return
            if kind == 4:
                tx.write(wire.msg(4))
            elif kind == 5:
                self.replay()
            else:
                assert kind == 2
                for family, net, _, attrs in wire.parse_update(body):
                    if not net:
                        continue
                    assert family == self.family
                    if attrs is None:
                        self.table.pop(net, None)
                    else:
                        self.table[net] = attrs
                        if net == MARK and self.i == 17:
                            self.samples.setdefault(attrs['large'][0][2], time.monotonic_ns())


def difference(before, after):
    for key in before.keys() | after.keys():
        if before.get(key) != after.get(key):
            return [key, before.get(key), after.get(key)]


class Exchange:
    def __init__(self, size):
        self.sessions = {(s, v, i): Session(s, v, i, size)
                         for s in SERVERS for v in (4, 6) for i in range(14, GUEST + 1)}
        self.expected = {v: {p for i in range(11, GUEST) for p in routes(v, i, size)} for v in (4, 6)}
        self.fresh = None
        self.seq = 0

    def check(self):
        tables = {}
        for (s, v, i), p in self.sessions.items():
            if p.task.done():
                p.task.result()
            if (p.tx is not None) != (i != GUEST):
                return {'wait': [s, v, i, 'session', p.notice]}
            if i == GUEST:
                continue
            key = f'{s}/{v}/{i}'
            if self.fresh is None:
                missing = self.expected[v].difference(p.inputs, p.table)
                extra = p.table.keys() - self.expected[v]
                if missing or extra or p.table.keys() & p.inputs.keys():
                    return {'wait': [key, len(p.table), sorted(missing)[:3], sorted(extra)[:3]]}
            elif self.fresh[key] != p.table:
                return {'wait': [key, difference(self.fresh[key], p.table)]}
            tables[key] = p.table
        if self.fresh is None:
            self.fresh = {k: t.copy() for k, t in tables.items()}
            with gzip.open('/work/wire.json.gz', 'wt', compresslevel=1) as f:
                json.dump(tables, f)
            row = tables['2/4/17']
            net = prefix(4, 14)
            broken = row.copy()
            del broken[net]
            checks = [broken, {**row, net: dict(row[net], origin=2)}, {**row, SINK: row[net]}]
            proof = [difference(row, t) for t in checks]
            assert [d[0] for d in proof] == [net, net, SINK]
            return {'proof': proof}
        return {'paths': sum(map(len, tables.values()))}

    async def mark(self):
        sender = self.sessions[2, 4, 16]
        start = aio.get_running_loop().time()
        while True:
            self.seq += 1
            self.sent[self.seq] = time.monotonic_ns()
            sender.change(MARK, dict(sender.attrs, large=[[20016, 99, self.seq]]))
            await aio.sleep(max(0, start + len(self.sent) - aio.get_running_loop().time()))

    def toggle(self, active):
        down = {'gr': 14, 'cold': 15, 'leave': 18}
        tags = {'shutdown': (20, [DRAIN]), 'deny': (22, [20017]),
                'only': (23, [RS, (RS << 16) | 20017])}
        for (_, v, i), p in self.sessions.items():
            for e in self.events:
                if down.get(e) == i:
                    p.enabled = not active
                    if active:
                        p.restarting = i == 14
                        p.tx.close()
                if e == 'join' and i == GUEST:
                    p.enabled = active
                    if not active and p.tx:
                        p.tx.close()
                if e == 'slow' and i == 24:
                    if active:
                        p.tx.transport.pause_reading()
                    else:
                        p.tx.transport.resume_reading()
                if e == 'limit' and i == 19 and v == 4:
                    p.enabled = not active
                    if active:
                        p.notice = None
                        p.change(prefix(v, i, 2), p.attrs)
                    else:
                        del p.inputs[prefix(v, i, 2)]
                if e == 'blackhole' and i == 21 and v == 4:
                    p.change(SINK, dict(p.attrs, comm=[BLACKHOLE]) if active else None)
                if e in tags and tags[e][0] == i:
                    p.change(prefix(v, i), dict(p.attrs, comm=tags[e][1]) if active else p.attrs)

    def witness(self):
        for slot in SERVERS:
            if slot == 3 and 'upgrade' in self.events:
                continue
            for v in (4, 6):
                a, b = (self.sessions[slot, v, i].table for i in (17, 30))
                checks = {
                    'join': prefix(v, GUEST) in a,
                    'leave': prefix(v, 18) not in a,
                    'cold': prefix(v, 15) not in a,
                    'gr': self.sessions[slot, v, 14].tx is None and prefix(v, 14) in a,
                    'irr': prefix(v, 25) not in a,
                    'roa': prefix(v, 26) not in a,
                    'expire': slot == 3 or v == 6 or prefix(v, 28) not in a,
                    'shutdown': DRAIN in a.get(prefix(v, 20), {}).get('comm', []),
                    'blackhole': v == 6 or BLACKHOLE in a.get(SINK, {}).get('comm', []),
                    'deny': prefix(v, 22) not in a and prefix(v, 22) in b,
                    'only': prefix(v, 23) in a and prefix(v, 23) not in b,
                    'limit': v == 6 or (self.sessions[slot, v, 19].tx is None and prefix(v, 19) not in a),
                }
                for event in self.events:
                    if not checks.get(event, True):
                        return {'wait': [slot, v, event, self.sessions[slot, v, 19].notice]}
        return {'active': True, 'limit': [self.sessions[s, 4, 19].notice for s in SERVERS]}

    async def command(self, cmd, events=None):
        if cmd == 'check':
            return self.check()
        if cmd == 'start':
            self.events, self.sent = events, {}
            self.toggle(True)
            self.timer = aio.create_task(self.mark())
        elif cmd == 'witness':
            return self.witness()
        elif cmd == 'restore':
            self.toggle(False)
            self.restore_seq = self.seq
        elif cmd == 'returned':
            if self.seq == self.restore_seq:
                return {'wait': 'marker during recovery'}
            for s in SERVERS:
                for v in (4, 6):
                    a = self.sessions[s, v, 17].table
                    for i in (14, 15):
                        sender = self.sessions[s, v, i]
                        if not sender.tx or not sender.inputs.keys() <= a.keys():
                            return {'wait': [s, v, i]}
            return {'returned': True}
        elif cmd == 'stop':
            self.timer.cancel()
            await aio.gather(self.timer, return_exceptions=True)
            if not self.timer.cancelled():
                self.timer.result()
            seen = self.sessions[2, 4, 17].samples
            async with aio.timeout(15):
                while not self.sent.keys() <= seen.keys():
                    await aio.sleep(.02)
            self.sessions[2, 4, 16].change(MARK, None)
            return [[t, seen.pop(seq) - t] for seq, t in self.sent.items()]
        else:
            raise ValueError(cmd)
        return True


async def main():
    aliases(range(14, GUEST + 1))
    # SIOCSIFADDR returns before IPv6 duplicate address detection finishes.
    async with aio.timeout(10):
        while any(int(line.split()[4], 16) & 0x40
                  for line in Path('/proc/net/if_inet6').read_text().splitlines()):
            await aio.sleep(.05)
    exchange = Exchange(int(sys.argv[1]))
    while line := await aio.to_thread(sys.stdin.readline):
        try:
            print(json.dumps(await exchange.command(*json.loads(line))), flush=True)
        except Exception:
            print(json.dumps({'error': traceback.format_exc()}), flush=True)
            return


if __name__ == '__main__':
    aio.run(main())
