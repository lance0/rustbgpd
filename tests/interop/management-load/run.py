"""Replay the same route schedule in a fresh daemon for every client mix."""

import argparse
import asyncio
from collections import defaultdict
from contextlib import asynccontextmanager
import gc
from ipaddress import IPv4Address
import json
from math import ceil
import os
from pathlib import Path
import secrets
import signal
import sys
from time import monotonic, monotonic_ns

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc

import adapters
import reads
import streams
import writes

GROUPS = {'watch': streams.watches, 'read': reads.run, 'monitor': adapters.monitoring,
          'adapters': adapters.run, 'write': writes.run, 'boundary': streams.boundaries}


def config(root):
    text = f'''config_epoch = 2
[global]
asn = 64512
router_id = "192.0.2.254"
cluster_id = "192.0.2.254"
listen_addresses = ["127.0.0.1"]
listen_port = 1179
runtime_state_dir = "{root}"
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:9179"
[global.telemetry.grpc_uds]
path = "{root}/api.sock"
[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
token_file = "{root}/token"
principal = "observer"
[security.grpc.roles]
observer = "observer"
[policy]
import_chain = ["ingress"]
export_chain = ["egress"]
[policy.definitions.ingress]
default_action = "permit"
[[policy.definitions.ingress.statements]]
prefix = "198.51.100.2/32"
action = "deny"
[policy.definitions.egress]
default_action = "permit"
[[policy.definitions.egress.statements]]
prefix = "192.0.2.200/32"
action = "deny"
'''
    for i in range(11, 53):
        text += f'''[[neighbors]]
address = "127.0.0.{i}"
remote_asn = {65000 + i if i <= 50 else 64512}
description = "peer-{i}"
hold_time = 90
'''
        if i <= 50:
            text += 'route_server_client = true\nfamilies = ["ipv4_unicast", "ipv4_flowspec"]\n'
        else:
            text += ('route_reflector_client = true\ndisable_ipv4_unicast = true\n'
                     'families = ["l3vpn_ipv4_unicast", "l2vpn_evpn"]\n')
    return text


def summary(samples):
    values = sorted(samples)
    return [len(values), *(round(values[ceil(q * len(values)) - 1] * 1000, 3) for q in (.5, .99, 1))]


@asynccontextmanager
async def process(*args, **kwargs):
    p = await asyncio.create_subprocess_exec(*args, **kwargs)
    try:
        yield p
    finally:
        if p.returncode is None:
            p.terminate()
            try:
                await asyncio.wait_for(p.wait(), 15)
            except TimeoutError:
                p.kill()
                await p.wait()
                raise


class Stage:
    def __init__(self, args, name, repeat):
        self.root = args.out.resolve() / f'{repeat}-{name}'
        self.root.mkdir(mode=0o700, parents=True)
        self.path = self.root / 'config.toml'
        (self.root / 'token').write_text(secrets.token_hex(32))
        self.path.write_text(config(self.root))
        self.addr = f'unix://{self.root}/api.sock'
        self.bin, self.routes, self.seconds, self.seed = args.bin.resolve(), args.routes, args.seconds, args.seed
        self.stop, self.subscribed, self.config_lock = asyncio.Event(), asyncio.Event(), asyncio.Lock()
        self.keys, self.accepted, self.sent = set(), set(), set()
        self.samples, self.stats, self.reloads = defaultdict(list), [], []
        self.coverage = {}
        self.groups = [k for k in GROUPS if name in (k, 'all')]

    def channel(self):
        return grpc.aio.insecure_channel(self.addr, options=[('grpc.default_authority', 'localhost'),
                                                           ('grpc.use_local_subchannel_pool', 1)])

    def record(self, name, code, elapsed):
        self.samples[f'{name}:{code}'].append(elapsed)

    async def call(self, name, method, request, timeout=5, *, return_error=False):
        start = monotonic()
        try:
            reply = await method(request, timeout=timeout)
        except grpc.aio.AioRpcError as exc:
            key = exc.code().name
            if not self.samples[f'{name}:{key}']:
                print(name, key, (exc.details() or '')[:180], file=sys.stderr)
            self.record(name, key, monotonic() - start)
            return exc if return_error else None
        self.record(name, 'OK', monotonic() - start)
        return reply

    async def pause(self, seconds):
        try:
            return await asyncio.wait_for(self.stop.wait(), seconds)
        except TimeoutError:
            return False

    def sample(self):
        proc = Path(f'/proc/{self.daemon.pid}')
        fields = dict(row.split(':', 1) for row in (proc / 'status').read_text().splitlines())
        self.stats.append([int(fields['VmRSS'].split()[0]), int(fields['Threads']), len(os.listdir(proc / 'fd'))])

    async def observe(self):
        while not self.stop.is_set():
            self.sample()
            start = monotonic()
            async with asyncio.timeout(3):
                r, w = await asyncio.open_connection('127.0.0.1', 9179)
                w.write(b'GET /readyz HTTP/1.0\r\nHost: localhost\r\n\r\n')
                line = await r.readline()
                w.close()
                await w.wait_closed()
            self.record('ready', line.split()[1].decode(), monotonic() - start)
            await self.pause(.25)

    async def reload(self):
        async with self.config_lock, self.channel() as ch, asyncio.timeout(45):
            text = self.path.read_text()
            a, b = '192.0.2.200/32', '192.0.2.201/32'
            if b in text:
                a, b = b, a
            assert text.count(a) == 1
            self.path.write_text(text.replace(a, b))
            get = rpc.ConfigServiceStub(ch).GetLastSighupReload
            start = monotonic_ns() // 1000
            self.daemon.send_signal(signal.SIGHUP)
            while True:
                record = (await get(pb.GetLastSighupReloadRequest(), timeout=5)).record
                if record.started_monotonic_micros >= start:
                    assert record.outcome == 'complete' and record.applied_total, record
                    self.reloads.append(record.finished_unix_millis - record.started_unix_millis)
                    return
                await asyncio.sleep(.02)

    async def exercise(self, pipe):
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(self.observe())
            if 'watch' in self.groups:
                tasks.create_task(streams.watches(self))
                await asyncio.wait_for(self.subscribed.wait(), 20)
            for group in self.groups:
                if group != 'watch':
                    tasks.create_task(GROUPS[group](self))
            start = monotonic()
            for tick in range(self.seconds * 10):
                await asyncio.sleep(max(0, start + tick / 10 - monotonic()))
                if tick == self.seconds * 3:
                    pipe.write(b'down\n')
                if tick == self.seconds * 3 + 10:
                    pipe.write(b'up\n')
                if tick % 600 == min(300, self.seconds * 6):
                    tasks.create_task(self.reload())
                ip = str(IPv4Address((11 << 24) + tick))
                self.sent.add(ip)
                pipe.write(f'{ip}\n'.encode())
                await pipe.drain()
            await asyncio.sleep(max(0, start + self.seconds - monotonic()))
            self.stop.set()

    async def run(self):
        print('starting', self.root.name, flush=True)
        with (self.root / 'daemon.log').open('w') as log:
            async with process(self.bin / 'rustbgpd', self.path, stdout=log, stderr=log) as self.daemon:
                async with asyncio.timeout(15):
                    while not (self.root / 'api.sock').exists():
                        assert self.daemon.returncode is None, (self.root / 'daemon.log').read_text()[-900:]
                        await asyncio.sleep(.05)
                    async with self.channel() as ch:
                        await ch.channel_ready()
                async with process(sys.executable, Path(__file__).with_name('peers.py'), str(self.routes),
                                   stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE) as peer:
                    assert peer.stdout and peer.stdin
                    assert await asyncio.wait_for(peer.stdout.readline(), 180) == b'ready\n'
                    load = os.getloadavg()[0]
                    self.sample()
                    await self.exercise(peer.stdin)
                    # Unread grpc.aio calls can keep client sockets in reference
                    # cycles. Release them before measuring the daemon at rest.
                    gc.collect()
                    await asyncio.sleep(5)
                    self.sample()
                    peer.stdin.write(json.dumps(sorted(self.accepted)).encode() + b'\n')
                    payload = await asyncio.wait_for(peer.stdout.readline(), 130)
                    assert await peer.wait() == 0
                    times, margin = json.loads(payload)
                    assert len(times) == len(self.sent)
                    result = dict(stage=self.root.name, routes=self.routes, seed=self.seed, seconds=self.seconds,
                                  load=[load, os.getloadavg()[0]], delivery=summary(times), margin=round(margin, 3),
                                  reload_ms=self.reloads, accepted=sorted(self.accepted), coverage=self.coverage,
                                  resources=[self.stats[0], list(map(max, zip(*self.stats))), self.stats[-1]],
                                  calls={k: summary(v) for k, v in sorted(self.samples.items())})
                    (self.root / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
                    print(json.dumps(result), flush=True)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--bin', type=Path, default=Path('target/ci'))
    parser.add_argument('--seed', type=int, default=20261229)
    parser.add_argument('--seconds', type=int, default=60)
    parser.add_argument('--routes', type=int, default=200000)
    parser.add_argument('--repeat', type=int, default=2)
    stages = ['control', *GROUPS, 'all']
    parser.add_argument('--stages', choices=stages, nargs='+', default=stages)
    args = parser.parse_args()
    if not __debug__ or not (5 <= args.seconds <= 180 and 1 <= args.routes <= 1 << 24 and args.repeat > 0):
        parser.error('enable assertions; use 5..180 seconds, 1..16777216 routes and a positive repeat count')
    os.umask(0o077)
    for repeat in range(1, args.repeat + 1):
        for name in args.stages:
            async with asyncio.timeout(args.seconds + 360):
                await Stage(args, name, repeat).run()


if __name__ == '__main__':
    asyncio.run(main())
