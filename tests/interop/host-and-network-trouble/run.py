"""A seeded sequence of route and config changes on one long-lived daemon."""

import argparse
import asyncio
from collections import Counter
import json
import random
import re
import time
import urllib.error

import grpc

from api import Api, BASE, certificates, metrics, pb, tls
from peers import Peers
from services import Services


SERVICES = 'slow-rtr restart-rtr bmp stream'.split()
BURST = 'mtu loss duplicate reorder reset bmp stream'.split()
CASES = 'loss reorder duplicate mtu down oneway address reset stop cpu memory fds threads full readonly slow removed'.split() + SERVICES
CASES += ['clock'] * 6
MARGIN = 65  # seconds for setup, probes and recovery around the fault
STEPS = [5, -5, 3600, -3600, 86400, -86400]


async def until(test, timeout=15):
    async with asyncio.timeout(timeout):
        while not await test():
            await asyncio.sleep(.05)


class Lab:
    async def start(self, cold, fallback):
        self.fallback = fallback
        self.peers, self.services = Peers(), Services()
        await self.services.start()
        async with asyncio.timeout(10):  # the supervisor starts in its own container
            while True:
                try:
                    self.reader, self.writer = await asyncio.open_unix_connection('/run/lab/control', limit=4 << 20)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    await asyncio.sleep(.05)
        certificates()
        self.base = BASE + self.services.config + self.peers.config
        self.text = self.base + self.range(240, 65001)
        await self.command('init', self.base)
        await self.connect()
        if cold:
            await self.cold_scrape()
        await self.api.dns(self.base)
        await self.peers.start()
        await until(self.ready)
        await self.api.control.TriggerMrtDump(pb.TriggerMrtDumpRequest())
        await self.warm()
        self.baseline = await self.command('sample')
        print('warm baseline', self.baseline)
        await self.command('logs')

    async def cold_scrape(self):
        # No blocking render worker exists yet. After a failed start, both
        # transports must be able to acquire the shared slot again.
        await self.command('threads', 0)
        try:
            await asyncio.to_thread(metrics, 7)
        except OSError as e:
            refusal = e
        else:
            raise AssertionError('first scrape unexpectedly succeeded at the task cap')
        finally:
            await self.command('clear')
        print('first scrape:', refusal)
        assert 'bgp_' in await asyncio.to_thread(metrics, 7)
        text = await self.api.control.GetMetrics(pb.MetricsRequest(), timeout=7)
        assert 'bgp_' in text.prometheus_text
        assert isinstance(refusal, urllib.error.HTTPError) and refusal.code == 500

    async def warm(self):
        # Policy source protection pins eight superseded config inodes. Fill
        # that ring before comparing fd counts, including on a new process.
        for n in range(10):
            await self.api.apply(self.base + self.range(241 + n, 65001))
        # Overlap the file and directory syncs with the once-per-second
        # interface inspection. Otherwise one or two blocking workers may
        # be alive, depending on scheduling and the last idle interval.
        await self.command('slow', 550)
        await self.api.apply(self.text)
        await self.command('clear')
        self.saved = await self.command('saved')
        await self.api.apply(self.base + self.range(251, 65001), 'warm')
        await self.api.cfg.AbortConfigTransaction(pb.AbortConfigTransactionRequest(confirm_id='warm'))
        await asyncio.to_thread(metrics)
        await self.command('doctor', 2, False)
        await asyncio.sleep(.15)

    async def command(self, *args):
        self.writer.write((json.dumps(args) + '\n').encode())
        line = await asyncio.wait_for(self.reader.readline(), 10)
        assert line, ('supervisor stopped', args[0])
        return json.loads(line)

    async def connect(self):
        self.api = Api()
        await asyncio.wait_for(self.api.channel.channel_ready(), 5)
        assert await tls()

    async def ready(self):
        self.peers.check()
        return self.peers.exact() and await self.services.healthy(self.api) and await self.api.recovered(self.peers)

    async def probe(self, name):
        async def health():
            try:
                return (await self.api.control.GetHealth(pb.HealthRequest(), timeout=.6)).healthy
            except grpc.aio.AioRpcError as e:
                assert e.code() in (grpc.StatusCode.DEADLINE_EXCEEDED, grpc.StatusCode.UNAVAILABLE), e
                return False

        async def scrape():
            try:
                text = await asyncio.to_thread(metrics, .6)
                assert 'bgp_rpki_vrps{afi="ipv4"} 1\n' in text
                if name == 'stream':
                    assert 'bgp_event_stream_subscribers{service="watch_events",source="route"} 1' in text
                return 'bgp_messages_received_total' in text
            except OSError:
                return False

        api, http = await asyncio.gather(health(), scrape())
        assert api == (name != 'stop'), (name, api)
        if name == 'threads':  # the controller cannot fork inside this cgroup
            return {'http': http, 'doctor': 'no fork'}
        assert http == (name not in ('stop', 'address', 'down', 'fds')), (name, http)
        if name in ('slow-rtr', 'restart-rtr'):
            await self.api.origin()
        doctor = await self.command('doctor', .25 if name == 'stop' else 2, self.fallback and name == 'full')
        if not doctor.startswith('{'):
            assert name in ('stop', 'fds', 'cpu', 'memory', 'oneway') and doctor == 'timeout', doctor[-500:]
            return doctor[:60]
        checks = json.loads(doctor)['checks']
        warnings = [c['name'] for c in checks if c['status'] in ('warn', 'fail', 'error')]
        if name == 'readonly':
            assert 'config_dir.writable' in warnings, warnings
        if name == 'full':
            assert 'state_dir.disk' in warnings and 'critically low' in doctor, warnings
            assert json.loads(doctor)['bundle'].startswith('/tmp/' if self.fallback else './')
        return warnings

    @staticmethod
    def range(octet, asn):
        return f'''\n[[dynamic_neighbors]]
prefix = "192.0.{octet}.0/24"
peer_group = "spare"
remote_asn = {asn}
'''

    async def resources(self, expected=None):
        for _ in range(150):
            after = await self.command('sample')
            if (after[0] in expected if expected else after[:2] == self.baseline[:2]):
                assert after[2] <= self.baseline[2] + 16 * 1024**2, (self.baseline, after)
                return after
            await asyncio.sleep(.1)
        raise AssertionError(('resource drift', self.baseline, after))

    async def history(self, seed, name, value, duration, crash):
        rng = random.Random(seed)
        p, api = self.peers, self.api
        print('begin', seed, name, value, duration, 'kill' if crash else '')
        start = time.monotonic()
        drops = len(p.drops)
        for _ in range(rng.randint(1, 4)):
            p.change(rng)
        await until(self.ready)
        octet = rng.randrange(1, 225)
        if f'192.0.{octet}.0/24' in self.text:
            octet += 1  # Replacing the same matcher's ASN is a session reshape.
        candidate = self.base + self.range(octet, 64512 + seed % 900)
        early = name not in ('full', 'readonly', 'slow')  # apply before the fault
        pending = early and (name == 'clock' or crash and seed % 2 == 0)
        if early:
            # A crash must interrupt the trial, so it may not expire before the kill.
            await api.apply(candidate, f'test-{seed}' if pending else '', timeout=int(duration) + MARGIN if crash else 3)
            if not pending:
                self.text, self.saved = candidate, await self.command('saved')
        if name == 'clock':
            await api.lease()
            history = (await api.cfg.ListConfigHistory(pb.ListConfigHistoryRequest())).entries
        await asyncio.sleep(.05)
        if name == 'threads':
            await asyncio.to_thread(metrics)
        before = await self.command('sample')
        event = await api.last_event()
        service = None
        if name in SERVICES:
            service = self.services.fault(name)
            await service.__aenter__()
        elif name != 'reset':
            await self.command(name, value)
        onset = time.monotonic()
        p.change(rng, burst=name in BURST, reset=name == 'reset')
        if not early:
            await api.apply(candidate, refuse=name != 'slow')
            if name == 'slow':
                assert time.monotonic() - onset >= value / 1000
                self.text, self.saved = candidate, await self.command('saved')
        if name == 'removed':
            try:
                await api.control.TriggerMrtDump(pb.TriggerMrtDumpRequest())
            except grpc.aio.AioRpcError as e:
                assert 'ermission denied' in str(e.details()), e
            else:
                raise AssertionError('unprivileged daemon recreated directory under /')
        if name == 'clock':
            await asyncio.sleep(.1)
            await api.shifted(value, event)
            breached = time.monotonic()
            p.overflow()
            p.all[0].reconnect.clear()
            p.change(rng, burst=True, reset=True)
            await asyncio.sleep(.3)
            routes = await api.rib.ListReceivedRoutes(pb.ListRoutesRequest(neighbor_address=p.all[0].addr))
            assert routes.routes and all(r.stale for r in routes.routes), 'missing GR retention'
        doctor = await self.probe(name)
        if name in ('down', 'address'):
            rows = await api.rib.ListReceivedRoutes(pb.ListRoutesRequest(page_size=1000))
            assert all(r.peer_address not in (p.all[0].addr, p.all[1].addr) for r in rows.routes)
        if name == 'clock' and not crash:
            await asyncio.sleep(max(0, breached + 2.5 - time.monotonic()))
            rows = await api.rib.ListReceivedRoutes(pb.ListRoutesRequest(neighbor_address=p.all[0].addr))
            assert not rows.routes, 'GR routes survived the local restart cap'
            p.all[0].reconnect.set()
        await asyncio.sleep(max(0, onset + duration - time.monotonic()))
        if name == 'clock' and not crash:
            status = await api.cfg.GetConfigTransactionStatus(pb.GetConfigTransactionStatusRequest())
            assert status.confirmation.status == 5, status
            assert 1 <= p.all[3].opened - breached < 5, 'prefix restart outside hold-down'
            assert not (await api.inject.ListInjectionLeases(pb.ListInjectionLeasesRequest())).leases
            entries = (await api.cfg.ListConfigHistory(pb.ListConfigHistoryRequest())).entries
            assert entries[0].sha256 == history[1].sha256 and entries[1].sha256 == history[0].sha256
            assert abs(entries[0].timestamp_unix_seconds - time.time() - value) < 5
        if crash:
            await self.command('kill')
            p.all[0].reconnect.set()
            await api.channel.close()
        if service:
            await service.__aexit__(None, None, None)
        await self.command('clear')
        if crash:
            await self.command('restart')
            await self.connect()
            if pending:
                assert 'bgp_config_transaction_lifecycle_total{operation="boot_revert",outcome="success"} 1' in (
                    await asyncio.to_thread(metrics)), 'no boot revert'
        await until(self.ready, 35)
        await self.api.origin()
        if name == 'removed':
            await self.api.control.TriggerMrtDump(pb.TriggerMrtDumpRequest())
        if name == 'clock':
            assert await tls(), 'client certificate did not recover'
        lost = [peer.split('.')[-1] for peer, _ in p.drops[drops:]]
        if not crash:
            allowed = {'clock': ['11', '14'], 'reset': ['11']}.get(name, [])
            if name in ('clock', 'reset'):
                assert sorted(lost) == allowed, lost
            for peer, when in p.drops[drops:]:
                suffix = peer.split('.')[-1]
                fast = name in ('address', 'down') and suffix in ('11', '12')
                expired = duration >= 6 and 6 <= when - onset <= 10
                assert fast or suffix in allowed or expired, (peer, when - onset)
            if duration >= 10:
                assert set(lost) == {'11', '12', '13', '14'}, lost
        assert (await self.api.plan(self.text)).status == 1
        assert await self.command('saved') == self.saved, 'config changed'
        scrape = await asyncio.to_thread(metrics)
        assert len(re.findall(r'^bgp_peer_session_state\{.*state="established".*\} 1$', scrape, re.M)) == 4
        assert re.findall(r'^bgp_outbound_route_drops_total\{.*\} (.+)$', scrape, re.M) == ['0'] * 4
        assert 'bgp_rpki_vrps{afi="ipv4"} 1\n' in scrape
        if name == 'stream' and not crash:
            async def released():  # the daemon drops the watch after the client is gone
                text = await asyncio.to_thread(metrics)
                return 'bgp_event_stream_subscribers{service="watch_events",source="route"} 0\n' in text
            await until(released, 5)
        logs = await self.command('logs')
        if crash:
            await self.warm()
            await self.command('logs')
        # A rollback pins its prior config. When that inode leaves the
        # eight-file history, it counts separately until the next rollback.
        expected = {self.baseline[0]} if crash or pending else {before[0]}
        if name == 'slow' and not crash:  # publication happened inside the fault
            expected.add(self.baseline[0] + 1)
        after = await self.resources(expected)
        messages = Counter(re.findall(r'"message":"([^"]+)"', logs))
        assert len(logs) < 1 << 20 and max(messages.values(), default=0) < 100 + 4 * duration, messages.most_common(3)
        if name == 'fds':
            assert 'listener accept failing; backing off' in logs, messages
        if name in ('address', 'down') and not crash:
            for suffix in ('11', '12'):
                if suffix in lost:
                    assert any('fast external failover: interface down, closing' in line and
                               f'.{suffix}\"' in line for line in logs.splitlines()), messages
        if name == 'clock' and not crash:
            assert 'peer automatically restarted after max-prefix hold-down' in logs
        if name == 'removed':
            assert 'on-demand MRT dump failed' in logs
        print('end', seed, name, round(time.monotonic() - start, 2), before, after, len(logs),
              doctor, [m[:80] for m in messages if re.search('fail|error|denied|limit|reset|lost|closed|down', m, re.I)][:5])


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--start', type=int, default=0)
    parser.add_argument('--count', type=int, default=len(CASES))
    parser.add_argument('--fault', choices=CASES)
    parser.add_argument('--duration', type=int)
    parser.add_argument('--kill', action='store_true')
    parser.add_argument('--cold', action='store_true', help='exercise thread exhaustion before any scrape')
    parser.add_argument('--fallback', action='store_true', help='force default doctor output past a full state directory')
    args = parser.parse_args()
    if args.count < 0:
        parser.error('--count must be nonnegative')
    if (args.duration or 0) + MARGIN > 86400:  # the API's longest confirmation window
        parser.error(f'--duration must be at most {86400 - MARGIN}')
    # The clock steps share a fault name but have distinct seeds.
    print('fault cases:', *(f'{seed}:{name}' for seed, name in enumerate(CASES)))
    lab = Lab()
    await lab.start(args.cold, args.fallback)
    for seed in range(args.start, args.start + args.count):
        rng = random.Random(seed)
        i = seed % len(CASES)
        name = args.fault or CASES[i]
        value = dict(clock=STEPS[(i - len(CASES)) % 6], loss=1 + seed * 7 % 20, duplicate=15,
                     reorder=50, mtu=600, oneway=rng.choice(['in', 'out']), slow=75, cpu=.1).get(name, 0)
        crash = args.kill or seed % 17 == 9
        duration = .15
        if name in ('down', 'stop'):
            duration = args.duration or 1
        elif name == 'clock' and not crash:
            duration = 5.3
        async with asyncio.timeout(duration + MARGIN):
            await lab.history(seed, name, value, duration, crash)
    # A fresh process has already run the reference workload once, just
    # like startup. Repeating it can grow the blocking pool a second time.
    if args.count and not crash:
        await lab.warm()
    print('warm recovery', await lab.resources())
    lab.peers.check()
    await lab.api.channel.close()
    print('PASS', args.count)


if __name__ == '__main__':
    asyncio.run(main())
