#!/usr/bin/env python3
"""Compare every member with a fixed, freshly started pair after each triple."""

import argparse
import gzip
import json
import os
import select
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack
from pathlib import Path

from day import Day, difference, digest
from neighbors import BASE, HERE, Node, docker, wait_for

sys.path.insert(0, str(HERE.parent / 'exchange-filters'))
sys.path.insert(0, str(HERE.parents[1] / 'support'))
from xd_inputs import NATIVE, SERVERS, schedule
from xd_server import CLI, Server
import xd_native


def controller(stack, node, *args):
    proc = subprocess.Popen(['docker', 'exec', '-i', node.name, 'python', *args],
                            text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    stack.callback(proc.wait, timeout=10)
    stack.callback(proc.stdin.close)

    def request(value):
        proc.stdin.write(json.dumps(value) + '\n')
        proc.stdin.flush()
        if not select.select([proc.stdout], [], [], 30)[0]:
            raise TimeoutError(args)
        result = json.loads(proc.stdout.readline())
        if isinstance(result, dict) and 'error' in result:
            raise RuntimeError(result['error'])
        return result
    return request


class Lab:
    record = Day.record
    save_logs = Day.save_logs

    def __init__(self, args, stack):
        self.out, self.size = args.out, args.size
        self.out.mkdir(mode=0o700)
        self.nodes, self.rs = {}, {}
        self.reference = None
        net = 'xd-' + os.urandom(4).hex()
        v4, v6 = f'10.78.{args.lan}.', f'fd78:{args.lan}::'
        os.environ.update(LAN4=v4, LAN6=v6)
        docker('network', 'create', '--internal', '--ipv6', '--subnet', v4 + '0/24',
               '--subnet', v6 + '/64', net)
        stack.callback(docker, 'network', 'rm', net)
        self.record(network=net, size=args.size, bird=args.bird, start=time.time_ns())
        if args.bird:
            image = net + '-image'
            docker('create', '--name', image, '--network', 'none', 'bird:v2.20.1-m104')
            try:
                for binary in ('bird', 'birdc'):
                    docker('cp', f'{image}:/usr/sbin/{binary}', str(self.out))
            finally:
                docker('rm', image)
        for i in (*SERVERS, 5, *NATIVE):
            mounts = ['-v', f'{self.out.resolve()}:/work', '-v', f'{HERE.parents[1]}:/tests:ro',
                      '-w', '/tests/interop/redundant-pair', '-e', 'PYTHONDONTWRITEBYTECODE=1',
                      '-e', 'PYTHONPATH=../exchange-filters:../daemon-comparison:../../support',
                      '-e', f'LAN4={v4}', '-e', f'LAN6={v6}']
            image = BASE
            if i in NATIVE:
                image = xd_native.image(i)
                if i == xd_native.FRR:
                    mounts.append('--cap-add=SYS_ADMIN')  # zebra
            if i in SERVERS and not args.bird:
                for name in ('rustbgpd', 'rbgp', 'rs-config-render', 'previous'):
                    src = args.previous if name == 'previous' else args.bin / name
                    mounts.extend(['-v', f'{src.resolve(strict=True)}:/usr/local/bin/{name}:ro'])
            n = self.nodes[i] = Node(stack, net, i, v4, v6, image, mounts)
            if i in SERVERS:
                self.rs[i] = Server(n, i, args)
                self.rs[i].cache = controller(stack, n, 'xd_cache.py')
                if args.bird:
                    n.exec('cp /work/bird /work/birdc /usr/local/bin/')
        stack.callback(self.save_logs)
        self.pool = stack.enter_context(ThreadPoolExecutor(max_workers=6))

    def start(self, stack):
        # A session opened before DAD finishes can gain a second IPv6 next
        # hop on reconnect. Do not compare two different member inputs.
        def addresses(n):
            lines = n.exec('cat /proc/net/if_inet6').splitlines()
            return any(row.startswith('fe80') and int(row.split()[4], 16) & 0x48 == 0
                       for row in lines)
        wait_for(lambda: all(addresses(n) for n in self.nodes.values()), label='link-local DAD')
        list(self.pool.map(lambda s: s.start(), self.rs.values()))
        self.peers = controller(stack, self.nodes[5], 'xd_peers.py', str(self.size))
        list(self.pool.map(lambda i: xd_native.start(self.nodes[i], i), NATIVE))
        self.quiet()
        query = ('birdc -s /lab/bird.ctl show route for 45.27.0.0/24' if self.rs[2].bird else
                 CLI + f'rib received {self.nodes[2].local.rsplit(".", 1)[0]}.27 --rejected')
        docker('exec', '-d', self.nodes[2].name, 'sh', '-ec',
               f'while {query} >/dev/null; do date +%s >>/work/queries; sleep .2; done')
        wait_for(lambda: (self.out / 'queries').stat().st_size, label='looking glass')

    def command(self, *args):
        return self.peers(args)

    def until(self, command, seconds=60):
        end = time.monotonic() + seconds
        while True:
            result = self.command(command)
            if 'wait' not in result:
                return result
            if time.monotonic() > end:
                self.record(failed=command, last=result)
                raise AssertionError(result)
            time.sleep(.1)

    def capture(self, i):
        if i in SERVERS:
            return self.rs[i].snapshot()
        return xd_native.snapshot(self.nodes[i], i, self.out)

    def quiet(self):
        wire = self.until('check')
        if 'proof' in wire:
            self.record(mutations=wire['proof'])
            wire = self.until('check')
        targets = (*SERVERS, *NATIVE)
        previous = None
        end = time.monotonic() + 20
        while True:
            try:
                jobs = {i: self.pool.submit(self.capture, i) for i in targets}
                wait(jobs.values())  # one outstanding command per persistent shell
                tables = {i: job.result() for i, job in jobs.items()}
                sizes = {i: len(t) for i, t in tables.items()}
                expected = self.rs[2].count
                assert all(sizes[i] == expected for i in SERVERS), sizes
                assert all(sizes[i] == 2 * (expected - 2) for i in NATIVE), sizes
                assert tables[2] == tables[3], difference({2: tables[2]}, {2: tables[3]})
                if self.reference is None and previous is None:
                    previous = tables
                    continue
                diff = difference(self.reference or previous, tables)
                if self.reference is None:
                    previous = tables
                assert not diff, diff
                self.until('check')
                if self.reference is None:
                    self.reference = tables
                    with gzip.open(self.out / 'fresh.json.gz', 'wt', compresslevel=1) as f:
                        json.dump(tables, f)
                    self.record(fresh=sizes, wire=wire['paths'])
                return sizes
            except AssertionError as error:
                if time.monotonic() >= end:
                    self.record(difference=str(error)[:2000])
                    raise
                time.sleep(.3)

    def step(self, seed, events):
        a, b = self.rs.values()
        for s in (a, b):
            s.account(events)
        self.record(seed=seed, begin=events, time=time.time_ns())
        queries = self.out / 'queries'
        before = queries.stat().st_size
        start = time.monotonic_ns()
        self.command('start', events)
        upgrade = self.pool.submit(b.upgrade) if 'upgrade' in events else None
        for active in (True, False):
            if not active:
                self.command('restore')
            for event in events:
                if event in ('irr', 'join'):
                    for s in (a, b):
                        s.reload(event if active else None)
                elif event == 'roa':
                    for s in (a, b):
                        s.roa(active)
                elif event == 'offline':
                    b.offline(active)
                elif event == 'expire':
                    a.expire(active)
                elif event == 'limit' and not active:
                    for s in (a, b):
                        s.clear()
            if active:
                evidence = self.until('witness', 15)
                if 'limit' in events and not a.bird:
                    assert all(n and n.startswith('0601') for n in evidence['limit']), evidence
                # Restore just before a tick to sample the returning bulk table too.
                elapsed = (time.monotonic_ns() - start) / 1e9
                time.sleep(int(elapsed) + 1.99 - elapsed)
                restore = time.monotonic_ns()
        if upgrade:
            upgrade.result()
        self.until('returned')
        samples = self.command('stop')
        assert queries.stat().st_size > before, 'looking glass stopped'
        sizes = self.quiet()
        self.record(seed=seed, events=events, start=start, restore=restore, samples=samples,
                    slowest_ms=max(ns for _, ns in samples) / 1e6, paths=sizes, end=time.time_ns())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--bin', type=Path, default=Path('target/release'))
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--lan', type=int, default=143, choices=range(1, 255), metavar='N')
    parser.add_argument('--seed', type=int, default=7100)
    parser.add_argument('--count', type=int, default=1)
    parser.add_argument('--size', type=int, default=50, choices=range(3, 4097), metavar='N')
    parser.add_argument('--bird', action='store_true')
    parser.add_argument('--replay', type=Path, help='JSON array of [seed, triple] pairs')
    args = parser.parse_args()
    if not args.bird:
        if not args.previous or subprocess.check_output(
            [args.previous.resolve(), '--version'], text=True).strip() != 'rustbgpd 0.90.4':
            parser.error('supply a separate 0.90.4 release binary')
        hashes = [digest(p) for p in (args.previous, args.bin / 'rustbgpd')]
        if hashes[0] == hashes[1]:
            parser.error('identical daemon executables')
        print(hashes, flush=True)
    groups = (json.loads(args.replay.read_text()) if args.replay else
              [(s, g) for s in range(args.seed, args.seed + args.count) for g in schedule(s)])
    with ExitStack() as stack:
        lab = Lab(args, stack)
        lab.start(stack)
        for seed, events in groups:
            lab.step(seed, events)


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as exc:
        print(exc.stdout, exc.stderr, file=sys.stderr)
        raise
