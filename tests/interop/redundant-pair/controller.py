"""Manual two-speaker controller history. Run from the repository root with -B."""

import argparse
import json
import random
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from cd_native import Edge
from cd_server import EDGES, Speaker
from cd_wire import Recorder
from flow import digest
from flow_neighbors import CONTROLLERS, docker, make_network, wait_for

BASE = {
    'a': {'fs 192.0.2.1/32': 0, 'fs 2001:db8::1/128': 65536},
    'b': {'fs 192.0.2.2/32': 0, 'fs 2001:db8::2/128': 65536,
          'bh 192.0.2.2/32': 666, 'bh 2001:db8::2/128': 666},
}


def history(seed):
    rng = random.Random(seed)
    axes = [list(axis.split()) for axis in ('change duplicate stop cut operator burst',
                                            'planned kill upgrade reload expire token',
                                            'gr cold limit slow blackhole overlap')]
    for axis in axes:
        rng.shuffle(axis)
    for events in zip(*axes, strict=True):
        size = rng.randint(10, 200)
        yield dict(seed=seed, events=events, size=size, point=rng.randrange(1, size))


def rows(slot, wanted):
    return {(slot, *key.split()): value for key, value in wanted.items()}


def difference(expected, actual):
    for key in expected.keys() | actual.keys():
        if expected.get(key) != actual.get(key):
            return [key, expected.get(key), actual.get(key)]


def controls(want, observed):
    assert not difference(want, observed)
    key = ('a', 'fs', '192.0.2.1/32')
    missing = observed.copy()
    del missing[key]
    mutations = [missing, observed | {key: 65536}, observed | {('a', 'fs', '192.0.2.99/32'): 0}]
    proof = [difference(want, table) for table in mutations]
    assert all(proof), proof
    return proof


class Day:
    def __init__(self, args, stack):
        self.out = args.out
        self.out.mkdir(mode=0o700)
        self.stream = stack.enter_context((self.out / 'events.jsonl').open('w', buffering=1))
        current, previous = digest(args.bin / 'rustbgpd'), digest(args.previous)
        assert current != previous
        self.log(current=current, previous=previous)
        net = 'cd-' + uuid4().hex[:10]
        make_network(net)
        stack.callback(docker, 'network', 'rm', net)
        self.edges = {}
        for name, ip in EDGES.items():
            if name != 'wire':
                edge = Edge(stack, net, name, ip)
                edge.start()
                self.edges[name] = edge
        self.speakers = {s: Speaker(stack, net, s, args) for s in CONTROLLERS}
        self.wire = stack.enter_context(Recorder(self.out))
        self.edges['wire'] = self.wire
        self.pool = stack.enter_context(ThreadPoolExecutor(max_workers=8))
        for slot, speaker in self.speakers.items():
            speaker.start()
            speaker.command('reconcile', wanted=BASE[slot])
        want = self.wanted()
        self.quiet(want)
        self.log(controls=controls(want, self.wire.snapshot()))

    def log(self, **fields):
        print(json.dumps(dict(ns=time.monotonic_ns(), **fields)), file=self.stream)

    def wanted(self):
        result = {}
        for s, speaker in self.speakers.items():
            result.update(rows(s, json.loads(speaker.file.read_text())))
        return result

    def quiet(self, want):
        for speaker in self.speakers.values():
            speaker.check()
        for name, edge in self.edges.items():
            deadline = time.monotonic() + 30
            while diff := difference(want, edge.snapshot()):
                if time.monotonic() >= deadline:
                    raise AssertionError((name, diff))
                time.sleep(.05)

    def observe(self, name, changes, adding):
        # Every key was absent (present for withdrawals) at the preceding cut.
        # Time at the end of a native read gives a sampled bound, not wire time.
        remaining = set(changes)
        times = {}
        deadline = time.monotonic() + 45
        while remaining:
            table = self.edges[name].snapshot()
            now = time.monotonic_ns()
            for key in remaining:
                k = ('a', *key.split())
                if (table.get(k) == changes[key] if adding else k not in table):
                    times[key] = now
            remaining.difference_update(times)
            if time.monotonic() >= deadline:
                raise TimeoutError((name, adding, sorted(remaining)[:3], list(table.items())[:5]))
            if remaining:
                time.sleep(.01)
        return times

    def disturbance(self, event, size, injected):
        if event in ('cold', 'gr'):
            self.wire.restart(event == 'gr')
        elif event == 'slow':
            self.wire.slow(True)
            try:
                assert injected.wait(30)
            finally:
                self.wire.slow(False)
        elif event == 'limit':
            before = self.wire.trips
            self.wire.limit(size // 2)
            try:
                wait_for(lambda: self.wire.trips > before, label='edge prefix limit')
                # The scripted edge holds off reconnecting until the operator
                # clears the speaker's NOTIFICATION streak in Idle.
                speaker = self.speakers['a']
                ip = EDGES['wire']
                wait_for(lambda: speaker.neighbors()[ip]['state'] == 'Idle', label='Cease received')
                speaker.cli_raw('neighbor', ip, 'enable')
            finally:
                self.wire.limit(0)

    def replayed(self, binary, starts):
        # GR can preserve an old copy. Record when each native view agrees
        # after reconnect, without treating that as a new UPDATE timestamp.
        assert set(starts) == set(BASE['b'])
        times = {}
        for name, edge in self.edges.items():
            deadline = time.monotonic() + 30
            while True:
                actual = {k: v for k, v in edge.snapshot().items() if k[0] == 'b'}
                if actual == rows('b', BASE['b']):
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError((name, binary, actual))
                time.sleep(.05)
            times[name] = time.monotonic_ns() - min(starts.values())
        self.log(replay=binary, verified=times)

    def filtered(self):
        def denied():
            table = self.edges['bird'].snapshot()
            return ({k: v for k, v in table.items() if k[0] == 'b'} ==
                    rows('b', {k: v for k, v in BASE['b'].items() if k.startswith('bh ')}))
        wait_for(denied, 10, label='BIRD has only blackholes from B')

    def run(self, seed, events, size, point):
        action, maintenance, edge = events
        a, b = self.speakers.values()
        group = dict(seed=seed, events=events, size=size, point=point)
        if edge in ('gr', 'cold') and self.wire.gr != (edge == 'gr'):
            # The old session, not just the new OPEN, must have the chosen capability.
            self.wire.restart(edge == 'gr', prepare=True)
            self.quiet(self.wanted())
        self.log(begin=group)
        print(group, flush=True)
        changes = {f'fs 198.51.100.{i}/32' if i % 2 else f'fs 2001:db8:100::{i:x}/128': 0
                   for i in range(1, size + 1)}
        key = next(iter(changes))
        if edge == 'blackhole':
            for rule in list(changes)[:2]:
                changes['bh ' + rule.split()[1]] = 666
        else:
            # An independent unicast marker exercises the live stream every group.
            changes['bh 203.0.113.8/32'] = 666
        if edge == 'overlap':
            changes.update({k: v for k, v in BASE['b'].items() if k.startswith('fs ')})
        injected = threading.Event()
        readers = {n: self.pool.submit(self.observe, n, changes, True) for n in self.edges}
        fault = self.pool.submit(self.disturbance, edge, size, injected)
        admin = self.pool.submit(b.maintain, maintenance, self.filtered, self.replayed)
        try:
            calls = a.inject(BASE['a'] | changes, action, point, key)
        finally:
            injected.set()
        fault.result()
        arrived = {n: f.result() for n, f in readers.items()}
        replaced = {}
        if action == 'change':
            changes[key] = 65536
            updated = a.command('reconcile', wanted=BASE['a'] | changes)
            assert set(updated) == {key}
            readers = {n: self.pool.submit(self.observe, n, {key: 65536}, True) for n in self.edges}
            replaced = {n: f.result()[key] - updated[key] for n, f in readers.items()}
        admin.result()
        want = self.wanted()
        assert want == rows('a', BASE['a'] | changes) | rows('b', BASE['b'])
        self.quiet(want)
        readers = {n: self.pool.submit(self.observe, n, changes, False) for n in self.edges}
        end = time.monotonic_ns()
        deletes = a.command('reconcile', wanted=BASE['a'])
        gone = {n: f.result() for n, f in readers.items()}
        assert set(deletes) == set(calls) == set(changes)
        want = self.wanted()
        assert want == rows('a', BASE['a']) | rows('b', BASE['b'])
        self.quiet(want)
        timing = {}
        for name, observed in arrived.items():
            add = [t - calls[k] for k, t in observed.items()]
            withdraw = [t - deletes[k] for k, t in gone[name].items()]
            assert min(add + withdraw) >= 0
            timing[name] = dict(add=max(add), withdraw=max(withdraw), last=max(gone[name].values()) - end)
        self.log(**group, timing=timing, arrived=arrived, gone=gone, end=end, replaced=replaced, difference=None)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bin', type=Path, default=Path('target/release'))
    p.add_argument('--previous', required=True, type=Path)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--seed', type=int, default=8100)
    p.add_argument('--count', type=int, default=1)
    p.add_argument('--replay', type=Path)
    args = p.parse_args()
    args.bin, args.previous = args.bin.resolve(), args.previous.resolve()
    groups = (json.loads(args.replay.read_text()) if args.replay else
              [g for seed in range(args.seed, args.seed + args.count) for g in history(seed)])
    with ExitStack() as stack:
        day = Day(args, stack)
        for group in groups:
            day.run(**group)


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as exc:
        print(exc.output, exc.stderr, file=sys.stderr)
        raise
