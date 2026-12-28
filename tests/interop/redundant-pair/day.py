#!/usr/bin/env python3
"""Run concurrent, reversible maintenance steps on the redundant pair."""

import argparse
import gzip
import hashlib
import json
import os
import random
import signal
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from neighbors import BASE, HERE, Node, bird_adapter, docker, frr_adapter, gopeer_adapter, wait_for
import day_evpn
import day_forward
import day_routes
import day_rr
import day_views

FRR = frr_adapter.image('frr10.7')
EVENTS = (
    'join',
    'policy',
    'rt',
    'move',
    'drain',
    'upgrade',
    'expire',
    'maintenance',
    'link',
    'restart',
    'refresh',
    'pause',
)
# Don't stop both RRs, use one node's control shell concurrently, or require
# a new session while the client is suspended or the reflector is absent.
CONFLICTS = (
    {'drain', 'upgrade', 'join'},
    {'drain', 'policy', 'expire'},
    {'upgrade', 'refresh'},
    {'restart', 'move'},
    {'pause', 'upgrade'},
    {'upgrade', 'restart'},
    {'upgrade', 'link'},
)


def schedule(seed):
    rng = random.Random(seed)
    deck = list(EVENTS)
    while True:
        rng.shuffle(deck)
        steps = [deck[i : i + 3] for i in range(0, len(deck), 3)]
        if all(len(group.intersection(step)) < 2 for group in CONFLICTS for step in steps):
            return steps


def difference(expected, observed):
    result = {}
    for peer in expected.keys() | observed.keys():
        before, after = expected.get(peer, []), observed.get(peer, [])
        if before != after:
            a, b = Counter(before), Counter(after)
            missing, extra = a - b, b - a
            if missing or extra:
                result[peer] = {
                    'missing': missing.total(),
                    'extra': extra.total(),
                    'examples': [next(iter(missing), None), next(iter(extra), None)],
                }
    return result


def prove(reference):
    # Mutate just one client, after collection and before comparison. A wrong
    # attribute must cause both a missing original and an unexpected path.
    paths = reference[13]
    row = paths[0]
    changed = row.replace('localpref 100,', 'localpref 99,')
    stale = row.replace('10.216.0.1/32', '192.0.2.253/32').replace('  Local', '  Local, (stale)')
    if changed == row or '192.0.2.253/32' not in stale or '(stale)' not in stale:
        raise AssertionError(f'unexpected FRR probe path: {row}')
    cases = {
        'missing': (paths[1:], 1, 0),
        'attribute': ([changed, *paths[1:]], 1, 1),
        'stale': ([*paths, stale], 0, 1),
    }
    results = {}
    for name, (broken, missing, extra) in cases.items():
        found = difference(reference, {**reference, 13: broken})
        if found.keys() != {13} or (found[13]['missing'], found[13]['extra']) != (missing, extra):
            raise AssertionError((name, found))
        results[name] = found
    return results


def reflector(n, out):
    rid = int(n.local.split('.')[-1])
    report = json.loads(n.cli('doctor'))
    with (out / f'doctor{rid}.log').open('a') as log:
        print(json.dumps({'time': time.time_ns(), 'checks': report['checks']}), file=log)
    for check in report['checks']:
        if check['status'] == 'ok':
            continue
        # No RPKI or ASPA feeds in this iBGP lab. Expiry is verified in policy().
        if check['status'] == 'warn':
            if check['name'] in ('rpki.invalid_route_policy', 'aspa.invalid_route_policy'):
                continue
            if (
                check['name'] == 'config.transaction'
                and check['detail'].startswith('config transaction day-')
                and 'automatically rolled back after its deadline' in check['detail']
            ):
                continue
        raise AssertionError(check)
    result = []
    for command in ('rib', 'rib vpn', 'rib rtc', 'evpn'):
        # Avoid feeding tens of MB of pretty-printed JSON through docker exec.
        name = f'rr{rid}-{command.replace(" ", "-")}.json'
        deadline = time.monotonic() + 15
        while True:
            try:
                n.cli(f'{command} >/work/{name}')
                break
            except subprocess.CalledProcessError as exc:
                # WALK_INVALIDATED: discard all pages, never splice two generations.
                if (
                    'aborted: the route table changed during the walk' not in exc.output
                    or time.monotonic() >= deadline
                ):
                    raise
                print(f'{n.name} {command}: walk invalidated, starting at page one', flush=True)
                time.sleep(0.2)
        rows = json.loads((out / name).read_bytes())
        for row in rows:
            row.pop('received_at_epoch_seconds', None)
            result.append(command + ':' + json.dumps(row, separators=(',', ':')))
    return sorted(result)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


class Day:
    def __init__(self, args, stack):
        self.out = args.out.resolve()
        self.out.mkdir(mode=0o700)
        for sender in day_forward.PREFERRED:
            (self.out / str(sender)).mkdir()
        self.size, self.frr = args.size, args.frr
        self.nodes = {}
        bird = bird_adapter.image('bird3.4.1')
        gobgp = gopeer_adapter.image('gobgp4.12')
        self.reference = None
        net = 'rd-' + os.urandom(4).hex()
        prefix, v6 = f'198.18.{args.lan}.', f'fd00:{args.lan}::'
        docker(
            'network',
            'create',
            '--internal',
            '--ipv6',
            '--subnet',
            prefix + '0/24',
            '--subnet',
            v6 + '/64',
            net,
        )
        stack.callback(docker, 'network', 'rm', net)
        mounts = ['-v', f'{self.out}:/work', '-v', f'{HERE.parent}:/interop:ro']
        for i in (*day_rr.RR, *day_rr.CLIENTS, 19):
            image = {16: bird, 17: gobgp, 18: gobgp}.get(i, FRR)
            options = list(mounts)
            if i in day_rr.RR and not self.frr:
                image = BASE
                for name, path in [
                    ('rustbgpd', args.bin / 'rustbgpd'),
                    ('rbgp', args.bin / 'rbgp'),
                    ('previous', args.previous),
                ]:
                    options.extend(['-v', f'{path.resolve()}:/usr/local/bin/{name}:ro'])
            if 11 <= i <= 15 or (self.frr and i in day_rr.RR):
                options.append('--cap-add=SYS_ADMIN')  # zebra in the FRR image
            if i == 16:
                options += ['--sysctl', 'net.ipv4.tcp_rmem=4096 8192 16384']
            n = Node(stack, net, i, prefix, v6, image, options)
            n.frr = self.frr
            self.nodes[i] = n
        stack.callback(self.save_logs)
        # Finish concurrent actions (including their cleanup) before closing shells.
        self.pool = stack.enter_context(ThreadPoolExecutor(max_workers=11))
        self.record(network=net, size=self.size, frr=self.frr, start=time.time_ns())

    def save_logs(self):
        for i, n in self.nodes.items():
            subprocess.run(
                ['docker', 'cp', n.name + ':/log', str(self.out / f'{i}.log')],
                capture_output=True,
                timeout=20,
            )

    def record(self, **row):
        line = json.dumps(row, separators=(',', ':'))
        with (self.out / 'events.jsonl').open('a') as log:
            print(line, file=log)
        print(line[:1500], flush=True)

    def start(self, i):
        n = self.nodes[i]
        if i in day_rr.RR:
            if self.frr:
                n.exec(
                    'mkdir -p /run/frr; chown frr:frr /run/frr; touch /etc/frr/vtysh.conf; '
                    '/usr/lib/frr/zebra -d -f /dev/null'
                )
            day_rr.start(n)
        elif i <= 14:
            day_forward.start(n)
        elif i in (17, 18):
            day_evpn.start(n)
        elif i == 19:
            day_routes.guest(n)
        elif i == 15:
            day_routes.pe(n, self.out, self.size)
        else:
            day_routes.bird(n, self.out, self.size)

    def capture(self, i):
        n = self.nodes[i]
        if i in day_rr.RR:
            return reflector(n, self.out)
        if i in (17, 18):
            return day_evpn.snapshot(n)
        return day_views.snapshot(n, self.out)

    def quiet(self):
        for i in day_rr.RR:
            wait_for(
                lambda i=i: day_rr.established(self.nodes[i], self.size),
                seconds=75,
                interval=0.2,
                label=f'RR{i} inventory',
            )
        wait_for(lambda: day_forward.ready(self.out), seconds=30, label='UDP via preferred exit')
        targets = list(day_rr.CLIENTS)
        if not self.frr:
            targets.extend(day_rr.RR)
        end = time.monotonic() + 60
        previous = None
        while True:
            tables = dict(zip(targets, self.pool.map(self.capture, targets), strict=True))
            sizes = {p: len(rows) for p, rows in tables.items()}
            if self.reference is None:
                # A stable but incomplete initial table is not a reference.
                # FRR may return an originator's own path (filtered at import)
                # and uses a static RT filter instead of RTC on the controls.
                bulk = 4 * self.size
                if self.frr:
                    enough = (
                        all(sizes[p] >= bulk for p in range(11, 16))
                        and sizes[14] >= 2 * bulk
                        and sizes[16] >= 12
                        and sizes[17] >= 16
                        and sizes[18] >= 22
                    )
                else:
                    enough = sizes == {
                        11: bulk,
                        12: bulk,
                        13: bulk + 6,
                        14: 2 * bulk + 10,
                        15: bulk + 10,
                        16: 12,
                        17: 18,
                        18: 26,
                        2: bulk + 8,
                        3: bulk + 8,
                    }
                diff = difference(previous, tables) if previous else {'first': sizes}
                if enough and not diff and (self.frr or tables[2] == tables[3]):
                    self.reference = tables
                    with gzip.open(self.out / 'fresh.json.gz', 'wt', compresslevel=1) as f:
                        json.dump(tables, f)
                    self.record(fresh=sizes, proof=prove(tables))
                    return sizes
                previous = tables
            else:
                diff = difference(self.reference, tables)
                if not diff and day_forward.ready(self.out):
                    return sizes
            if time.monotonic() >= end:
                if not self.frr and tables[2] != tables[3]:
                    diff['pair'] = difference({2: tables[2]}, {2: tables[3]})
                self.record(difference=diff, sizes=sizes)
                raise AssertionError(('not converged', sizes, str(diff)[:1200]))
            time.sleep(0.3)

    def step(self, seed, events):
        nodes = self.nodes
        actions = {
            'join': lambda: day_routes.join(nodes[19]),
            'policy': lambda: day_rr.policy(nodes[2]),
            'rt': lambda: day_routes.rt(nodes[15]),
            'move': lambda: day_evpn.move(nodes),
            'drain': lambda: day_rr.restart(nodes[2], prepare=True),
            'upgrade': lambda: day_rr.upgrade(nodes[3]),
            'expire': lambda: day_rr.policy(nodes[2], confirm=True),
            'maintenance': lambda: day_forward.maintenance(nodes[12]),
            'link': lambda: day_forward.link(nodes[11]),
            'restart': lambda: day_evpn.restart(nodes[18]),
            'refresh': lambda: day_rr.refresh(nodes[3]),
            'pause': lambda: day_routes.pause(nodes[16]),
        }
        barrier = threading.Barrier(len(events))

        def run(name):
            barrier.wait(timeout=5)
            start = time.time_ns()
            actions[name]()
            return start, time.time_ns()

        self.record(seed=seed, begin=events, time=time.time_ns())
        cursors = day_forward.offsets(self.out)
        times = dict(zip(events, self.pool.map(run, events), strict=True))
        sizes = self.quiet()
        end = time.time_ns()
        traffic = day_forward.measure(self.out, min(t[0] for t in times.values()), end, cursors)
        self.record(seed=seed, events=times, end=end, paths=sizes, traffic=traffic)
        return traffic['valid']

    def run(self, args):
        list(self.pool.map(self.start, self.nodes))
        self.quiet()
        invalid = []
        for seed in range(args.seed, args.seed + args.count):
            valid = [self.step(seed, events) for events in schedule(seed)]
            self.record(complete=seed, time=time.time_ns(), valid=all(valid))
            if not all(valid):
                invalid.append(seed)
        if invalid:
            raise RuntimeError(f'probe gap exceeded 100 ms; invalid histories: {invalid}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--bin', type=Path, default=HERE.parents[2] / 'target/release')
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--seed', type=int, default=4456)
    parser.add_argument('--count', type=int, default=1)
    parser.add_argument('--size', type=int, default=50)
    parser.add_argument('--lan', type=int, default=245)
    parser.add_argument('--frr', action='store_true')
    args = parser.parse_args()
    if not 1 <= args.lan <= 254 or not 4 <= args.size <= 10000 or args.count < 1:
        parser.error('invalid lan, size or count')
    if not args.frr:
        for name in ('rustbgpd', 'rbgp'):
            if not os.access(args.bin / name, os.X_OK):
                parser.error(f'missing executable: {args.bin / name}')
        if (
            not args.previous
            or subprocess.check_output([args.previous.resolve(), '--version'], text=True).strip()
            != 'rustbgpd 0.90.4'
        ):
            parser.error('supply the 0.90.4 release executable with --previous')
        hashes = [digest(p) for p in (args.previous, args.bin / 'rustbgpd')]
        if hashes[0] == hashes[1]:
            parser.error('identical release and test binaries')
        print('release, test:', *hashes, flush=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        with ExitStack() as stack:
            Day(args, stack).run(args)
    except subprocess.CalledProcessError as error:
        print((error.stdout or '')[-1500:], error.stderr, flush=True)
        raise


if __name__ == '__main__':
    main()
