"""Run from the workspace root. All sockets and state are local to one run."""
import argparse
import collections
import contextlib
import json
import random
import select
import socket
import subprocess as sp
import tempfile
import time
import urllib.request
from pathlib import Path

from config import SHAPES, config

N = 50_000
# These are observable delivery intervals, not a claim about actor residency.
JOBS = 'first-table refresh departure reload dataset undo drain clear release resume source-return gr-sweep'.split()
EVENTS = 'reload dataset undo leave return down gr refresh limit restart change drain clear'.split()


def until(check, seconds=30, start=None):
    deadline = (start or time.monotonic()) + seconds
    while True:
        problem = check()
        if time.monotonic() > deadline:
            raise TimeoutError(f'{check.__name__}: {problem}')
        if not problem:
            return
        time.sleep(.002)


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Lab:
    def __init__(self, args, directory):
        self.args = args
        self.path = Path(directory) / 'daemon.toml'
        self.sock = str(self.path.with_suffix('.sock'))
        self.port, self.metrics = port(), port()
        rng = random.Random(args.seed)
        roles = sorted(SHAPES) + ['shared', 'plain', 'plain']
        roles += rng.choices(['plain', 'shared', 'deny', 'add', 'own', 'mixed'], k=args.clients-len(roles))
        rng.shuffle(roles)
        self.shapes = dict(enumerate(roles, 10))
        self.pairs = collections.Counter()
        self.fallbacks = collections.Counter()
        self.rss = []
        self.version = 1
        self.limit = N + 5000
        self.progress = 0
        self.floor = 0
        self.write(0)

    def write(self, floor):
        self.path.write_text(config(self.port, self.sock, self.metrics, self.shapes,
                                    floor != 0, self.limit, floor == 24576))

    def cli(self, *args):
        return sp.check_output([self.args.cli, '--addr', 'unix://' + self.sock, '--json', *args],
                               timeout=30, text=True, stderr=sp.PIPE)

    def cmd(self, *args):
        assert self.engine.stdin and self.engine.stdout
        print(*args, file=self.engine.stdin, flush=True)
        if not select.select([self.engine.stdout], [], [], 30)[0]:
            raise TimeoutError(args)
        line = self.engine.stdout.readline().strip()
        if not line:
            raise RuntimeError(f'wire checker exited: {args}')
        return line

    def wait(self, op, value=0, start=None):
        def pending():
            peer = int(self.cmd(op, value))
            return peer and (op, value, peer, self.shapes.get(peer), self.cmd('status', peer))
        until(pending, 10 if start else 30, start)

    def counts(self, sources_only=False):
        rows = json.loads(self.cli('neighbor'))
        actual = {int(r['address'].split('.')[-1]): (r['prefixes_received'], r['prefixes_sent'],
                  r.get('prefixes_sent_pending', False)) for r in rows if r['state'] == 'Established'}
        want = {1: (25000, 0, False), 2: (25000, 0, False), 3: (31280, 0, False)}
        if not sources_only:
            for key, role in self.shapes.items():
                count = N - {'own': 16384, 'deny': 24576}.get(role, 0)
                want[key] = (0, count + 1024 * (role in ('mixed', 'rtc')), False)
        return [(k, v, actual.get(k)) for k, v in want.items() if actual.get(k) != v]

    def tables(self):
        def prefix(i):
            return f'20.{i//256}.{i%256}.0/24'

        def compare(command, key, expected):
            rows = json.loads(self.cli(*command.split()))
            actual = {key(row) for row in rows}
            if len(rows) != len(expected) or actual != expected:
                raise AssertionError((command, len(rows), next(iter(expected-actual), None),
                                      next(iter(actual-expected), None)))

        unicast = {(prefix(i), f'127.81.0.{1+i//25000}') for i in range(N)}
        unicast.update((f'3001:0:{i:x}::/48' if i else '3001::/48', '127.81.0.3')
                       for i in range(1024))
        compare('rib', lambda r: (r['prefix'], r['peer_address']), unicast)
        compare('rib vpn', lambda r: (r['prefix'], r['route_distinguisher'], tuple(r['labels'])),
                {(prefix(i), '65000:1', (16+i,)) for i in range(20000)})
        compare('evpn', lambda r: (r['rd'], int(r['ethernet_tag']), r['ip']),
                {('65000:1', i+1, '10.9.0.3') for i in range(10000)})
        compare('flowspec', lambda r: tuple(c['prefix'] for c in r['component_details']),
                {(prefix(i),) for i in range(256)})

    def start(self, restart=False):
        self.daemon = sp.Popen([self.args.daemon, self.path])
        def starting():
            if self.daemon.poll() is not None:
                raise RuntimeError('daemon exited')
            return not Path(self.sock).exists()
        until(starting)
        self.engine = sp.Popen([self.args.engine, '--histories', str(self.port)],
                               text=True, stdin=sp.PIPE, stdout=sp.PIPE)
        for key in (2, 1, 3):
            self.cmd('open', key, 'source')
            self.cmd('table', key)
            if key != 2 or not restart:
                self.cmd('eor', key)
        until(lambda: self.counts(True))
        for key, role in self.shapes.items():
            self.cmd('open', key, role)
        if restart:
            self.cmd('eor', 2)

    def stop(self, planned=False):
        if planned:
            try:
                self.cli('prepare-restart')
            except sp.CalledProcessError as error:
                if 'the last start is not finished' not in error.stderr:
                    raise
                print('prepare refused during recovery; coordinated SIGTERM with Cease', flush=True)
            self.cmd('closing')
        codes = {}
        if hasattr(self, 'daemon'):
            self.daemon.terminate()  # no effect if it has already exited
            try:
                codes['daemon'] = self.daemon.wait(timeout=30)
            except sp.TimeoutExpired:
                self.daemon.kill()
                self.daemon.wait()
                raise
            finally:
                if hasattr(self, 'engine') and self.engine.stdin:
                    with contextlib.suppress(BrokenPipeError):
                        self.engine.stdin.close()
                    codes['checker'] = self.engine.wait(timeout=5)
            if planned and any(codes.values()):
                raise RuntimeError(f'exit status {codes}')
        return codes

    def status(self, peer, field=0):
        return int(self.cmd('status', peer).split()[field])

    def after(self, job, peer, event, field=0, end=N, base=0):
        threshold = self.rng.randint(1024, min(8192, end//2))
        def waiting():
            value = self.status(peer, field)
            self.progress = abs(base-value)
            return self.progress < threshold and (peer, job, self.progress)
        until(waiting)
        if self.progress < end:
            self.pairs[job, event] += 1
            print('overlap', job, peer, self.progress, end, event, flush=True)

    def change(self):
        self.version += 1
        start = time.monotonic()
        self.cmd('probe', self.version)
        self.wait('seen', self.version, start)

    def cross(self, job, peer, field=0, end=N, base=0):
        # Use another receiver, never the one witnessing the interval.
        target = self.rng.choice([k for k, v in self.shapes.items() if v == 'orr' or v == 'add'])
        # A fresh session's marker covers a fixed inventory. Do not join
        # halfway through changing that inventory on the source side.
        choices = ['change', 'refresh']
        if job not in ('departure', 'source-return'):
            choices.append('leave')
        action = self.rng.choice(choices)
        self.after(job, peer, action, field, end, base)
        if action == 'leave':
            self.cmd('close', target)
            self.change()
            self.cmd('open', target, self.shapes[target])
        elif action == 'refresh':
            self.cmd('refresh', target)
        self.change()

    def reload(self, floor, peer=None, event=None):
        if floor == 0:
            self.cmd('allow', 0)
        self.write(floor)
        self.cmd('changing', int(floor != self.floor))
        if peer is None:
            self.cli('reload')
        else:
            with sp.Popen([self.args.cli, '--addr', 'unix://' + self.sock, 'reload']) as process:
                try:
                    self.cross(event, peer, end=abs(self.floor-floor), base=N-self.floor)
                    if process.wait(timeout=30):
                        raise RuntimeError(f'{event} failed')
                finally:
                    process.kill()  # no effect if it has already exited
        self.wait('exact', floor)
        self.floor = floor

    def metrics_lines(self):
        with urllib.request.urlopen(f'http://127.0.0.1:{self.metrics}/metrics', timeout=5) as response:
            return response.read().decode().splitlines()

    def retention(self, stale):
        def pending():
            actual = {line.split('{')[0]: int(line.split()[1])
                      for line in self.metrics_lines()
                      if line.startswith('bgp_gr_') and '{peer="127.81.0.2"}' in line}
            if (actual.get('bgp_gr_active_peers'), actual.get('bgp_gr_stale_routes')) != (int(stale > 0), stale):
                return stale, actual
        until(pending, 10)

    def scrape(self):
        memory = {}
        for line in self.metrics_lines():
            if line.startswith(('jemalloc_allocated_bytes ', 'jemalloc_active_bytes ',
                                'jemalloc_resident_bytes ', 'bgp_rib_attr_intern_global_size ')):
                name, value = line.split()
                memory[name] = int(float(value))
            if line.startswith('bgp_rib_paced_fallback_total{'):
                name, count = line.split()
                if float(count):
                    self.fallbacks[name] = int(float(count))
            if line.startswith(('bgp_rib_outbound_dirty_peers ', 'bgp_rib_policy_transition_in_progress ',
                                'bgp_gr_stale_routes{', 'bgp_selection_deferral_active{')):
                if float(line.split()[1]):
                    return line
        print('memory', memory, flush=True)

    def cycle(self, double):
        def pick(shape):
            return self.rng.choice([k for k, v in self.shapes.items() if v == shape])
        slow, plain, shared = map(pick, ('slow', 'plain', 'shared'))
        self.cmd('keep')
        self.cmd('reset')
        self.cmd('pause', slow, 'on')
        self.cmd('refresh', slow)
        self.change()
        self.cmd('pause', slow, 'off')
        self.cross('resume', slow, 2)
        until(lambda: self.status(slow, 2) < N)
        # A rejoining client can see the probe before its initial marker.
        # Keep the source inventory fixed through that marker.
        self.wait('exact')
        stages = ['policy', 'flap', 'drain', 'gr', 'departure']
        self.rng.shuffle(stages)
        for stage in stages:
            print('stage', stage, flush=True)
            if stage == 'policy':
                for floor, event in [(16384, 'reload'), (24576, 'dataset'), (0, 'undo')]:
                    self.cmd('refresh', plain)
                    self.after('refresh', plain, event, 2)
                    self.reload(floor, shared, event)
                    until(lambda: self.status(plain, 2) < N)
                    self.change()
                    self.cmd('reset')
            elif stage == 'flap':
                peer = pick(self.rng.choice(['plain', 'add', 'orr', 'limit', 'mixed']))
                self.cmd('refresh', shared)
                self.after('refresh', shared, 'leave', 2)
                self.cmd('close', peer)
                self.change()
                self.cmd('refresh', slow)
                self.after('refresh', slow, 'return', 2)
                self.cmd('open', peer, self.shapes[peer])
                self.after('first-table', peer, 'limit')
                self.limit = N+1 if self.limit > N+1 else N+5000
                self.reload(0)
            elif stage == 'departure':
                self.cmd('refresh', slow)
                self.after('refresh', slow, 'down', 2)
                start = time.monotonic()
                self.cmd('close', 1)
                self.cross('departure', plain, end=N//2, base=N)
                self.wait('lost', start=start)
                self.change()
                self.cmd('gone', 0)
                self.cmd('open', 1, 'source')
                self.cmd('table', 1)
                self.cmd('eor', 1)
                self.cross('source-return', plain, end=N//2, base=N//2)
                self.wait('exact')
            elif stage == 'gr':
                self.cmd('refresh', shared)
                self.after('refresh', shared, 'gr', 2)
                self.cmd('close', 2)
                self.change()
                self.retention(25000)
                self.cmd('open', 2, 'source', 'restart')
                if double:
                    # A second reset deletes just the keys still stale from
                    # the first. Count them before issuing it, not at write().
                    self.cmd('partial')
                    self.retention(5000)
                    self.cmd('second', 1)
                    start = time.monotonic()
                    self.cmd('close', 2)
                    self.after('gr-sweep', plain, 'change', end=5000, base=N)
                    self.change()
                    self.wait('swept', start=start)
                    self.retention(20000)
                    self.cmd('second', 0)
                    self.cmd('open', 2, 'source', 'restart')
                self.cmd('table', 2)
                self.cmd('eor', 2)
                self.retention(0)
                until(lambda: self.status(shared, 2) < N)
            else:
                for clear in (False, True):
                    self.cmd('refresh', slow)
                    self.after('refresh', slow, 'clear' if clear else 'drain', 2)
                    self.cmd('drain', plain)
                    self.cli('gshut', '--neighbor', f'127.81.0.{plain}', *(['--clear'] if clear else []))
                    self.cross('clear' if clear else 'drain', plain, 2)
                    until(lambda: self.status(plain, 2) < N)
                    assert self.status(plain, 3) == (0 if clear else N), 'drain community'
                    # The last key can precede a repair or rewind. Fence the
                    # RIB job, then order the next probe behind its output.
                    def resending():
                        return json.loads(self.cli('neighbor', f'127.81.0.{plain}'))['outbound_resync_pending'] is not False
                    until(resending)
                    self.change()
            self.change()
            self.wait('exact')
            self.cmd('reset')

    def history(self, seed):
        started = time.monotonic()
        print('history', seed, self.daemon.pid, flush=True)
        self.rng = random.Random(seed)
        for cycle in range(self.args.cycles):
            self.cycle(double=cycle == 0)
        start = time.monotonic()
        self.cmd('probe', 0)
        self.wait('seen', 0, start)
        self.wait('exact')
        until(self.counts)
        until(lambda: json.loads(self.cli('config', 'last-reload'))['convergence']['state'] != 'converged')
        self.tables()
        until(self.scrape)
        rss = int(Path(f'/proc/{self.daemon.pid}/statm').read_text().split()[1])
        self.rss.append(rss)
        print('settled', seed, 'rss_pages', rss, 'seconds', round(time.monotonic()-started, 2),
              'fallbacks', dict(self.fallbacks), flush=True)
        if len(self.rss) >= 10 and min(self.rss[-3:]) > max(self.rss[2:6]) * 1.2:
            raise AssertionError(f'sustained RSS growth: {self.rss}')

    def run(self):
        print('roster', self.shapes, flush=True)
        try:
            self.start()
            self.wait('exact')
            for seed in range(self.args.seed, self.args.seed + self.args.histories):
                self.history(seed)
            if self.args.restart:
                self.stop(True)
                self.start(True)
                self.after('release', next(k for k,v in self.shapes.items() if v == 'plain'), 'restart')
                self.stop(True)
                self.start(True)
                self.wait('exact')
                until(self.counts)
                self.tables()
                until(self.scrape)
            self.cmd('closing')
        finally:
            codes = self.stop()
        if any(codes.values()):
            raise RuntimeError(f'exit status {codes}')
        for job in JOBS:
            print('pairs', job, {e: self.pairs[job, e] for e in EVENTS})
        print('PASS', self.args.histories, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--histories', type=int, default=1)
    parser.add_argument('--cycles', type=int, default=1)
    parser.add_argument('--clients', type=int, choices=range(20, 61), default=20)
    parser.add_argument('--restart', action='store_true')
    parser.add_argument('--daemon', default='target/release/rustbgpd')
    parser.add_argument('--cli', default='target/release/rbgp')
    parser.add_argument('--engine', default='target/scale/reloadstall')
    options = parser.parse_args()
    if min(options.histories, options.cycles) < 1:
        parser.error('histories and cycles must be positive')
    with tempfile.TemporaryDirectory() as tmp:
        Lab(options, tmp).run()
