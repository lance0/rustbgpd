"""Mixed RS/RR histories. Compare independently reconstructed state after each operation."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
from ipaddress import IPv4Address
import subprocess
import tempfile
import time
from types import SimpleNamespace

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from caches import Caches
from collector import BMP
from config_mix import config
from history import history, mutate, populate
from layout import ip, row
from oracle_mix import expected
from readers import Readers
from sessions_mix import Peer
from views import Views


def wait(check, seconds=15):
    end = time.monotonic() + seconds
    while not check():
        if time.monotonic() > end:
            raise TimeoutError(check)
        time.sleep(.005)


class Lab:
    peer_type = Peer
    collector_type = BMP

    def __init__(self, args, root, peers=None):
        self.args = args
        self.path = root / 'daemon.toml'
        if peers is None:
            peers = range(1, 61 if args.full else 13)
        # Linux loopback /8: simultaneous workers cannot race for a released ephemeral port.
        host = str(IPv4Address(0x7f800000 + os.getpid()))
        self.s = s = SimpleNamespace(root=root, grpc=root / 'api.sock', host=host, bgp=1179, metrics=9179,
            bmp=11019, rtr=(3323, 3324), n=len(peers), peers=peers, down=set(), removed=set(),
            monitors=[['rib_in_pre']], retain=False, import_med=None, restarting=set(),
            policy=False, blocked=False, mppolicy=False, limit=False, invalid=False, drain=False,
            local=False)
        s.sent = {i: {} for i in s.peers}
        populate(s, 50000 if args.full else 4)
        self.out = {i: Counter() for i in s.peers}
        self.settle_budget = 90 if args.full else 12
        self.deadline = 0
        self.pause_until = 0
        self.resources = ExitStack()
        self.peers = {}
        self.transitions = Counter()

    def forget(self, i):
        self.table[i] = {}
        self.actual[i] = Counter()

    def connect(self, i, restarting=False):
        p = self.peers[i] = self.peer_type(self.s, i, restarting=restarting)
        p.send(self.s.sent[i])
        p.eor()

    def wait_down(self, i):
        get = rpc.NeighborServiceStub(self.s.channel).GetNeighborState
        wait(lambda: get(pb.GetNeighborStateRequest(address=ip(i)), timeout=3).state != pb.SESSION_STATE_ESTABLISHED)

    def start(self):
        s = self.s
        self.path.write_text(config(s))
        self.reload_at = 0
        self.table, self.actual = {}, {}
        self.bmp = self.collector_type(s)
        self.resources.callback(self.bmp.close)
        self.proc = subprocess.Popen([self.args.daemon, self.path], stdout=self.log, stderr=self.log,
            env=dict(os.environ, TOKIO_WORKER_THREADS='4', RUST_LOG='warn'))
        self.resources.callback(self.shutdown)
        wait(lambda: s.grpc.exists() or self.proc.poll() is not None)
        if self.proc.poll() is not None:
            raise RuntimeError('daemon exited at startup')
        s.channel = grpc.insecure_channel(f'unix://{s.grpc}', options=[('grpc.default_authority', 'localhost')])
        self.resources.callback(s.channel.close)
        grpc.channel_ready_future(s.channel).result(timeout=10)
        self.cfg = rpc.ConfigServiceStub(s.channel)
        # The UDS can serve an empty snapshot before static neighbors register.
        listing = rpc.NeighborServiceStub(s.channel).ListNeighbors
        wait(lambda: len(listing(pb.ListNeighborsRequest(), timeout=5).neighbors) == s.n)
        self.start_readers()
        wait(self.caches.check)
        for i in s.peers:
            self.forget(i)
            self.connect(i)
        if getattr(self, 'reboot', False) and not self.peers[2].recovered:
            raise RuntimeError('planned restart OPEN lacks Restart State')
        self.reboot = True

    def start_readers(self):
        self.readers = Readers(self.s)
        self.resources.callback(self.readers.close)
        self.views = Views(self.s)

    def check_views(self, out, loc):
        if self.readers.check() and self.bmp.check() and self.views.check(out, loc):
            return True
        self.why = self.readers.why(), getattr(self.bmp, 'why', ''), self.views.why
        return False

    def shutdown(self):
        self.proc.terminate()
        try:
            if self.proc.wait(timeout=30):
                raise RuntimeError(f'daemon exit {self.proc.returncode}')
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise
        finally:
            for p in self.peers.values():
                p.close()
            self.peers.clear()

    def stop(self):
        self.resources.close()

    def read(self, after):
        for i, peer in self.peers.items():
            if i == 4 and time.monotonic() < self.pause_until:
                continue
            table, seen = self.table[i], self.actual[i]
            for f, key, pid, attrs in peer.read():
                if not key:
                    continue
                k = (f, key, pid)
                previous = table.pop(k, None)
                old = row(f, key, previous) if previous else None
                if old:
                    seen[old] -= 1
                    if not seen[old]:
                        del seen[old]
                if attrs is not None:
                    table[k] = attrs
                    new = row(f, key, attrs)
                    seen[new] += 1
                    if new not in self.out[i] and new not in after[i]:
                        self.transitions[i, 'announce', new] += 1
                elif old and old in after[i] and old in self.out[i]:
                    self.transitions[i, 'withdraw', old] += 1

    def settle(self):
        out, loc = expected(self.s)
        self.why = ''
        end = time.monotonic() + self.settle_budget
        self.deadline = end
        while True:
            self.read(out)
            if self.reload_at:
                status = self.cfg.GetLastSighupReload(pb.GetLastSighupReloadRequest(), timeout=5)
                if status.record.started_monotonic_micros >= self.reload_at:
                    if status.record.outcome != 'complete' or status.record.pending_restart_required_fields:
                        raise RuntimeError(status)
                    if status.convergence.state == 'converged':
                        self.reload_at = 0
            bad = [i for i in self.s.peers if out[i] != self.actual[i]]
            if not (bad or self.reload_at) and self.caches.check():
                if self.check_views(out, loc):
                    self.read(out)
                    if self.actual == out:
                        self.out = out
                        return
            if time.monotonic() >= end:
                for i in bad[:5]:
                    print('peer', i, 'missing', (out[i]-self.actual[i]).most_common(4),
                          'extra', (self.actual[i]-out[i]).most_common(4), flush=True)
                raise TimeoutError((bad, self.reload_at, self.caches.check(), self.why))
            time.sleep(.001)

    def rss(self):
        return int(Path(f'/proc/{self.proc.pid}/statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')

    def run(self, seed):
        with ExitStack() as stack:
            self.log = stack.enter_context((self.s.root / 'daemon.log').open('wb'))
            self.caches = Caches(self.s)
            stack.callback(self.caches.close)
            stack.callback(self.stop)
            self.start()
            self.settle()
            start = time.monotonic()
            while True:
                steps = self.args.trace.split(',') if self.args.trace else history(seed)
                before = peak = self.rss()
                longest = (0, '')
                for j, event in enumerate(steps):
                    now = time.monotonic()
                    self.transitions.clear()
                    try:
                        mutate(self, event)
                        self.settle()
                    except Exception:
                        print('failed', seed, j, ','.join(steps[:j+1]), flush=True)
                        raise
                    if self.transitions:
                        print('intermediate', seed, j, event, self.transitions.most_common(8), flush=True)
                    longest = max(longest, (time.monotonic()-now, event))
                    peak = max(peak, self.rss())
                events = rpc.RibServiceStub(self.s.channel).ListRouteEvents(pb.ListRouteEventsRequest(limit=1), timeout=5)
                if not events.events or not self.readers.counts:
                    raise RuntimeError('missing history or event stream')
                dump = self.readers.mrt()
                print(json.dumps(dict(seed=seed, steps=len(steps), elapsed=time.monotonic()-start,
                    mrt=dump['routes'], events=sum(self.readers.counts.values()),
                    rss=[before, peak, self.rss()], longest=longest)), flush=True)
                if time.monotonic()-start >= self.args.seconds:
                    break
                seed += 1


def run(args, seed):
    with tempfile.TemporaryDirectory(prefix='mixed-') as directory:
        root = Path(directory)
        try:
            Lab(args, root).run(seed)
        except Exception as exc:
            log = root / 'daemon.log'
            if log.exists():
                print(seed, log.read_bytes()[-3000:].decode(errors='replace'), flush=True)
            raise RuntimeError(str(exc)) from exc


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--daemon', default=os.getenv('RUSTBGPD_BIN', 'target/ci/rustbgpd'))
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--histories', type=int, default=1)
    parser.add_argument('--jobs', type=int, default=1)
    parser.add_argument('--trace', help='comma-separated replay instead of generated steps')
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--seconds', type=int, default=0, help='repeat complete histories on the same lab')
    args = parser.parse_args()
    with ProcessPoolExecutor(args.jobs) as pool:
        for first in range(args.seed, args.seed + args.histories, args.jobs):
            jobs = [pool.submit(run, args, seed) for seed in range(first, min(first + args.jobs, args.seed + args.histories))]
            for job in jobs:
                job.result()
