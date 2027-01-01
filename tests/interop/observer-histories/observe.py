"""From repo root: bash tests/interop/everything-on/run.sh --observers [--count 2000 --jobs 8]."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import random
import signal
import tempfile
import time

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
import wire
from bmp_feed import BMP
from caches import Caches
from config_mix import config
from events import Events
from evpn_events import EvpnEvents, watch as watch_evpn
from history import mutate
from layout import ip
from metrics import Metrics
from mrt_feed import Mrt
from oracle_mix import reference
from run import Lab, wait
from sessions_mix import Peer
from tables import Tables


class RecordedPeer(Peer):
    def write(self, data):
        super().write(data)
        if data[18] == 2:
            self.s.sent_updates[self.i] += 1
        if self.i == 5:
            self.s.frames.append(data)

    def frame(self):
        kind, body = super().frame()
        if kind == 2:
            self.s.outbound_updates[self.i] += 1
        return kind, body

    def close(self):
        self.s.clean.discard(self.i)
        super().close()


class Observers(Lab):
    peer_type = RecordedPeer
    collector_type = BMP

    def __init__(self, args, root):
        super().__init__(args, root, (1, 2, 3, 4, 5, 6, 7, 8, 11, 12))
        self.s.monitors = [['rib_in_pre', 'rib_in_post', 'rib_out_post', 'loc_rib']] * 2
        self.s.retain = True
        self.s.import_med = 77
        self.frames = self.s.frames = []
        self.points = 0

    def connect(self, i, restarting=False):
        super().connect(i, restarting)
        self.s.sessions[i] += 1

    def start_readers(self):
        s = self.s
        s.sessions = Counter()
        s.sent_updates, s.outbound_updates, s.clean = Counter(), Counter(), set(s.peers)
        self.tables = Tables(s)
        self.events = Events(s)
        self.resources.callback(self.events.close)
        self.evpn = EvpnEvents(s)
        self.resources.callback(self.evpn.close)
        self.mrt = Mrt(s)
        self.feeds = (self.bmp, self.events, self.evpn, Metrics(s), self.mrt)
        self.bmp.start()

    def check_views(self, out, loc):
        try:
            self.why = self.tables.compare(self)
            if not self.why:
                self.why = self.tables.mp_stale(self)
        except grpc.RpcError as error:
            if error.code() not in (grpc.StatusCode.ABORTED, grpc.StatusCode.FAILED_PRECONDITION):
                raise
            self.why = error.details()
        if self.why:
            return False
        self.reference = reference(self.s)
        for feed in self.feeds:
            if not feed.check(self, self.tables.best, self.tables.received, self.reference):
                self.why = type(feed).__name__, feed.why
                return False
        self.points += 1
        return True

    def roster(self, remove):
        s = self.s
        if remove:
            s.removed.add(4)
            del s.sessions[4]
        else:
            s.removed.clear()
        self.path.write_text(config(s))
        self.reload_at = time.monotonic_ns() // 1000
        self.proc.send_signal(signal.SIGHUP)
        listing = rpc.NeighborServiceStub(s.channel).ListNeighbors
        want = {ip(i) for i in s.peers if i not in s.removed}
        wait(lambda: {n.config.address for n in listing(pb.ListNeighborsRequest(), timeout=5).neighbors} == want)
        if not remove:
            s.down.remove(4)
            self.connect(4)

    def update(self, i, entries, withdraw=False):
        self.peers[i].send(entries, withdraw)
        if withdraw:
            for k in entries:
                del self.s.sent[i][k]
        else:
            self.s.sent[i].update(entries)

    def lag(self):
        # Keep the ordinary watcher current while another subscriber stops reading.
        self.events.start_slow()
        for n in range(26):
            attrs = dict(origin=0, path=[65400], med=n, lp=100, nh='2001:db8::11')
            batch = {('v6', f'2001:db8:{x:x}::/64', 0): attrs for x in range(100, 484)}
            self.update(11, batch, withdraw=n == 25)
            self.settle()
        self.events.finish_slow(self.tables.rib)
        mutate(self, '19')
        self.settle()

    def run(self, seed):
        rng = random.Random(seed)
        blocks = [['announce', 'replace', 'withdraw'], ['v4', 'v4'], ['invalid', 'invalid'],
                  ['policy', 'policy'], ['leave', 'return'], ['gr'], ['limit', 'cap', 'cap', 'limit'],
                  ['notice', 'remove', 'add'], ['apply', 'rollback'], ['resume'], ['v6', 'v6'],
                  ['gr7'], ['late-evpn']]
        for f in ('vpn', 'vpn6', 'lu4', 'lu6', 'evpn'):
            blocks.append([f'replace-{f}', f'withdraw-{f}', f'announce-{f}'])
        # Exercise the full matrix in the candidate run. Vary both the blocks
        # and their order over longer runs; each seed starts with a fresh daemon.
        if seed > 4:
            blocks = rng.sample(blocks, 5)
        if seed % 32 == 1:
            blocks.append(['reconnect'])
        if seed % 16 == 2:
            blocks.append(['restart'])
        blocks.extend([[str(rng.randint(3, 16))] for _ in range(4)])
        rng.shuffle(blocks)
        pid = rng.choice([0, 3, 4294967295])
        key = ('v4', f'10.90.{rng.randrange(256)}.0/24', pid)
        # Large community global admin 65001 keeps the tag outside the
        # route-server control community space administered by AS 65000.
        a = dict(origin=rng.randrange(3), nh='192.0.2.5', path=[65400, 65401], lp=100,
                 med=0, comm=[65000 << 16 | rng.randrange(65536)], large=[[65001, seed, 0]],
                 ext=['0002fde800000001'])
        with ExitStack() as stack:
            self.log = stack.enter_context((self.s.root / 'daemon.log').open('wb'))
            self.caches = Caches(self.s)
            stack.callback(self.caches.close)
            stack.callback(self.stop)
            self.start()
            self.settle()
            # Prove the import contrast on the live stream before any reconnect.
            before, post, _, _ = self.bmp.live.adj[1]
            rewritten = ('v4', '10.1.0.0/24', 0)
            assert 'med' not in before[rewritten] and post[rewritten]['med'] == 77
            before, post, _, _ = self.bmp.live.adj[2]
            rejected = ('v4', '10.41.0.0/24', 0)  # unauthorized ASPA provider
            assert rejected in before and rejected not in post
            self.mp_keys = {}
            for f in ('vpn', 'vpn6', 'lu4', 'lu6', 'evpn'):
                mpkey = sorted(k for k in self.s.sent[7] if k[0] == f)[0]
                self.mp_keys[f] = mpkey
            self.mp_attrs = {f: dict(self.s.sent[7][k]) for f, k in self.mp_keys.items()}
            self.mp_toggle = {}
            trace = []
            try:
                for block in blocks:
                    for event in block:
                        trace.append(event)
                        if event.startswith(('replace-', 'withdraw-', 'announce-')):
                            self.mp_event(event)
                        elif event in ('announce', 'replace', 'withdraw'):
                            if event == 'replace':
                                a = dict(a, med=rng.randint(1, 65535), large=[[65001, seed, 1]])
                            self.update(5, {key: a}, event == 'withdraw')
                        elif event in ('gr', 'gr7'):
                            i = 2 if event == 'gr' else 7
                            self.peers.pop(i).close()
                            self.forget(i)
                            self.wait_down(i)
                            self.s.down.add(i)
                            self.s.restarting.add(i)
                            self.settle()
                            self.s.down.remove(i)
                            self.s.restarting.remove(i)
                            self.connect(i, restarting=True)
                        elif event == 'notice':
                            peer = self.peers.pop(4)
                            peer.write(wire.msg(3, b'\x06\x02'))
                            self.wait_down(4)
                            peer.close()
                            self.forget(4)
                            self.s.down.add(4)
                        elif event in ('remove', 'add'):
                            self.roster(event == 'remove')
                        elif event == 'reconnect':
                            self.bmp.reconnect()
                        elif event == 'late-evpn':
                            self.mp_event('announce-evpn')
                            self.settle()
                            before = len(self.evpn.seen)
                            late = watch_evpn(self.s.channel)
                            try:
                                self.mp_event('replace-evpn')
                                self.settle()
                                deadline = time.monotonic() + self.settle_budget
                                got = late.next(max(0.0, deadline - time.monotonic()))
                            finally:
                                late.cancel()
                            assert got.event_type == pb.BGP_EVENT_TYPE_EVPN_ROUTE_BEST_CHANGED, got
                            assert got.evpn.peer_address == ip(7), got
                            assert got == self.evpn.seen[-1], ('late EVPN subscriber replay', got)
                            assert len(self.evpn.seen) > before, 'missing EVPN replacement event'
                        elif event == 'resume':
                            token = self.tables.cursor()
                            self.events.disconnect()
                            mutate(self, '18')
                            wait(lambda: any(r.prefix == '10.18.0.0' for r in self.tables.rib.ListBestRoutes(
                                pb.ListRoutesRequest(), timeout=5).routes))
                            self.tables.expect_invalidated(token)
                            self.events.resume()
                        else:
                            mutate(self, event)
                        self.settle()
                if seed == 1:
                    trace.append('lag')
                    self.lag()
                self.mrt.check_updates(self)
            except Exception:
                print('failed seed', seed, ','.join(trace), flush=True)
                raise
        return self.points

    def mp_event(self, event):
        action, f = event.split('-')
        key = self.mp_keys[f]
        if action == 'replace':
            turn = self.mp_toggle.get(f, 0)
            self.mp_toggle[f] = 1 - turn
            attrs = dict(self.mp_attrs[f], comm=[65000 << 16 | 666, 65000 << 16 | (700 + turn)])
            self.update(7, {key: attrs})
        elif action == 'withdraw':
            if key in self.s.sent[7]:
                self.update(7, {key: self.s.sent[7][key]}, withdraw=True)
        elif action == 'announce':
            if key not in self.s.sent[7]:
                self.update(7, {key: dict(self.mp_attrs[f])})
        else:
            raise ValueError(event)


def run_one(args, seed):
    with tempfile.TemporaryDirectory(prefix='observer-') as directory:
        root = Path(directory)
        try:
            return Observers(args, root).run(seed)
        except Exception as error:
            log = root / 'daemon.log'
            if log.exists():
                print(seed, log.read_bytes()[-3000:].decode(errors='replace'), flush=True)
            raise RuntimeError(f'seed {seed}: {error}') from error


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--daemon', default=os.getenv('RUSTBGPD_BIN', 'target/debug/rustbgpd'))
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--count', type=int, default=4)
    parser.add_argument('--jobs', type=int, default=1)
    parser.set_defaults(full=False)
    args = parser.parse_args()
    if min(args.seed, args.count, args.jobs) < 1:
        parser.error('seed, count and jobs must be positive')
    with ProcessPoolExecutor(args.jobs) as pool:
        seeds = range(args.seed, args.seed + args.count)
        points = 0
        for count, n in enumerate(pool.map(run_one, [args] * args.count, seeds), 1):
            points += n
            if count % 100 == 0:
                print('completed', count, 'histories', flush=True)
    print(f'PASS observer histories={args.count} quiet_points={points} lag={int(1 in seeds)}')
