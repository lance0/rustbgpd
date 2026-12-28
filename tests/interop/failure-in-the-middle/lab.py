"""One real daemon per trial, followed by a clean boot with identical final input."""

import json
import mmap
import os
import signal
import subprocess
import time
import tomllib

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
import wire

import config_ops
import service_ops
from peers import ASN, BASE, COUNT, EXTRA, Peer, addr, batch
from services import Services

METHODS = {m.name: (getattr(rpc, s.name + 'Stub'), m.input_type._concrete_class)
           for s in pb.DESCRIPTOR.services_by_name.values() for m in s.methods}
AUX = {'cache-loss', 'cache-return', 'collector-gone'}


class Lab:
    def __init__(self, root, binary, library, name, events):
        self.root, self.binary, self.library = root, binary, library
        self.name, self.events = name, events
        self.path = root / 'config.toml'
        self.state_dir = root / 'state'
        self.state_dir.mkdir(mode=0o700)
        self.peers = {}
        self.process = self.ch = None
        self.services = Services() if AUX.intersection(events) else None
        self.extra = bool({'down', 'withdraw'} & events.keys())
        self.connected = not bool({'up', 'missing-eor'} & events.keys())
        self.drained = self.missing = self.disabled = False
        self.boot = 0
        self.refused = False
        self.fd = os.open(root / 'control', os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.ftruncate(self.fd, 24)
        self.mapping = mmap.mmap(self.fd, 24)
        self.control = memoryview(self.mapping).cast('i')

    def configure(self):
        self.original = f'''[global]
asn = 64512
router_id = "192.0.2.1"
listen_addresses = ["127.0.0.1"]
listen_port = 0
runtime_state_dir = "{self.state_dir}"
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:0"
[policy.definitions.silent]
default_action = "deny"
statements = []
'''
        for n in (11, 12, 13):
            chain = ['guard', 'edge'] if n == 12 else ['silent']
            self.original += f'''[[neighbors]]
address = "{addr(n)}"
remote_asn = {ASN[n]}
families = ["ipv4_unicast"]
gr_restart_time = 3
export_policy_chain = {json.dumps(chain)}
'''
        self.original += '\n' + config_ops.config(self, self.name)
        self.original += '\n' + service_ops.config(self, self.name)
        if self.services:
            self.original += '\n' + self.services.config
        self.path.write_text(self.original)

    def text(self):
        return self.original

    @property
    def disk_full(self):
        return bool(self.control[2])

    def relieve(self):
        self.control[2] = 0

    def until(self, predicate, seconds=12, *, limit=128):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise RuntimeError((self.process.returncode, (self.root / 'stderr').read_text()[-1000:]))
            for peer in self.peers.values():
                prior = peer.requests
                peer.pump(limit)
                if peer.requests != prior and self.name == 'reload-import-policy':
                    rows = batch(peer.n) if peer.n == 11 or peer.n == 13 and self.extra else ()
                    peer.send(wire.refresh('v4', 1) + b''.join(rows) + wire.refresh('v4', 2))
            if result := predicate():
                return result
            time.sleep(.002)
        raise TimeoutError(predicate, {n: (len(p.table), p.announced, p.refreshes) for n, p in self.peers.items()})

    def call(self, method, **kwargs):
        stub, request = METHODS[method]
        return getattr(stub(self.ch), method)(request(**kwargs), timeout=10)

    def state(self, n):
        return self.call('GetNeighborState', address=addr(n))

    def reload(self, hit=None):
        if hit:
            self.control[5] = (self.path.stat().st_ino + 2**31) % 2**32 - 2**31
            self.control[4] = 1
        before = time.monotonic_ns() // 1000
        self.process.send_signal(signal.SIGHUP)
        if hit:
            try:
                self.until(lambda: self.control[4] == 2)
                hit('middle')
            finally:
                self.control[4] = 0

        def receipt():
            record = self.call('GetLastSighupReload').record
            if record.started_monotonic_micros >= before:
                assert record.outcome == 'complete', record
                return record

        return self.until(receipt)

    def log_lines(self):
        # A live write can end halfway through a UTF-8 character. Frame
        # records before decoding; reject malformed completed records.
        return self.log.read_bytes().rpartition(b'\n')[0].decode().splitlines()

    def start(self):
        self.boot += 1
        self.log = self.root / f'boot-{self.boot}.log'
        env = dict(os.environ, TOKIO_WORKER_THREADS='2', RUST_LOG='info',
                   LD_PRELOAD=str(self.library), LAB_CONTROL_FD=str(self.fd))
        with self.log.open('w') as log, (self.root / 'stderr').open('a') as err:
            self.process = subprocess.Popen([self.binary, self.path], env=env, stdout=log, stderr=err,
                                            pass_fds=(self.fd,))

        def ready():
            lines = self.log_lines()
            if any('rustbgpd ready:' in line for line in lines):
                for line in lines:
                    if 'BGP listener bound' in line:
                        return int(json.loads(line)['fields']['addr'].split(':')[-1])

        self.port = self.until(ready)
        self.ch = grpc.insecure_channel(f'unix://{self.state_dir}/grpc.sock',
                                        options=[('grpc.default_authority', 'localhost')])
        self.until(lambda: len(self.call('ListNeighbors').neighbors) == 4)
        self.connect(12)
        self.connect(11)
        if self.connected:
            self.connect(13)
        if (self.name == 'disable' and not self.disabled) or (self.name == 'enable' and self.boot > 1):
            self.connect(14)
        if self.disabled:
            self.call('DisableNeighbor', address=addr(14))
        if self.drained:
            self.drain(True)

    def connect(self, n):
        peer = self.peers[n] = Peer(n, self.port)
        if n == 11 or n == 13 and self.extra:
            peer.send(b''.join(batch(n)))
        if n != 13 or not self.missing:
            peer.send(wire.eor('v4'))

    def drain(self, enabled):
        self.call('SetGracefulShutdown', address=addr(12), enabled=enabled)
        self.drained = enabled

    def settle(self):
        sink = self.peers[12]
        sink.paused = False
        cfg = tomllib.loads(self.path.read_text())
        deny = cfg['policy']['definitions']['edge'].get('default_action') == 'deny'
        size = 0 if deny else COUNT * (1 + self.extra)

        def complete():
            if len(sink.table) != size or (sink.refresh_pending and not sink.refreshes):
                return False
            rows = {r.config.address: r for r in self.call('ListNeighbors').neighbors}
            return (all(rows[addr(n)].state == 6 for n in self.peers)
                    and rows[addr(11)].prefixes_received == COUNT + 1
                    and rows[addr(13)].prefixes_received == COUNT * self.extra
                    and rows[addr(12)].prefixes_sent == size
                    and rows[addr(12)].graceful_shutdown_advertise_intent == self.drained
                    and all((0xffff0000 in wire._read_attrs(wire._Reader(a))[0].get('comm', ())) == self.drained
                            for a in set(sink.table.values())))

        self.until(complete)
        if not deny:
            assert all(BASE <= k < BASE + COUNT or self.extra and EXTRA <= k < EXTRA + COUNT for k in sink.table)
        return {n: p.table for n, p in self.peers.items()}

    def stop(self):
        notices = set()
        self.ch.close()
        self.ch = None
        self.process.terminate()
        for peer in self.peers.values():
            peer.paused = False
            try:
                while True:
                    kind, body = peer.read()
                    if kind == 2:
                        peer.update(body)
                    elif kind == 3:
                        assert body[:2] == b'\x06\x02', body
                        notices.add(peer.n)
            except (EOFError, ConnectionResetError):
                pass
            peer.close()
        self.peers.clear()
        assert self.process.wait(12) == 0
        return notices

    def restart(self):
        notices = self.stop()
        marker = (self.state_dir / 'gr-restart.toml').exists()
        assert marker or self.disk_full and 'the restart marker was not written' in self.log.read_text()
        assert (12 not in notices) == marker, (notices, marker)
        self.drained = False
        self.start()
        assert self.peers[12].open['restarting'] == marker
        if self.services:
            self.services.restarting(self)
        self.until(lambda: self.state(11).state == 6)

    def compare(self):
        observed = self.settle()
        self.stop()
        clean = self.root / 'fresh'
        clean.mkdir(mode=0o700)
        final = self.path.read_text().replace(str(self.state_dir), str(clean))
        self.state_dir = clean
        self.path = self.root / 'fresh.toml'
        self.path.write_text(final)
        self.start()
        expected = self.settle()
        assert observed.keys() == expected.keys(), (observed.keys(), expected.keys())
        for n, table in observed.items():
            if table != expected[n]:
                key = next(k for k in table.keys() | expected[n].keys() if table.get(k) != expected[n].get(k))
                raise AssertionError((n, key, table.get(key), expected[n].get(key)))
        self.stop()

    def close(self):
        if self.ch:
            self.ch.close()
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(5)
        for peer in self.peers.values():
            peer.close()
        if self.services:
            self.services.close()
        self.control.release()
        self.mapping.close()
        os.close(self.fd)
