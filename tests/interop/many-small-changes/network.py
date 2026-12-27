"""One loopback daemon, real BGP inputs and independently decoded output."""

import json
import socket
import subprocess
import time
import tomllib
from collections import Counter

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from daemon import Lab as Operators, until
from receiver import Receiver, wire


def ip(i):
    return f'127.0.0.{i}'


def routes(method, request):
    rows = []
    while True:
        page = method(request, timeout=2)
        rows.extend(page.routes)
        if not page.next_page_token:
            return rows
        request.page_token = page.next_page_token


class Peer(Receiver):
    def __init__(self, lab, i, hold=90):
        asn, families = lab.spec[i]
        super().__init__(ip(i), families, lab.trace)
        self.i, self.lab, self.eor = i, lab, set()
        self.sock = socket.create_connection(('127.0.0.1', lab.port), 5, (ip(i), 0))
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.send(wire.open_msg(asn, ip(i), families, False, hold=hold,
                                enhanced=i == 93 and lab.enhanced, restart=30 if i == 93 else 0))
        kind, body = self.read()
        assert kind == 1, (i, kind, body.hex())
        remote, _, offered, *_ = wire.parse_open(body)
        assert remote == 64512 and set(families) <= offered, (i, remote, offered)
        self.send(wire.msg(4))
        assert self.read()[0] == 4
        self.send(b''.join(map(wire.eor, families)))
        self.last = time.monotonic()

    def send(self, data):
        self.sock.sendall(data)

    def put(self, family, key, attrs):
        rows = [(key, 0)]
        self.send(wire.update(family, rows if attrs else [], [] if attrs else rows, attrs))

    def update(self, body):
        if 3 in self.families:
            self.lab.driver.decode(self, body)
            return
        for f, k, pid, a in wire.parse_update(body):
            if a:
                assert self.i in self.lab.network.peers, ('silent export', self.i, k, a)
                for part in self.lab.parts:
                    if hasattr(part, 'watch'):
                        part.watch(self.i, f, k, a)
                self.table[f, k, pid] = a
            else:
                self.table.pop((f, k, pid), None)


class Lab(Operators):
    def __init__(self, root, binaries, driver, parts, fresh=False):
        root.mkdir(mode=0o700)
        self.parts, self.driver, self.network, self.fresh = parts, driver, parts[0], fresh
        self.spec = self.network.peers | {i: (64512, ['v4']) for i in range(91, 95)}
        self.enhanced = False
        self.trace = (root / 'wire').open('w')
        super().__init__(root, binaries, False)

    def text(self, config=None):
        return f'''[global]
asn = 64512
router_id = "192.0.2.1"
listen_addresses = ["127.0.0.1"]
listen_port = 0
runtime_state_dir = "{self.root}"
worker_threads = 2
fast_external_failover = false
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:0"
[policy.definitions.silent]
default_action = "deny"
statements = []
[[neighbors]]
address = "127.0.0.93"
remote_asn = 64512
families = ["ipv4_unicast"]
export_policy_chain = ["silent"]
[[neighbors]]
address = "127.0.0.94"
remote_asn = 64512
families = ["ipv4_unicast"]
export_policy_chain = ["silent"]
max_prefixes = 1
''' + '\n'.join(p.config() for p in self.parts)

    def neighbors(self):
        return self.admin.ListNeighbors(pb.ListNeighborsRequest(), timeout=2).neighbors

    def start(self):
        self.peers, self.losses = {}, Counter()
        log = self.root / ('boot' if self.process else 'daemon')
        with log.open('w') as out, (self.root / 'stderr').open('a') as err:
            self.process = subprocess.Popen([self.binaries / 'rustbgpd', self.path], env=self.env,
                                            stdout=out, stderr=err)

        def ready():
            assert self.process.poll() is None, (self.root / 'stderr').read_text()[-1000:]
            lines = log.read_text().split('\n')[:-1]
            if any('rustbgpd ready:' in s for s in lines):
                return next((int(json.loads(s)['fields']['addr'].split(':')[-1]) for s in lines
                             if 'BGP listener bound' in s), None)

        self.port = until(ready)
        self.ch = self.channel()
        self.cfg, self.admin = rpc.ConfigServiceStub(self.ch), rpc.NeighborServiceStub(self.ch)
        for i in self.spec:
            self.peers[i] = Peer(self, i)
        until(lambda: sum(r.state == 6 and not r.stale for r in self.neighbors()) == len(self.spec))
        until(lambda: self.cfg.ListConfigHistory(pb.ListConfigHistoryRequest(), timeout=2).entries)
        for part in self.parts:
            part.restore(self)

    def close(self):
        for peer in (self.peers or {}).values():
            peer.close()
        self.peers = None
        super().close()
        self.trace.close()

    def mutate(self, method, request):
        try:
            method(request, timeout=2)
        except grpc.RpcError as e:
            # NeighborService does not attach ConfigService's ErrorInfo.
            if e.code() != grpc.StatusCode.FAILED_PRECONDITION or not self.confirming:
                raise
            assert self.settled.wait(5), 'confirmation did not settle'
            method(request, timeout=2)

    def reconnect(self, kind, hold=90):
        i = 94 if kind == 'maximum' else 93
        peer = self.peers[i]
        if kind == 'maximum':
            rows = [('192.0.2.250/32', 0), ('192.0.2.251/32', 0)]
            peer.send(wire.update('v4', rows, [], dict(path=[65100], origin=0, lp=100,
                                                       nh='192.0.2.94', comm=[0xffffff02])))
        elif kind == 'reset':
            self.mutate(self.admin.ResetNeighbor, pb.ResetNeighborRequest(address=ip(i)))
        elif kind == 'close':
            peer.send(wire.msg(3, b'\x06\x02'))
        elif kind == 'silent':
            self.reconnect('close', hold=3)
            peer = self.peers[i]
        if kind != 'close':
            while True:
                frame, data = peer.read()
                if frame == 3:
                    assert data[:2] == {'maximum': b'\x06\x01', 'reset': b'\x06\x04',
                                        'silent': b'\x04\x00'}[kind], (kind, data)
                    break
                assert frame == 4 or (frame == 2 and not any(a for *_, a in wire.parse_update(data)))
        peer.close()
        self.losses[ip(i)] += 1
        until(lambda: any(r.config.address == ip(i) and not r.stale and r.state != 6 and
                          (kind != 'maximum' or r.admin_state == 4) for r in self.neighbors()))
        if kind == 'maximum':
            self.mutate(self.admin.EnableNeighbor, pb.EnableNeighborRequest(address=ip(i)))
        else:
            self.enhanced = not self.enhanced
        self.peers[i] = Peer(self, i, hold)
        until(lambda: any(r.config.address == ip(i) and r.state == 6 for r in self.neighbors()))

    def drain(self):
        for peer in self.peers.values():
            peer.drain()

    def snapshot(self):
        end = time.monotonic() + 8
        while True:
            self.drain()
            try:
                for part in self.parts:
                    part.check(self)
                rows = self.neighbors()
                assert {r.config.address for r in rows if r.state == 6 and not r.stale and
                        r.admin_state == 1} == set(map(ip, self.spec))
                events = rpc.EventServiceStub(self.ch).ListSessionEvents(pb.ListSessionEventsRequest(), timeout=2)
                established = Counter(e.peer_address for e in events.events
                                      if e.event_type == pb.BGP_EVENT_TYPE_SESSION_ESTABLISHED)
                assert established == Counter(map(ip, self.spec)) + self.losses, (established, self.losses)
                lost = Counter(e.peer_address for e in events.events if e.event_type == pb.BGP_EVENT_TYPE_SESSION_LOST)
                assert lost == self.losses, ('lost', lost, self.losses)
                assert all(r.flap_count == self.losses[r.config.address] for r in rows), (
                    {r.config.address: r.flap_count for r in rows}, self.losses)
                break
            except AssertionError:
                if time.monotonic() > end:
                    raise
                time.sleep(.03)
        effective = tomllib.loads(self.cfg.GetEffectiveConfig(pb.GetEffectiveConfigRequest(), timeout=2).toml)
        effective['global'].pop('runtime_state_dir', None)
        result = {'config': effective, 'wire': {i: p.table.copy() for i, p in self.peers.items()}}
        rib = rpc.RibServiceStub(self.ch)
        for name in ('ListBestRoutes', 'ListReceivedRoutes', 'ListAdvertisedRoutes'):
            for addr in (map(ip, self.spec) if name == 'ListAdvertisedRoutes' else ['']):
                request = pb.ListRoutesRequest(neighbor_address=addr, page_size=1000)
                listed = routes(getattr(rib, name), request)
                for row in listed:
                    for field in ('received_at_epoch_seconds', 'lease_generation', 'lease_remaining_ms'):
                        row.ClearField(field)
                result[name, addr] = sorted(r.SerializeToString() for r in listed)
        return result
