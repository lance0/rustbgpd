"""One daemon, independent controller channels and a live session event stream."""

import json
import os
import signal
import socket
import subprocess
from collections import Counter
from http.client import HTTPConnection
from threading import Thread

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from observe import LOCAL, NAMES, check_cli, eventually, exported, listing, settled
from receiver import Receiver


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Lab:
    def __init__(self, directory, binaries, port, vendors, log):
        self.directory, self.binaries, self.port = directory, binaries, port
        self.vendors = vendors
        self.peers = [Receiver('127.0.0.11', tuple(NAMES), log), Receiver('127.0.0.12', (3,), log)]
        self.neighbors = {p.address: p.families for p in self.peers}
        if vendors:
            self.neighbors.update(vendors.peers)
        self.path = directory / 'config.toml'
        self.addr = f'unix://{directory}/grpc.sock'
        self.metrics_port = free_port()
        self.policy, self.limit = False, 2
        self.path.write_text(self.config())
        self.env = dict(os.environ, TOKIO_WORKER_THREADS='2')
        self.process = self.stream = None
        self.channels = []
        self.rules, self.owners = {}, {}

    def config(self):
        bind = '' if self.vendors else 'listen_addresses = ["127.0.0.1"]'
        text = f'''[global]
asn = 64512
router_id = "192.0.2.1"
runtime_state_dir = "{self.directory}"
listen_port = {self.port}
{bind}
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:{self.metrics_port}"
[policy.definitions.edge]
default_action = "permit"
[[policy.definitions.edge.statements]]
match_community = ["64512:{1 if self.policy else 999}"]
action = "deny"
[[policy.definitions.edge.statements]]
match_community = ["64512:{2 if self.policy else 998}"]
action = "permit"
set_community_add = ["64512:100"]
'''
        for ip, families in self.neighbors.items():
            text += f'''[[neighbors]]
address = "{ip}"
remote_asn = 64512
hold_time = 90
families = {json.dumps([NAMES[f] for f in families])}
'''
            if ip == self.peers[1].address:
                text += f'export_policy_chain = ["edge"]\nmax_prefixes_out_ipv4_unicast = {self.limit}\n'
        return text

    def cli(self, *args):
        return json.loads(subprocess.check_output([self.binaries / 'rbgp', '--addr', self.addr, '-j', *args],
                                                  timeout=10, env=self.env))

    def watch(self):
        if self.stream is not None:
            self.stream.cancel()
        self.events = Counter()
        self.expected = Counter()
        self.stream = self.service.WatchEvents(pb.WatchEventsRequest(event_types=[11, 12, 13, 14]), timeout=120)
        self.stream.initial_metadata()

        def consume(stream, seen):
            try:
                for event in stream:
                    # Only our two speakers wait for the subscription before opening.
                    if not self.vendors or event.peer_address not in self.vendors.peers:
                        seen[event.peer_address, event.event_type] += 1
            except grpc.RpcError as exc:
                if exc.code() != grpc.StatusCode.CANCELLED:
                    seen['error', str(exc)] += 1

        Thread(target=consume, args=(self.stream, self.events), daemon=True).start()

    def connect(self, p):
        p.connect(self.port)
        self.expected[p.address, 11] += 1

    def start(self, *, connect_peers=True):
        self.reloads, self.expired = 0, Counter()
        self.rules.clear()
        self.owners.clear()
        with (self.directory / 'daemon.log').open('a') as log:
            self.process = subprocess.Popen([self.binaries / 'rustbgpd', self.path], env=self.env,
                                            stdout=log, stderr=subprocess.STDOUT)
        eventually(lambda: self.process.poll() is None and not (self.directory / 'grpc.sock').is_socket())
        if self.process.poll() is not None:
            raise RuntimeError((self.directory / 'daemon.log').read_text()[-900:])
        options = [('grpc.default_authority', 'localhost'), ('grpc.use_local_subchannel_pool', 1)]
        self.channels = [grpc.insecure_channel(self.addr, options=options) for _ in range(2)]
        ch = self.channels[0]
        grpc.channel_ready_future(ch).result(timeout=5)
        self.rib, self.service = rpc.RibServiceStub(ch), rpc.EventServiceStub(ch)
        self.admin, self.cfg = rpc.NeighborServiceStub(ch), rpc.ConfigServiceStub(ch)
        self.controllers = [rpc.InjectionServiceStub(c) for c in self.channels]
        self.http = HTTPConnection('127.0.0.1', self.metrics_port, timeout=4)
        self.watch()
        if connect_peers:
            for p in self.peers:
                self.connect(p)

    def stop(self, restart=None):
        if self.stream is not None:
            self.stream.cancel()
            self.http.close()
        for ch in self.channels:
            ch.close()
        if restart is None:
            for p in self.peers:
                p.close()
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                raise
        if restart is not None:
            assert self.process.returncode == 0
            for p in self.peers:
                p.stopped(restart)

    def lifecycle(self, op):
        p = self.peers[1]
        if op == 'watch':
            self.watch()
        elif op in ('planned', 'plain'):
            if op == 'planned':
                self.cli('prepare-restart')
            self.stop(op == 'planned')
            self.start()
        elif op == 'refresh':
            self.peers[0].refresh(3)
        elif op in ('loss', 'disable'):
            if op == 'disable':
                self.admin.DisableNeighbor(pb.DisableNeighborRequest(address=p.address), timeout=6)
                self.expected[p.address, 14] += 1
            p.close()
            self.expected[p.address, 12] += 1
        elif op in ('reconnect', 'enable'):
            if op == 'enable':
                self.admin.EnableNeighbor(pb.EnableNeighborRequest(address=p.address), timeout=6)
                self.expected[p.address, 13] += 1
            self.connect(p)
        elif op == 'reload':
            self.policy = not self.policy
            self.limit = 3 - self.limit
            self.path.write_text(self.config())
            self.process.send_signal(signal.SIGHUP)
            self.reloads += 1
        elif op == 'apply':
            self.policy = not self.policy
            candidate = self.config()
            plan = self.cfg.PlanConfigTransaction(pb.PlanConfigTransactionRequest(candidate_toml=candidate), timeout=5)
            assert plan.status == 2, plan
            reply = self.cfg.ApplyConfigTransaction(pb.ApplyConfigTransactionRequest(candidate_toml=candidate,
                expected_runtime_snapshot_token=plan.runtime_snapshot_token, confirm_id='edge'), timeout=5)
            assert reply.committed_sections, reply
        else:
            assert op == 'undo'
            self.cfg.AbortConfigTransaction(pb.AbortConfigTransactionRequest(confirm_id='edge'), timeout=5)
            self.policy = not self.policy

    def check(self, step):
        rules = list(self.rules.values())
        views = {'': rules, LOCAL: rules}
        for ip, families in self.neighbors.items():
            edge = ip == self.peers[1].address
            connected = not edge or self.peers[1].sock is not None
            views[ip] = list(exported(rules, families if connected else (), edge and self.policy))
        if self.vendors:
            self.vendors.check(rules)
        settled(self, views)
        if rules:
            self.batch(rules)
        cli_family = (0, 13, 14)[step % 3] if any(r.afi_safi >= 13 for r in rules) else 0
        size = (0, 2, 5)[step % 3]
        for peer, expected in views.items():
            for family in (0, 13, 14):
                rows = listing(self.rib, expected, peer, family, size, self.owners)
                if not peer and family == cli_family:
                    check_cli(self.cli, family, rows, size > 0)
        eventually(lambda: None if self.events == self.expected else (self.events, self.expected))

    def batch(self, rules):
        keys = [pb.LeasedFlowSpecKey(afi_safi=r.afi_safi, rd=r.rd, components=r.components) for r in rules]
        keys.insert(1, pb.LeasedFlowSpecKey(afi_safi=13))  # No RD, between valid keys
        reply = self.controllers[0].BatchListFlowSpecExportDispositions(
            pb.BatchListFlowSpecExportDispositionsRequest(keys=keys, include_configured=True), timeout=3)
        assert not reply.next_page_token and len(reply.rules) == len(keys)
        bad = reply.rules[1]
        assert not bad.found and not bad.peers and bad.error.code == 'invalid_key'
        assert [row.key for row in reply.rules] == keys
        for r, row in zip(rules, [reply.rules[0], *reply.rules[2:]]):
            assert row.found and len(row.peers) == len(self.neighbors)
            for dest in row.peers:
                ip = dest.peer_address
                if ip == self.peers[1].address and not self.peers[1].sock:
                    want = 4, 'not_established'
                elif r.afi_safi not in self.neighbors[ip]:
                    want = 2, 'family_not_negotiated'
                elif 4 * len(r.communities) > 4096:
                    want = 2, 'exact_export_rejected'
                elif ip == self.peers[1].address and self.policy and (64512 << 16 | 1) in r.communities:
                    want = 2, 'export_policy'
                else:
                    want = 1, ''
                assert (dest.disposition, dest.reason) == want, (dest, want, r)
