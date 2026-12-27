"""One isolated daemon per history. Discover ephemeral ports from bind receipts."""

import json
import os
import signal
import subprocess
import time
from time import monotonic_ns as now

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from oracle import Call, Config
from peers import Peers


def until(probe, seconds=5):
    end = time.monotonic() + seconds
    while not (result := probe()):
        if time.monotonic() >= end:
            raise TimeoutError(probe)
        time.sleep(.003)
    return result


class Lab:
    def __init__(self, root, binaries, bird):
        self.root, self.binaries, self.bird = root, binaries, bird
        self.env = dict(os.environ, TOKIO_WORKER_THREADS='2', RUST_LOG='info')
        self.path = root / 'config.toml'
        self.path.write_text(self.text(Config()))
        self.addr = f'unix://{root}/grpc.sock'
        self.channels = []
        self.process = self.peers = None

    def text(self, config):
        text = f'''[global]
asn = 64512
router_id = "192.0.2.1"
listen_addresses = ["127.0.0.1"]
listen_port = 0
runtime_state_dir = "{self.root}"
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:0"
[policy.definitions.edge]
default_action = "{'deny' if config.deny else 'permit'}"
statements = []
'''
        for n in range(11, 14 + config.present):
            families = ['ipv4_unicast']
            if not self.bird or n != 13:
                families.append('ipv4_flowspec')
            text += f'''[[neighbors]]
address = "127.0.0.{n}"
remote_asn = 64512
families = {json.dumps(families)}
'''
            if n == 11:
                text += f'description = "{config.desc}"\nexport_policy_chain = ["edge"]\n'
        return text

    def channel(self):
        ch = grpc.insecure_channel(self.addr, options=[('grpc.default_authority', 'localhost'),
                                                       ('grpc.use_local_subchannel_pool', 1)])
        self.channels.append(ch)
        return ch

    def cli(self, *args):
        return json.loads(subprocess.check_output([self.binaries / 'rbgp', '-s', self.addr, '-j', *args],
                                                  env=self.env, timeout=5))

    def start(self, half=False):
        self.stopping = False
        self.log = self.root / ('boot.log' if self.process else 'daemon.log')
        with self.log.open('w') as log, (self.root / 'stderr').open('a') as err:
            self.process = subprocess.Popen([self.binaries / 'rustbgpd', self.path], env=self.env,
                                            stdout=log, stderr=err)

        def ready():
            assert self.process.poll() is None, (self.root / 'stderr').read_text()[-800:]
            # The metrics task binds independently of BGP readiness. Read
            # complete log records only, even when the writer is mid-line.
            lines = self.log.read_text().split('\n')[:-1]
            if all(any(msg in line for line in lines)
                   for msg in ('rustbgpd ready:', 'BGP listener bound', 'metrics server listening')):
                def port(message):
                    line = next(line for line in lines if message in line)
                    return int(json.loads(line)['fields']['addr'].split(':')[-1])
                self.port, self.metrics = port('BGP listener bound'), port('metrics server listening')
                return True

        until(ready)
        self.ch = self.channel()
        self.cfg = rpc.ConfigServiceStub(self.ch)
        self.peers = Peers(self, self.bird, half)
        self.peers.start()
        neighbors = rpc.NeighborServiceStub(self.ch)

        def established():
            rows = neighbors.ListNeighbors(pb.ListNeighborsRequest(), timeout=4).neighbors
            return sum(r.state == 6 and not r.stale and bool(r.update_group) for r in rows) == 4 - half

        until(established, 10)
        self.token = self.plan()

    def wait_disabled(self):
        # Admission of the stop is not yet loss of negotiated membership.
        admin = rpc.NeighborServiceStub(self.ch)

        def down():
            rows = admin.ListNeighbors(pb.ListNeighborsRequest(), timeout=4).neighbors
            return any(r.config.address == '127.0.0.13' and not r.stale and r.state == pb.SESSION_STATE_IDLE
                       and not r.update_group for r in rows)

        until(down)

    def plan(self):
        plan = self.cfg.PlanConfigTransaction(pb.PlanConfigTransactionRequest(
            candidate_toml=self.text(Config(desc='txn'))), timeout=5)
        assert plan.runtime_snapshot_token, plan
        return plan.runtime_snapshot_token

    def reload(self):
        start = now()
        self.process.send_signal(signal.SIGHUP)
        record = until(lambda: self.cfg.GetLastSighupReload(
            pb.GetLastSighupReloadRequest(), timeout=3).record.outcome)
        assert record == 'complete', record
        return Call('reload', start=start, end=now())

    def prepare(self):
        result = rpc.ControlServiceStub(self.ch).PrepareRestart(pb.PrepareRestartRequest(), timeout=5)
        assert result.valid_seconds and len(result.neighbors) == 4, result
        assert all(n.without_notification for n in result.neighbors), result

    def stop(self, how):
        self.stopping = True
        killed = how == 'kill'
        start = now()
        self.process.send_signal(signal.SIGKILL if killed else signal.SIGTERM)
        if how and not killed:
            # Prepared restart waits for our FIN as well as the writer's.
            self.peers.stopped(how == 'planned')
        remaining = 10 - (now() - start) / 1e9
        assert remaining > 0 and self.process.wait(timeout=remaining) == (-signal.SIGKILL if killed else 0)
        return now() - start

    def close(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=5)
        if self.peers:
            self.peers.close()
        for ch in self.channels:
            ch.close()
        self.channels.clear()
