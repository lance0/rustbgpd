"""Linux Docker lab. See README for dependencies and slow cases."""

import argparse
import concurrent.futures
import contextlib
from datetime import datetime
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request
import uuid

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'daemon-comparison'))
import wire

IMAGE = 'debian@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2'
BIN = Path(os.environ.get('CARGO_TARGET_DIR', 'target')).resolve() / 'debug'


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=40).strip()


def eventually(probe, timeout=8):
    end = time.monotonic() + timeout
    while True:
        result = probe()
        if result:
            return result
        assert time.monotonic() < end, probe
        time.sleep(.05)


def read(s):
    head = s.recv(19, socket.MSG_WAITALL)
    assert len(head) == 19, head
    return head[18], s.recv(int.from_bytes(head[16:18], 'big') - 19, socket.MSG_WAITALL)


class Lab:
    def __init__(self, path, network):
        self.path, self.network = path, network
        self.peer = docker('network', 'inspect', '-f', '{{(index .IPAM.Config 0).Gateway}}', network)
        self.config = f'''config_epoch = 2
[global]
asn = 65000
router_id = "192.0.2.1"
worker_threads = 2
listen_port = 179
ebgp_requires_policy = false
runtime_state_dir = "/run/lab/state"
warm_cache_checkpoint_on_shutdown = true
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[global.telemetry.grpc_uds]
path = "/run/lab/api.sock"
[[neighbors]]
address = "{self.peer}"
remote_asn = 65101
hold_time = 9
families = ["ipv4_unicast"]
graceful_restart = true
gr_peer_restart_time_max = 2
llgr_stale_time = 4
'''
        (path / 'state').mkdir(mode=0o700)
        (path / 'offset').write_bytes(bytes(8))
        subprocess.run(['cc', '-DSIMULATE_WAKE', '-shared', '-fPIC', '-o', path / 'clock.so',
                        HERE.parent / 'host-and-network-trouble/clock.c'], check=True)

    def shift(self, wall=0, mono=0):
        with (self.path / 'offset').open('r+b') as f:
            f.write(struct.pack('ii', wall, mono))

    @contextlib.contextmanager
    def running(self):
        (self.path / 'config.toml').write_text(self.config)
        self.cid = docker('run', '-d', '--network', self.network, '--user', f'{os.getuid()}:{os.getgid()}',
                          '-v', f'{self.path}:/run/lab', '-v', f'{BIN}/rustbgpd:/daemon:ro',
                          '-e', 'LD_PRELOAD=/run/lab/clock.so', IMAGE, '/daemon', '/run/lab/config.toml')
        try:
            self.ip = docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', self.cid)
            with grpc.insecure_channel(f'unix:{self.path}/api.sock',
                                       options=[('grpc.default_authority', 'localhost')]) as channel:
                self.control = rpc.ControlServiceStub(channel)
                self.rib = rpc.RibServiceStub(channel)
                self.neighbors = rpc.NeighborServiceStub(channel)
                self.inject = rpc.InjectionServiceStub(channel)
                self.cfg = rpc.ConfigServiceStub(channel)
                self.rpki = rpc.RpkiServiceStub(channel)
                self.control.GetHealth(pb.HealthRequest(), timeout=6, wait_for_ready=True)
                yield
        except BaseException:
            print(docker('logs', self.cid)[-3000:], flush=True)
            raise
        finally:
            docker('rm', '-f', self.cid)

    def health(self):
        return self.control.GetHealth(pb.HealthRequest(), timeout=4)

    def routes(self):
        return self.rib.ListReceivedRoutes(pb.ListRoutesRequest(neighbor_address=self.peer), timeout=3).routes

    def connect(self, planned=False, gr=False):
        s = socket.create_connection((self.ip, 179), timeout=5, source_address=(self.peer, 0))
        s.sendall(wire.open_msg(65101, self.peer, ['v4'], False, hold=9,
                                restart=9 if gr else 0, llgr=4 if gr else 0))
        kind, body = read(s)
        assert kind == 1, (kind, body)
        caps = wire.parse_open(body, details=True)[-1]
        assert caps['restarting'] == planned and caps['hold'] == 9, caps
        s.sendall(wire.msg(4))
        assert read(s) == (4, b'')
        s.sendall(wire.update('v4', [('10.200.0.0/24', 0)], [],
                              dict(origin=0, path=[65101], nh=self.peer)) + wire.eor('v4'))
        eventually(lambda: self.routes() and self.routes()[0].prefix == '10.200.0.0')
        return s

    def lease(self):
        self.inject.AddLeasedPath(pb.AddLeasedPathRequest(
            path=pb.AddPathRequest(prefix='198.18.255.254', prefix_length=32,
                                   next_hop='192.0.2.9', communities=[0xffffff02]),
            lease=pb.InjectionLease(owner='clock', lease_seconds=5)), timeout=3)

    def leases(self):
        return self.inject.ListInjectionLeases(pb.ListInjectionLeasesRequest(), timeout=3).leases

    def metrics(self):
        with urllib.request.urlopen(f'http://{self.ip}:9179/metrics', timeout=3) as r:
            return r.read().decode()

    def started(self):
        return float(re.search(r'^process_start_time_seconds (.+)$', self.metrics(), re.M)[1])

    def neighbor(self):
        return self.neighbors.ListNeighbors(pb.ListNeighborsRequest(), timeout=3).neighbors[0]

    def events(self):
        return self.rib.ListRouteEvents(pb.ListRouteEventsRequest(limit=100), timeout=3).events

    def confirm(self):
        candidate = self.config + '''
[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "spare"
remote_asn = 65120
'''
        plan = self.cfg.PlanConfigTransaction(pb.PlanConfigTransactionRequest(candidate_toml=candidate), timeout=3)
        assert plan.status == 2, plan
        result = self.cfg.ApplyConfigTransaction(pb.ApplyConfigTransactionRequest(
            candidate_toml=candidate, expected_runtime_snapshot_token=plan.runtime_snapshot_token,
            confirm_id='clock', confirm_timeout_seconds=3), timeout=3)
        assert result.confirmation.status == 2, result

    def pending(self):
        return self.cfg.GetConfigTransactionStatus(pb.GetConfigTransactionStatusRequest(), timeout=3).confirmation.status

    def dump(self, delta):
        result = self.control.TriggerMrtDump(pb.TriggerMrtDumpRequest(), timeout=3)
        path = self.path / 'mrt' / Path(result.file_path).name
        stamp = int.from_bytes(path.read_bytes()[:4], 'big')
        assert abs(stamp - time.time() - delta) < 3, stamp
        return path

    def credentials(self):
        token = uuid.uuid4().hex
        (self.path / 'token').write_text(token)
        (self.path / 'token').chmod(0o600)
        for cmd in ('req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 '
                    '-addext keyUsage=critical,keyCertSign,cRLSign -subj /CN=issuer -keyout ca.key -out ca',
                    'req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=clock.test '
                    '-addext subjectAltName=DNS:clock.test -keyout key -out csr',
                    'x509 -req -in csr -CA ca -CAkey ca.key -days 2 -copy_extensions copy -out cert'):
            subprocess.run(['openssl', *cmd.split()], cwd=self.path, check=True, stderr=subprocess.PIPE)
        return token

    def authenticated(self, token):
        creds = grpc.ssl_channel_credentials(*[(self.path / f).read_bytes() for f in ('ca', 'key', 'cert')])
        with grpc.secure_channel(f'{self.ip}:50051', creds,
                                 options=[('grpc.ssl_target_name_override', 'clock.test')]) as channel:
            assert rpc.ControlServiceStub(channel).GetHealth(
                pb.HealthRequest(), metadata=[('authorization', 'Bearer ' + token)], timeout=3).healthy

    def reload(self, delta):
        token = self.credentials()
        docker('kill', '-s', 'HUP', self.cid)

        def record():
            result = self.cfg.GetLastSighupReload(pb.GetLastSighupReloadRequest(), timeout=3).record
            return result if result.outcome else None

        row = eventually(record)
        assert row.outcome == 'complete' and abs(row.finished_unix_millis / 1000 - time.time() - delta) < 3, row
        if 0 <= delta < 172800:
            self.authenticated(token)
        else:
            try:
                self.authenticated(token)
            except grpc.RpcError as error:
                assert error.code() == grpc.StatusCode.UNAVAILABLE, error
            else:
                raise AssertionError('client certificate outside validity interval')
            self.shift()
            self.authenticated(token)
            self.shift(wall=delta)
        stamps = [datetime.fromisoformat(json.loads(line)['timestamp']).timestamp()
                  for line in docker('logs', self.cid).splitlines() if line.startswith('{')]
        assert any(abs(stamp - time.time() - delta) < 3 for stamp in stamps), stamps[-1]

    def cache(self):
        return self.rpki.ListCaches(pb.ListRpkiCachesRequest(), timeout=3).caches[0]

    def load_cache(self, server):
        # One validated End of Data, then disconnect until the cache expires.
        conn, _ = server.accept()
        with conn:
            assert conn.recv(8, socket.MSG_WAITALL) == struct.pack('!BBHI', 2, 2, 0, 8)
            conn.sendall(struct.pack('!BBHI', 2, 3, 1, 8)
                         + struct.pack('!BBHIBBBxII', 2, 4, 0, 20, 1, 24, 24, 0xc0000200, 65000)
                         + struct.pack('!BBHIIIII', 2, 7, 1, 24, 1, 2, 1, 600))
            eventually(lambda: self.cache().accepted.vrp_v4_count == 1)
        server.close()

    def observe(self, delta, started):
        route, = self.routes()
        assert abs(time.time() + delta - route.received_at_epoch_seconds) < 8, route
        assert self.health().active_peers == 1 and self.health().uptime_seconds < 10
        neighbor = self.neighbor()
        assert neighbor.state == 6 and neighbor.uptime_seconds < 8, neighbor
        assert self.started() == started
        cli = [BIN / 'rbgp', '-s', f'unix://{self.path}/api.sock']
        text = subprocess.check_output([*cli, 'rib', 'received', self.peer, '--age'], text=True, timeout=4)
        line, = [line for line in text.splitlines() if '10.200.0.0/24' in line]
        # A remote CLI uses its own wall clock. Compare against the same
        # projection; a clock behind the client inflates this display.
        print('wall', delta, 'remote:', line.strip(), flush=True)
        age = max(0, int(time.time()) - route.received_at_epoch_seconds)
        if age >= 86400:
            assert line.rstrip().endswith(f'{age // 86400}d {age // 3600 % 24}h' +
                                         (' 0m' if age < 7 * 86400 else '')), line
        else:
            h, m, sec = map(int, line.split()[-1].split(':'))
            assert abs(h * 3600 + m * 60 + sec - age) <= 2, line
        detail = json.loads(subprocess.check_output([*cli, '-j', 'neighbor', self.peer], timeout=4))
        assert 0 <= detail['uptime_seconds'] < 8, detail
        metric = re.search(r'^bgp_rpki_cache_end_of_data_age_seconds\{.*\} (.+)$', self.metrics(), re.M)
        assert metric and 0 <= float(metric[1]) < 5, metric

    def reconnect(self, delta):
        # No inbound keepalive. The first failure allows an immediate
        # replacement; a second error must still double the reconnect delay.
        with self.connect(planned=True, gr=True) as s:
            began = time.monotonic()
            self.shift(wall=delta)
            while True:
                kind, body = read(s)
                if kind == 3:
                    assert body[:2] == b'\x04\0', body
                    break
                assert kind in (2, 4), kind
            assert 8.5 < time.monotonic() - began < 11
        first = eventually(lambda: self.neighbor().reconnect_in_seconds)
        assert 3 <= first <= 5, first
        with self.connect(planned=True) as s:
            s.sendall(wire.msg(3, b'\x06\x08'))  # Cease, out of resources
            second = eventually(lambda: self.neighbor().reconnect_in_seconds)
            assert 7 <= second <= 10, second
            self.shift()
            assert second - 1 <= self.neighbor().reconnect_in_seconds <= second
        eventually(lambda: self.neighbor().state != 1, timeout=12)
        with self.connect(planned=True):
            assert self.health().active_peers == 1 and len(self.routes()) == 1

    def wall(self, delta, server):
        server.bind((self.peer, 0))
        server.listen()
        server.settimeout(5)
        (self.path / 'mrt').mkdir(mode=0o700)
        token = self.credentials()
        self.config += f'''
max_prefixes = 1
max_prefix_restart_seconds = 2
[peer_groups.spare]
[mrt]
output_dir = "/run/lab/mrt"
max_files = 2
[rpki]
cache_servers = [{{ address = "{self.peer}:{server.getsockname()[1]}", refresh_interval = 2, retry_interval = 1, max_expire_interval = 5 }}]
[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
tls_cert_file = "/run/lab/cert"
tls_key_file = "/run/lab/key"
token_file = "/run/lab/token"
 tls_client_ca_file = "/run/lab/ca"
 [security.grpc.roles]
 "clock.test" = "observer"
'''
        with self.running():
            started = self.started()
            assert abs(started - time.time()) < 10
            self.authenticated(token)
            first = self.dump(0)
            with self.connect(gr=True) as s:
                self.load_cache(server)
                self.confirm()
                self.lease()
                before = self.events()[-1]
                self.shift(wall=delta)
                assert self.pending() == 2 and 0 < self.leases()[0].lease_remaining_ms <= 5000
                assert self.cache().accepted.vrp_v4_count == 1 and self.cache().accepted.age_seconds < 5
                self.observe(delta, started)
                second = self.dump(delta)
                third = self.dump(delta)
                assert set((self.path / 'mrt').glob('*.mrt')) == {third, max(first, second)}
                last = re.search(r'^mrt_last_dump_success_timestamp_seconds (.+)$', self.metrics(), re.M)
                assert last and abs(float(last[1]) - time.time() - delta) < 3, last
                while read(s)[0] != 4:
                    pass
                s.sendall(wire.msg(4))
                eventually(lambda: self.pending() == 5)
                eventually(lambda: not self.leases() and not self.cache().HasField('accepted'))
                events = self.events()
                assert all(a.event_id < b.event_id for a, b in zip(events, events[1:]))
                assert before in events and events[-1].event_id > before.event_id
                assert abs(events[-1].timestamp_unix_ms / 1000 - time.time() - delta) < 3, events[-1]
                self.reload(delta)
                assert self.health().active_peers == 1 and len(self.routes()) == 1
                self.shift()
            # Jump in both disconnected phases, not just before session loss.
            lost = time.monotonic()
            eventually(lambda: self.routes() and self.routes()[0].stale)
            self.shift(wall=delta)
            eventually(lambda: self.routes() and self.routes()[0].llgr_stale)
            gr = time.monotonic() - lost
            self.shift()
            eventually(lambda: not self.routes())
            llgr = time.monotonic() - lost
            assert 1.8 < gr < 4 and 5.8 < llgr < 8, (gr, llgr)
            with self.connect() as s:
                s.sendall(wire.update('v4', [('10.201.0.0/24', 0)], [],
                                      dict(origin=0, path=[65101], nh=self.peer)))
                eventually(lambda: self.neighbor().admin_state == 4)
                latched = time.monotonic()
                self.shift(wall=delta)
                eventually(lambda: self.neighbor().admin_state == 1)
                assert 1.7 < time.monotonic() - latched < 4
            with self.connect(gr=True):
                self.shift()
                prep = self.control.PrepareRestart(pb.PrepareRestartRequest(), timeout=3)
                assert prep.neighbors[0].without_notification, prep
                self.shift(wall=delta)
                docker('stop', '-t', '35', self.cid)
                assert docker('inspect', '-f', '{{.State.ExitCode}}', self.cid) == '0'
            state = self.path / 'state'
            marker = tomllib.loads((state / 'gr-restart.toml').read_text())
            manifest = json.loads((state / 'warm-bundle-v1/manifest.json').read_text())
            assert marker['checkpoint_generation'] == manifest['identity']['checkpoint_generation']
            assert manifest['view_route_counts'] == [1], manifest
            assert abs(manifest['identity']['created_at_utc_seconds'] - time.time() - delta) < 5
            snapshot = state / 'warm-bundle-v1' / manifest['snapshot']['path']
            assert snapshot.stat().st_size == manifest['snapshot']['size_bytes'] > 0
            assert abs(marker['expires_at_unix'] - time.time() - delta - 124) < 5, marker
        self.shift()
        with self.running():
            assert not self.routes() and self.started() > started
            self.reconnect(delta)
        print('wall', delta, 'GR/LLGR', round(gr, 2), round(llgr, 2), 'restart OK', flush=True)

    def wake(self, seconds, pause):
        with self.running(), self.connect() as s:
            self.lease()
            before = self.health().uptime_seconds
            if pause:
                docker('pause', self.cid)
                try:
                    print('paused', seconds, time.ctime(), flush=True)
                    time.sleep(seconds)
                finally:
                    docker('unpause', self.cid)
            else:
                self.shift(mono=seconds)
            after = self.health().uptime_seconds
            assert seconds <= after - before <= seconds + 4, (before, after)
            eventually(lambda: not self.leases())
            frames = []
            while True:
                kind, body = read(s)
                frames.append(kind)
                if kind == 3:
                    assert seconds > 9 and body[:2] == b'\x04\0', body
                    eventually(lambda: not self.routes() and self.health().active_peers == 0)
                    with self.connect():
                        assert self.health().active_peers == 1
                    break
                if kind == 4 and seconds < 9:
                    s.sendall(wire.msg(4))
                    assert self.health().active_peers == 1 and self.routes()
                    break
            print('pause' if pause else 'wake', seconds, 'uptime', after, 'frames', frames, flush=True)


def case(mode, seconds):
    with tempfile.TemporaryDirectory() as tmp:
        net = 'clock-' + uuid.uuid4().hex
        docker('network', 'create', '--internal', net)
        try:
            lab = Lab(Path(tmp), net)
            if mode == 'wall':
                with socket.socket() as server:
                    lab.wall(seconds, server)
            else:
                lab.wake(seconds, mode == 'pause')
        finally:
            docker('network', 'rm', net)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pause', action='store_true', help='real container pauses, up to 1,000 seconds')
    args = parser.parse_args()
    cases = [('pause' if args.pause else 'wake', s) for s in (5, 100, 1000)]
    if not args.pause:
        cases.extend(('wall', s) for s in (0, 3600, -3600, 86400, -86400, 315576000, -315576000))
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda item: case(*item), cases))
