#!/usr/bin/env python3
"""Two real RPKI caches with different content in front of a route-server pair.

The pair shares one policy source, but each route server reads its own StayRTR
cache. Both members peer with both route servers and the looking glass queries
both. The lab records what an operator sees while the caches disagree, then
replaces cache B's JSON with cache A's and waits for the pair to agree again.
"""

import argparse
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / 'tests/interop/daemon-comparison'))
import wire
from cache_stayrtr import CachePair

DAEMON_ASN = 64512
ORIGIN_ASN = 64513
RECEIVER_ASN = 64514
ORIGIN = '127.0.0.21'
RECEIVER = '127.0.0.22'
PREFIXES = ('203.0.113.0/24', '198.51.100.0/24')

RS = {
    'rs1': {'router_id': '192.0.2.1', 'address': '127.0.0.11'},
    'rs2': {'router_id': '192.0.2.2', 'address': '127.0.0.12'},
}

CACHE_A = [
    {'asn': 'AS64513', 'prefix': '203.0.113.0/24', 'maxLength': 24, 'ta': 'lab'},
    {'asn': 'AS64599', 'prefix': '198.51.100.0/24', 'maxLength': 24, 'ta': 'lab'},
]
CACHE_B = [
    {'asn': 'AS64599', 'prefix': '203.0.113.0/24', 'maxLength': 24, 'ta': 'lab'},
    {'asn': 'AS64513', 'prefix': '198.51.100.0/24', 'maxLength': 24, 'ta': 'lab'},
]


def expected_state(valid_prefix):
    other = next(prefix for prefix in PREFIXES if prefix != valid_prefix)
    return {
        'validation': {valid_prefix: 'valid', other: 'invalid'},
        'accepted': [valid_prefix],
        'rejected': [[other, 'policy_reject', 'invalid']],
        'advertised': [valid_prefix],
        'wire': [valid_prefix],
    }


DIVERGENT = {
    'rs1': expected_state('203.0.113.0/24'),
    'rs2': expected_state('198.51.100.0/24'),
}
CONVERGED = {
    'rs1': expected_state('203.0.113.0/24'),
    'rs2': expected_state('203.0.113.0/24'),
}


def render_config(root, listen_ip, cache_address, router_id):
    return f'''[global]
asn = {DAEMON_ASN}
router_id = "{router_id}"
listen_addresses = ["{listen_ip}"]
listen_port = 0
runtime_state_dir = "{root}"
ebgp_requires_policy = false

[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:0"

[global.telemetry.grpc_uds]
path = "{root}/grpc.sock"
mode = 0o600

[rpki]
local_revalidation = true

[[rpki.cache_servers]]
address = "{cache_address}:3323"
refresh_interval = 2
retry_interval = 1
expire_interval = 600
max_expire_interval = 60

[policy.definitions.reject-rpki-invalid]
default_action = "permit"
[[policy.definitions.reject-rpki-invalid.statements]]
match_rpki_validation = "invalid"
action = "deny"

[policy.definitions.rs-export]
default_action = "permit"

[policy.reject_retention]
enabled = true
capacity = 1024

[[neighbors]]
address = "{ORIGIN}"
remote_asn = {ORIGIN_ASN}
description = "origin-member"
hold_time = 90
families = ["ipv4_unicast"]
route_server_client = true
import_policy_chain = ["reject-rpki-invalid"]
export_policy_chain = ["rs-export"]

[[neighbors]]
address = "{RECEIVER}"
remote_asn = {RECEIVER_ASN}
description = "receiver-member"
hold_time = 90
families = ["ipv4_unicast"]
route_server_client = true
import_policy_chain = ["reject-rpki-invalid"]
export_policy_chain = ["rs-export"]
'''


def stop_process(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise


class Daemon:
    def __init__(self, stack, args, name, spec, cache_address):
        self.name = name
        self.address = spec['address']
        self.rbgp = args.binaries / 'rbgp'
        self.root = args.output / name
        self.root.mkdir(mode=0o700)
        self.socket = self.root / 'grpc.sock'
        self.config = self.root / 'config.toml'
        self.config.write_text(
            render_config(self.root, self.address, cache_address, spec['router_id'])
        )
        env = dict(os.environ, TOKIO_WORKER_THREADS='2')
        check = subprocess.run(
            [str(args.binaries / 'rustbgpd'), '--check', '--strict', str(self.config)],
            capture_output=True, text=True, timeout=10, env=env,
        )
        (self.root / 'config-check.log').write_text(
            f'exit {check.returncode}\n{check.stdout}{check.stderr}'
        )
        if check.returncode:
            raise RuntimeError(f'{name} config check failed:\n{check.stdout}{check.stderr}')
        log_path = self.root / 'daemon.log'
        log = stack.enter_context(log_path.open('w'))
        self.process = subprocess.Popen(
            [str(args.binaries / 'rustbgpd'), str(self.config)],
            stdout=log, stderr=log, env=env,
        )
        stack.callback(stop_process, self.process)
        deadline = time.monotonic() + 10
        while True:
            lines = log_path.read_text().split('\n')[:-1]
            bound = next((line for line in lines if 'BGP listener bound' in line), None)
            ready = any('rustbgpd ready:' in line for line in lines)
            if bound and ready and self.socket.exists():
                self.port = int(json.loads(bound)['fields']['addr'].rsplit(':', 1)[1])
                break
            if self.process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(log_path.read_text()[-3000:])
            time.sleep(0.02)

    def cli(self, *args):
        command = [
            str(self.rbgp), '-s', f'unix://{self.socket}', '-j', *args,
        ]
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=10,
            env=dict(os.environ, TOKIO_WORKER_THREADS='2'),
        )
        if result.returncode:
            raise RuntimeError(
                f'{self.name} rbgp {" ".join(args)}: exit {result.returncode}: '
                f'{result.stderr.strip()} {result.stdout.strip()}'
            )
        return json.loads(result.stdout) if result.stdout.strip() else None


class Peer:
    """One BGP member session to one route server, driven synchronously."""

    def __init__(self, daemon, role, source, asn, announcements=(), next_hop=None):
        self.daemon, self.role = daemon, role
        self.source, self.asn = source, asn
        self.next_hop = next_hop or source
        self.announcements = list(announcements)
        self.sock = None
        self.table = {}
        self.last_sent = 0.0
        self.trace = (daemon.root / f'peer-{role}.log').open('a')

    def connect(self):
        self.sock = socket.create_connection(
            (self.daemon.address, self.daemon.port), 4, (self.source, 0)
        )
        self.sock.sendall(wire.open_msg(self.asn, self.source, ['v4'], False, hold=90))
        kind, body = self._read_blocking()
        assert kind == 1, (self.daemon.name, self.role, kind, body.hex())
        remote_asn, _, families, _, refresh = wire.parse_open(body)
        assert remote_asn == DAEMON_ASN and 'v4' in families and refresh
        self.sock.sendall(wire.msg(4))
        self.last_sent = time.monotonic()
        while True:
            kind, body = self._read_blocking()
            if kind == 4:
                break
            self._process(kind, body)
        self.sock.sendall(wire.eor('v4'))
        if self.announcements:
            self._send_announcements()

    def _read_blocking(self):
        head = wire.exact(self.sock, 19)
        body = wire.exact(self.sock, int.from_bytes(head[16:18], 'big') - 19)
        kind, body = wire.parse_msg(head + body)
        self.trace.write(f'{time.monotonic():.3f} rx {kind} {body.hex()}\n')
        self.trace.flush()
        return kind, body

    def _send_announcements(self):
        rows = [(prefix, 0) for prefix in self.announcements]
        attrs = {'origin': 0, 'path': [self.asn], 'nh': self.next_hop}
        data = wire.update('v4', rows, [], attrs)
        self.trace.write(f'{time.monotonic():.3f} tx update {rows}\n')
        self.trace.flush()
        self.sock.sendall(data)
        self.last_sent = time.monotonic()

    def _process(self, kind, body):
        if kind == 2:
            for family, prefix, _, attrs in wire.parse_update(body):
                if family != 'v4' or not prefix:
                    continue
                if attrs is None:
                    self.table.pop(prefix, None)
                else:
                    self.table[prefix] = {
                        'next_hop': attrs.get('nh'),
                        'as_path': attrs.get('path', []),
                        'origin': attrs.get('origin'),
                    }
        elif kind == 5:
            # Answer an inbound Route Refresh with the same announcements.
            if self.announcements:
                self._send_announcements()
            else:
                self.sock.sendall(wire.eor('v4'))
        elif kind == 3:
            raise AssertionError(
                f'{self.daemon.name} {self.role} received NOTIFICATION {body[:2].hex()}'
            )
        elif kind not in (1, 4):
            raise AssertionError(f'unexpected BGP message type {kind}')

    def drain(self):
        while select.select([self.sock], [], [], 0)[0]:
            self._process(*self._read_blocking())
        if time.monotonic() - self.last_sent > 15:
            self.sock.sendall(wire.msg(4))
            self.last_sent = time.monotonic()

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None
        self.trace.close()


def normalize_caches(payload):
    rows = []
    for cache in (payload or {}).get('caches', []):
        accepted = cache.get('accepted') or {}
        rows.append({
            'address': cache.get('address'),
            'connected': cache.get('connected'),
            'vrp_v4_count': accepted.get('vrp_v4_count'),
            'vrp_v6_count': accepted.get('vrp_v6_count'),
            'aspa_count': accepted.get('aspa_count'),
            'protocol_version': accepted.get('protocol_version'),
            'session_id': accepted.get('session_id'),
            'serial': accepted.get('serial'),
        })
    return rows


def route_rows(payload):
    if isinstance(payload, list):
        return payload
    return (payload or {}).get('routes', [])


def rejected_rows(payload):
    return sorted(
        (
            row.get('prefix', ''),
            row.get('reason', ''),
            row.get('rpki_validation', ''),
        )
        for row in (payload or {}).get('rejected_routes', [])
    )


def wait_for(lg, expected, peers):
    deadline = time.monotonic() + 20
    while True:
        for pair in peers.values():
            for peer in pair.values():
                peer.drain()
        with urlopen(f'http://127.0.0.1:{lg.port}/api/look', timeout=10) as response:
            report = json.load(response)
        if 'pending' not in report:
            for name, view in report['daemons'].items():
                view['wire'] = sorted(peers[name]['receiver'].table)
            if all(
                len(view['caches']) == 1 and view['caches'][0]['connected']
                and view['caches'][0]['vrp_v4_count'] == 2
                and all(view[key] == value for key, value in expected[name].items())
                for name, view in report['daemons'].items()
            ):
                return report
        if time.monotonic() >= deadline:
            raise AssertionError(report)
        time.sleep(0.05)


class LookingGlass:
    """A small HTTP front end that queries both route servers over rbgp."""

    def __init__(self, daemons):
        self.daemons = daemons
        lg = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != '/api/look':
                    self.send_error(404)
                    return
                report = lg.report()
                body = json.dumps(report, indent=2, sort_keys=True) + '\n'
                encoded = body.encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, _format, *_args):
                pass

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def report(self):
        daemons = {}
        for name, daemon in self.daemons.items():
            caches = normalize_caches(daemon.cli('rpki', 'caches'))
            # Validation is unavailable until the first RTR End of Data.
            if not caches or not caches[0]['vrp_v4_count']:
                return {'pending': name}
            validation = {
                prefix: daemon.cli('rpki', 'validate', prefix, str(ORIGIN_ASN))
                for prefix in PREFIXES
            }
            received = daemon.cli('rib', 'received', ORIGIN)
            rejected = daemon.cli('rib', 'received', ORIGIN, '--rejected')
            advertised = daemon.cli('rib', 'advertised', RECEIVER)
            daemons[name] = {
                'caches': caches,
                'validation': {p: row['validation'] for p, row in validation.items()},
                'covering_vrps': {p: row.get('covering_vrps', []) for p, row in validation.items()},
                'accepted': sorted(row['prefix'] for row in route_rows(received)),
                'rejected': rejected_rows(rejected),
                'advertised': sorted(row['prefix'] for row in route_rows(advertised)),
            }
        names = list(daemons)
        differences = []
        for field in ('validation', 'accepted', 'rejected', 'advertised'):
            if any(daemons[name][field] != daemons[names[0]][field] for name in names[1:]):
                differences.append(field)
        return {
            'origin_asn': ORIGIN_ASN,
            'origin_peer': ORIGIN,
            'receiver_peer': RECEIVER,
            'daemons': daemons,
            'differences': differences,
            'differ': bool(differences),
        }

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--binaries', type=Path,
        default=Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / 'debug',
    )
    parser.add_argument('--output', type=Path, default=None)
    args = parser.parse_args()
    args.binaries = args.binaries.resolve()
    for binary in ('rustbgpd', 'rbgp'):
        if not (args.binaries / binary).is_file():
            raise SystemExit(f'missing binary: {args.binaries / binary}')
    if args.output is None:
        args.output = Path(tempfile.mkdtemp(prefix='pair-validation-'))
    elif args.output.exists():
        if any(args.output.iterdir()):
            raise SystemExit(f'output directory must be empty: {args.output}')
    else:
        args.output.mkdir(mode=0o700, parents=True)
    args.output = args.output.resolve()
    args.output.chmod(0o700)

    with ExitStack() as stack:
        caches = stack.enter_context(CachePair([CACHE_A, CACHE_B]))
        daemons = {
            name: Daemon(stack, args, name, RS[name], cache.address)
            for name, cache in zip(('rs1', 'rs2'), caches.caches)
        }
        peers = {}
        for name, daemon in daemons.items():
            origin = Peer(
                daemon, 'origin', ORIGIN, ORIGIN_ASN, PREFIXES, next_hop='192.0.2.21'
            )
            stack.callback(origin.close)
            receiver = Peer(daemon, 'receiver', RECEIVER, RECEIVER_ASN)
            stack.callback(receiver.close)
            origin.connect()
            receiver.connect()
            peers[name] = {'origin': origin, 'receiver': receiver}

        lg = LookingGlass(daemons)
        stack.callback(lg.close)

        divergent = wait_for(lg, DIVERGENT, peers)
        assert divergent['differences'] == ['validation', 'accepted', 'rejected', 'advertised']
        started = time.monotonic()
        caches.set_content('b', CACHE_A)
        converged = wait_for(lg, CONVERGED, peers)
        assert not converged['differ'], converged
        result = {'divergent': divergent, 'converged': converged,
                  'reconvergence_seconds': time.monotonic() - started}
        for slot, text in caches.logs().items():
            (args.output / f'cache-{slot}.log').write_text(text)
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
