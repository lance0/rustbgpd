"""Exercise a staggered export policy change across a mixed-version RR pair."""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import tomllib
from contextlib import ExitStack
from pathlib import Path

INTEROP = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(INTEROP / name) for name in ('operators-at-once', 'flowspec-controller')]
from peers import PATH, Peer, wire


def render(root, number, action):
    text = f'''config_epoch = 2
[global]
asn = 64512
ebgp_requires_policy = true
router_id = "192.0.2.{number}"
cluster_id = "192.0.2.100"
listen_addresses = ["127.0.0.1"]
listen_port = 0
runtime_state_dir = "{root}"
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:0"
[policy.definitions.edge]
default_action = "{action}"
statements = []
'''
    for n in (11, 12, 13):
        text += f'''[[neighbors]]
address = "127.0.0.{n}"
remote_asn = 64512
route_reflector_client = true
families = ["ipv4_unicast"]
'''
    return text + 'export_policy_chain = ["edge"]\n'


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise


class Reflector:
    def __init__(self, stack, args, number, collector=None):
        self.root = args.output.resolve() / str(number)
        self.root.mkdir(mode=0o700)
        self.cli = args.bin / 'rbgp'
        self.candidate = self.root / 'candidate.toml'
        extra = ''
        if collector:
            extra = f'''[[bmp.collectors]]
address = "127.0.0.1:{collector.getsockname()[1]}"
monitor = ["rib_out_post"]
'''
        self.candidate.write_text(render(self.root, number, 'deny') + extra)
        self.config = self.root / 'config.toml'
        self.config.write_text(render(self.root, number, 'permit') + extra)
        self.number = number
        self.stack = stack
        self.start(args.previous, 'release', collector)

    def start(self, binary, label, collector=None):
        stack, number = self.stack, self.number
        log = self.root / f'{label}.log'
        writer = stack.enter_context(log.open('w'))
        process = subprocess.Popen([binary, self.config], stdout=writer, stderr=writer,
                                   env=dict(os.environ, TOKIO_WORKER_THREADS='2'))
        self.process = process
        stack.callback(stop, process)
        end = time.monotonic() + 10
        while True:
            lines = log.read_text().split('\n')[:-1]
            line = next((s for s in lines if 'BGP listener bound' in s), None)
            if line and any('rustbgpd ready:' in s for s in lines):
                port = int(json.loads(line)['fields']['addr'].split(':')[-1])
                break
            if process.poll() is not None or time.monotonic() >= end:
                raise RuntimeError(log.read_text()[-2000:])
            time.sleep(.02)
        if collector:
            self.bmp = stack.enter_context(collector.accept()[0])
            self.bmp.settimeout(5)
        trace = stack.enter_context((self.root / 'updates.log').open('a'))
        self.peers = []
        self.sink = Peer('127.0.0.13', ('v4',), trace)
        stack.callback(self.sink.close)
        self.sink.connect(port)
        # Observe the first path before injecting the other, in opposite orders.
        for n in ((11, 12) if number == 1 else (12, 11)):
            peer = Peer(f'127.0.0.{n}', ('v4',), trace)
            stack.callback(peer.close)
            self.peers.append(peer)
            peer.connect(port)
            attrs = dict(origin=0, path=[64496], nh=f'192.0.2.{n}', lp=100)
            peer.sock.sendall(wire.update('v4', [(PATH, 0)], [], attrs))
            if n == (11 if number == 1 else 12):
                self.expect(n)
        self.expect(11)
        end = time.monotonic() + 5
        while True:
            explanation = json.loads(self.run('-j', 'rib', '--prefix', PATH, '--explain'))
            if explanation['candidates']:
                break
            if time.monotonic() >= end:
                raise AssertionError(explanation)
            time.sleep(.02)
        assert explanation['best_reason'] == 'lower_bgp_identifier', explanation
        assert explanation['best_route']['peer_address'] == '127.0.0.11', explanation

    def upgrade(self, binary, survivor):
        subprocess.run([binary, '--check', '--strict', self.config], check=True, timeout=10)
        survivor.run('health')
        survivor.expect(11)
        self.run('prepare-restart')
        self.process.terminate()
        for peer in [self.sink, *self.peers]:
            peer.closed(None)
        assert self.process.wait(timeout=10) == 0
        survivor.expect(11)
        self.start(binary, 'upgraded')
        self.run('health')
        self.run('summary')

    def expect(self, winner):
        expected = {('v4', PATH): (f'192.0.2.{winner}', [])} if winner else {}
        end = time.monotonic() + 5
        while True:
            self.sink.drain()
            if self.sink.table == expected:
                return
            if time.monotonic() >= end:
                raise AssertionError((self.root, expected, self.sink.table))
            time.sleep(.01)

    def run(self, *args, code=0):
        result = subprocess.run([self.cli, '-s', f'unix://{self.root}/grpc.sock', *args],
                                capture_output=True, text=True, timeout=10)
        with (self.root / 'cli.log').open('a') as log:
            print(args[:3], result.returncode, result.stdout, result.stderr, file=log)
        assert result.returncode == code, (args[:3], result)
        return result.stdout if result.returncode != 1 else result.stdout + result.stderr

    def plan(self):
        return json.loads(self.run('-j', 'config', 'plan', self.candidate, code=2))

    def apply(self, plan, code=0):
        return self.run('config', 'apply', self.candidate, '--plan-token', plan['plan_token'],
                        '--expected-runtime-snapshot-token', plan['runtime_snapshot_token'], code=code)


def compare(label, a, b, deny_a, deny_b):
    for rr, deny in ((a, deny_a), (b, deny_b)):
        rr.run('config', 'diff', rr.candidate, code=int(not deny))
        policy = tomllib.loads(rr.run('config', 'effective'))['policy']['definitions']['edge']
        assert policy['default_action'] == ('deny' if deny else 'permit'), policy
        rr.expect(None if deny else 11)
    print(label, 'paths:', int(not deny_a), int(not deny_b))


# A peer with zero exports has no route records. Name it at both steps.
MEMBERS = ('--neighbor', '127.0.0.12', '--neighbor', '127.0.0.13')


def withdrawn_snapshot(rr):
    capture = rr.root / 'post.bmp'
    snapshot = rr.root / 'post.ndjson'
    with rr.bmp.makefile('rb') as stream, capture.open('wb') as out:
        end = time.monotonic() + 10
        while time.monotonic() < end:
            header = stream.read(6)
            if len(header) != 6:
                raise EOFError('incomplete BMP capture')
            body = stream.read(int.from_bytes(header[1:5], 'big') - 6)
            out.write(header)
            out.write(body)
            if header[5] != 0 or body[22:26] != socket.inet_aton('127.0.0.13'):
                continue
            _, update = wire.parse_msg(body[42:])
            if any(key == PATH and attrs is None for _, key, _, attrs in wire.parse_update(update)):
                break
        else:
            raise TimeoutError('missing post-policy withdrawal')
    with snapshot.open('w') as out:
        subprocess.run([rr.cli, 'diff', 'snapshot', 'from-bmp', capture, *MEMBERS],
                       stdout=out, check=True, timeout=5)
    rows = [json.loads(line) for line in snapshot.read_text().splitlines()]
    assert [r['peer'] for r in rows if r['record'] == 'route'] == ['127.0.0.12'], rows
    return ('diff', 'advertised', '--against', snapshot, *MEMBERS, '--ignore-attribute', 'unknown')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('previous', type=Path, help='rustbgpd 0.90.4 executable')
    parser.add_argument('--bin', type=Path, default=Path('target/debug'))
    args = parser.parse_args()
    assert subprocess.check_output([args.previous, '--version'], text=True).strip() == 'rustbgpd 0.90.4'
    digests = []
    for binary in (args.previous, args.bin / 'rustbgpd'):
        with binary.open('rb') as stream:
            digests.append(hashlib.file_digest(stream, 'sha256').hexdigest())
        print(binary.name, digests[-1])
    if digests[0] == digests[1]:
        parser.error('the release and candidate binaries are identical')
    args.output.mkdir(mode=0o700)
    with ExitStack() as stack:
        a = Reflector(stack, args, 1)
        listener = stack.enter_context(socket.create_server(('127.0.0.1', 0)))
        listener.settimeout(5)
        b = Reflector(stack, args, 2, listener)
        compare('release', a, b, False, False)
        a.upgrade(args.bin / 'rustbgpd', b)
        for rr in (a, b):
            rr.run('summary')
            rr.run('health')
        compare('baseline', a, b, False, False)
        first, second = a.plan(), b.plan()
        a.apply(first)
        compare('staged', a, b, True, False)
        # The second copy changes after review. Even a comment changes the digest.
        reviewed = b.candidate.read_text()
        b.candidate.write_text(reviewed + '# changed after planning\n')
        refusal = b.apply(second, code=1)
        assert 'plan again' in refusal.lower(), refusal
        b.candidate.write_text(reviewed)
        compare('refused', a, b, True, False)
        b.apply(b.plan())
        compare('both applied', a, b, True, True)
        diff = withdrawn_snapshot(b)
        a.run(*diff)
        a.run('config', 'history')
        a.run('config', 'diff', '--history', '1', code=1)
        a.run('config', 'rollback', '1')
        compare('one rollback', a, b, False, True)
        assert '127.0.0.13' in a.run(*diff, code=1)
        a.apply(a.plan())
        compare('reconciled', a, b, True, True)
        a.run(*diff)
        for rr in (a, b):
            rr.run('config', 'rollback', '1')
        compare('restored', a, b, False, False)
        b.upgrade(args.bin / 'rustbgpd', a)
        compare('upgraded', a, b, False, False)


if __name__ == '__main__':
    main()
