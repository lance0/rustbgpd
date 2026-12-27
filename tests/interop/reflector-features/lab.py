"""A private set of real routers and independently observing BGP clients."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

import wire

resources = ExitStack()
controls = set()
FAMILIES = dict(v4='ipv4_unicast', v6='ipv6_unicast', lu4='ipv4_labeled_unicast',
                lu6='ipv6_labeled_unicast', vpn='l3vpn_ipv4_unicast', vpn6='l3vpn_ipv6_unicast',
                rtc='rtc', evpn='l2vpn_evpn', ls='linkstate', lsvpn='linkstate_vpn')


def ip(i):
    return f'10.88.{os.environ.get("LANE", 77)}.{i}'


def attrs(**kw):
    return dict(origin=0, path=[65100], lp=100, nh='192.0.2.1') | kw


def reflect(a, source, *routers):
    return a | dict(oid=a.get('oid', ip(source)),
                    cluster=[r.cluster for r in reversed(routers)] + a.get('cluster', []))


def check(rule, actual, expected, mutant):
    assert actual == expected, (rule, actual, expected)
    assert actual != mutant, (rule, 'control survived')
    controls.add(rule)


def eventually(predicate, timeout=5):
    end = time.monotonic() + timeout
    while not (result := predicate()):
        if time.monotonic() >= end:
            raise TimeoutError(predicate)
        time.sleep(.02)
    return result


class Router:
    def __init__(self, number, peers, options=None, extra='', cluster=None, global_opts=''):
        self.address = ip(number)
        self.cluster = cluster or self.address
        self.peers = peers
        root = Path(resources.enter_context(tempfile.TemporaryDirectory()))
        self.path = root / 'config.toml'
        config = f'''[global]
asn = 65000
router_id = "{self.address}"
cluster_id = "{self.cluster}"
listen_addresses = ["{self.address}"]
listen_port = 179
runtime_state_dir = "{root}"
worker_threads = 2
fast_external_failover = false
{global_opts}
[global.telemetry]
log_format = "text"
'''
        for n, names in peers.items():
            families = names.split()
            opts = (options or {}).get(n, '')
            config += f'''[[neighbors]]
address = "{ip(n)}"
remote_asn = 65000
families = {json.dumps([FAMILIES[f] for f in families])}
{'' if 'v4' in families else 'disable_ipv4_unicast = true'}
{'' if 'route_reflector_client' in opts else 'route_reflector_client = true'}
{'' if 'graceful_restart' in opts else 'graceful_restart = false'}
{opts}
'''
        self.path.write_text(config + extra)
        self.start()

    def start(self):
        self.path.with_name('grpc.sock').unlink(missing_ok=True)
        self.proc = subprocess.Popen(['rustbgpd', self.path], env=os.environ | {'RUST_LOG': 'error'})
        resources.callback(self.stop)

        def ready():
            if self.proc.poll() is not None:
                raise RuntimeError(f'{self.address} exited {self.proc.returncode}')
            return self.path.with_name('grpc.sock').exists()
        eventually(ready)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(10)

    def cli(self, *args):
        return subprocess.check_output(['rbgp', '-s', f'unix://{self.path.parent}/grpc.sock', *args],
                                       timeout=20, text=True)

    def reload(self):
        return self.cli('reload')

    def peer(self, n, **kw):
        return Peer(self.address, n, self.peers[n].split(), **kw)


class Peer:
    def __init__(self, address, n, families, add=False, caps=b'', sock=None, **kw):
        self.sock = resources.enter_context(sock or socket.socket())
        self.sock.settimeout(5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.bind((ip(n), 0))
        self.sock.connect((address, 179))
        self.add, self.table = add, {}
        frame = bytearray(wire.open_msg(65000, ip(n), families, add, **kw))
        if caps:
            frame[16:18] = (len(frame) + len(caps)).to_bytes(2)
            for offset in (28, 30):
                frame[offset] += len(caps)
        self.send(frame + caps)
        kind, self.open = self.frame()
        assert kind == 1, (kind, self.open.hex())
        self.send(wire.msg(4))
        assert self.frame()[0] == 4

    def close(self):
        self.sock.close()

    def send(self, frame):
        self.sock.sendall(frame)

    def put(self, family, route, a, pid=0):
        rows = [(route, pid)]
        self.send(wire.update(family, rows if a else [], [] if a else rows, a, self.add))

    def frame(self):
        def take(size):
            data = bytearray()
            while len(data) < size:
                part = self.sock.recv(size - len(data))
                if not part:
                    raise EOFError(data)
                data.extend(part)
            return bytes(data)
        head = take(19)
        return wire.parse_msg(head + take(int.from_bytes(head[16:18], 'big') - 19))

    def read(self, timeout=.05):
        frames = []
        while select.select([self.sock], [], [], timeout)[0]:
            kind, body = self.frame()
            frames.append((kind, body))
            if kind == 3:
                raise RuntimeError('NOTIFICATION ' + body.hex())
            if kind == 2:
                rows = wire.parse_update(body, self.add)
                # The shared decoder sorts communities and flattens AS_SEQUENCE.
                # These inputs use sorted values and one segment. Check original
                # payloads too, so normalization cannot hide a wire rewrite.
                if a := next((a for _, _, _, a in rows if a), None):
                    raw = wire._Reader(body)
                    raw.block(2)
                    fields = wire._Reader(raw.block(2))
                    while fields:
                        flags, code = fields.num(), fields.num()
                        data = fields.block(2 if flags & 16 else 1)
                        if code == 2:
                            assert data == wire._as_path(a['path'], None)
                        if code in (8, 16, 32):
                            width = {8: 4, 16: 8, 32: 12}[code]
                            values = [data[i:i+width] for i in range(0, len(data), width)]
                            assert values == sorted(values)
                for f, k, pid, a in rows:
                    if a:
                        self.table[f, k, pid] = a
                    else:
                        self.table.pop((f, k, pid), None)
        return frames

    def expect(self, expected, timeout=4, rule=None, mutant=None):
        end = time.monotonic() + timeout
        want = sorted(expected, key=repr_row)
        while True:
            self.read()
            got = sorted(((f, k, a) for (f, k, _), a in self.table.items()), key=repr_row)
            if got == want or time.monotonic() >= end:
                break
        if rule:
            assert mutant is not None
            check(rule, got, want, sorted(mutant, key=repr_row))
        else:
            assert got == want, (self.sock.getsockname(), got, want)


def repr_row(row):
    return json.dumps(row, sort_keys=True)
