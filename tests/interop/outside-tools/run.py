"""Compare settled operator views with sent routes and a receiving BGP speaker."""
import argparse
import copy
import importlib
import ipaddress
import json
import random
import select
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'daemon-comparison'))
import wire

REJECT, HIDDEN = '198.51.100.0/24', '203.0.113.0/24'
FAMILIES = ('v4', 'v6')


def read(sock):
    head = sock.recv(19, socket.MSG_WAITALL)
    assert len(head) == 19, head.hex()
    return wire.parse_msg(head + sock.recv(int.from_bytes(head[16:18], 'big') - 19, socket.MSG_WAITALL))


class State:
    def __init__(self, add):
        self.add, self.sent, self.frames = add, {}, []
        self.event, self.seed = '', 0
        self.up, self.configured = set('ab'), set('ab')
        self.drained = self.permit = False

    def project(self):
        self.rejected = {k for k in self.sent if k[0] == REJECT}
        self.accepted = {k: m for k, m in self.sent.items() if k not in self.rejected}
        # Same source, AS path and preference. Distinct MEDs break Add-Path ties.
        winners = {}
        for key, med in self.accepted.items():
            if key[0] not in winners or med < self.accepted[winners[key[0]]]:
                winners[key[0]] = key
        self.best = {k: self.accepted[k] for k in winners.values()}
        self.exported = {(p, 0): m for (p, _), m in self.best.items() if self.permit or p != HIDDEN}


class Lab:
    host = '127.0.0.1'
    peers = dict(a='127.77.0.2', b='::1', c='127.77.0.4')

    def __init__(self, root, role, args):
        self.root, self.role, self.slow = Path(root), role, args.slow
        self.state, self.observed = State(role == 'rr' or args.add_path), {}
        self.state.permit = args.seed % 2 == 0
        self.bgp = self.port()
        self.reverse = args.reverse
        self.command = ['rbgp', '-s', f'unix://{root}/grpc.sock']
        self.path = self.root / 'lab.toml'
        self.readers = {r: importlib.import_module(r).Reader(self) for r in args.readers}

    def port(self):
        with socket.socket() as sock:
            sock.bind((self.host, 0))
            return sock.getsockname()[1]

    def asn(self, name):
        return 65000 if self.role == 'rr' else 65101 + 'abc'.index(name)

    def cli(self, *args):
        reply = sp.run([*self.command, '-j', *args], capture_output=True, timeout=15)
        if reply.returncode and b'the route table changed during the walk' in reply.stderr:
            raise AssertionError(reply.stderr)
        reply.check_returncode()
        return json.loads(reply.stdout)

    def until(self, fn):
        end = time.monotonic() + 12
        while True:
            try:
                return fn()
            except AssertionError:
                if time.monotonic() >= end or (hasattr(self, 'process') and self.process.poll() is not None):
                    raise
                time.sleep(.1)

    def configure(self, extra=''):
        rs = self.role == 'rs'
        role = 'route_server_client = true\nrs_control_communities = false' if rs else 'route_reflector_client = true'
        text = f'''[global]
asn = 65000
router_id = "10.254.0.1"
cluster_id = "10.254.0.1"
listen_addresses = ["{self.host}", "::1"]
ebgp_requires_policy = true
listen_port = {self.bgp}
runtime_state_dir = "{self.root}"
fast_external_failover = false
[global.telemetry]
log_format = "text"
[policy.explain]
enabled = true
[policy.definitions.inbound]
default_action = "permit"
[[policy.definitions.inbound.statements]]
prefix = "{REJECT}"
action = "deny"
[policy.definitions.outbound]
default_action = "permit"
[[policy.definitions.outbound.statements]]
prefix = "{HIDDEN}"
action = "{'permit' if self.state.permit else 'deny'}"
'''
        for name in sorted(self.state.configured):
            text += f'''[[neighbors]]
address = "{self.peers[name]}"
remote_asn = {self.asn(name)}
description = "member-{name}"
hold_time = 600
families = ["ipv4_unicast", "ipv6_unicast"]
import_policy_chain = ["inbound"]
export_policy_chain = ["outbound"]
{role}
'''
            if name == 'a':
                text += 'retain_pre_policy = true\nmax_prefixes_ipv6_unicast = 1\n'
                if self.state.add:
                    text += 'add_path = { receive = true }\n'
        self.path.write_text(text + self.settings + extra)
        if hasattr(self, 'process'):
            sp.check_call([*self.command, 'reload'], stdout=sp.DEVNULL, timeout=20)

    def connect(self, ip, asn, families, *, restart=False):
        dest = '::1' if ':' in ip else self.host
        sock = socket.create_connection((dest, self.bgp), 5, (ip, 0))
        sock.setblocking(True)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('ll', 10, 0))
        self.stack.callback(sock.close)
        add = self.state.add and ip == self.peers['a']
        rid = '10.254.0.3' if ip == '::1' else ip
        sock.sendall(wire.open_msg(asn, rid, families, add, restart=60, restarting=restart,
                                   forwarding=families if restart else (), hold=600))
        kind, data = read(sock)
        assert kind == 1, data.hex()
        sock.sendall(wire.msg(4))
        assert read(sock) == (4, b'')
        return sock

    def send(self, keys, med=None):
        s = self.state
        for f in FAMILIES:
            family = [k for k in keys if (':' in k[0]) == (f == 'v6')]
            attrs = dict(origin=0, path=[self.asn('a'), 64496], med=med,
                         nh='192.0.2.2' if f == 'v4' else '2001:db8::2')
            if self.role == 'rr':
                attrs.update(path=[64496], lp=100)
            for i in range(0, len(family), 300):
                rows = family[i:i+300]
                frame = wire.update(f, rows if med is not None else [], rows if med is None else [], attrs, s.add)
                self.source.sendall(frame)
                s.frames.append(frame)
        for k in keys:
            if med is None:
                del s.sent[k]
            else:
                s.sent[k] = med

    def open_source(self, restart=False):
        self.source = self.connect(self.peers['a'], self.asn('a'), FAMILIES, restart=restart)
        self.state.up.add('a')
        for key, med in self.state.sent.items():
            self.send([key], med)
        for f in FAMILIES:
            self.source.sendall(wire.eor(f))

    def compare(self, s):
        neighbors = self.cli('neighbor')
        assert {r['address']: r['state'] == 'Established' for r in neighbors} == {
            self.peers[n]: n in s.up for n in s.configured}, neighbors
        a, b = self.peers['a'], self.peers['b']
        for args, expected in [((), s.best), (('received', a), s.accepted),
                               (('advertised', b), s.exported), (('received', a, '--pre-policy'), s.sent)]:
            if 'a' not in s.up and args and args[0] == 'received':
                continue
            rows = self.cli('rib', *args)
            if '--pre-policy' in args:
                assert not rows['truncated'] and all(f['complete'] for f in rows['families']), rows['families']
                rows = rows['routes']
                assert all(r['accepted'] == (r['prefix'] != REJECT) for r in rows)
            got = sorted((r['prefix'], r.get('path_id', 0), r['med']) for r in rows)
            want = sorted((p, i, m) for (p, i), m in expected.items())
            assert got == want, (args, got[:8], want[:8])
        if 'a' in s.up:
            rows = self.cli('rib', 'received', a, '--rejected')['rejected_routes']
            assert sorted((r['prefix'], r.get('path_id', 0), r['reason'], r['reason_detail']) for r in rows) == sorted(
                (*k, 'policy_reject', 'inbound') for k in s.rejected), rows
        self.diff(s)

    def diff(self, s):
        while select.select([self.sink], [], [], 0)[0]:
            kind, body = read(self.sink)
            if kind == 4:
                continue
            assert kind == 2, (kind, body.hex())
            for _, p, _, attrs in wire.parse_update(body):
                if p and attrs is not None:
                    self.observed[p] = attrs
                elif p:
                    self.observed.pop(p, None)
        got = {(p, 0): a.get('med') for p, a in self.observed.items()}
        assert got == s.exported, (got, s.exported)
        peer = self.peers['b']
        dump = self.root / 'wire.ndjson'
        with dump.open('w') as out:
            print(json.dumps(dict(record='header', schema='rbgp-ribsnap/2', source='speaker', generation=1)), file=out)
            for p, a in self.observed.items():
                assert (0xffff0000 in a.get('comm', [])) == s.drained, a
                row = dict(record='route', peer=peer, peer_asn=self.asn('b'), prefix=p,
                           origin=a['origin'], as_path=a['path'], next_hop=a['nh'], med=a['med'])
                if 'lp' in a:
                    row['local_pref'] = a['lp']
                print(json.dumps(row), file=out)
            print(json.dumps(dict(record='trailer', routes=len(got))), file=out)
        diff = ['diff', 'advertised', '--neighbor', peer, '--against', str(dump)]
        self.cli(*diff)
        if self.reverse and s.event in ('announce', 'large'):
            data = dump.read_text().splitlines()
            row = json.loads(data[1])
            data[1] = json.dumps(row | {'med': row['med'] + 1})
            dump.write_text('\n'.join(data) + '\n')
            result = sp.run([*self.command, '-j', *diff], capture_output=True, timeout=15)
            assert result.returncode == 1, result
            report = json.loads(result.stdout)
            net = ipaddress.ip_network(row['prefix'])
            assert [(e['class'], e['nlri'], e['attribute_deltas']) for e in report['entries']] == [(
                'attribute_changed', dict(type='prefix', addr=str(net.network_address), len=net.prefixlen),
                [dict(attribute='med', incumbent=row['med'] + 1, rustbgpd=row['med'])])], report
            counts = [k for k in report['summaries'][0] if k not in ('peer', 'family', 'matched')]
            assert {k: sum(s[k] for s in report['summaries']) for k in counts} == {
                k: int(k == 'attribute_changed') for k in counts}, report['summaries']
            print('rejected advertised MED', flush=True)

    @staticmethod
    def reject(name, check, *args):
        try:
            check(*args)
        except AssertionError as error:
            print('rejected', name, str(error)[:120], flush=True)
        else:
            raise AssertionError(f'{name} accepted a reversed expectation')

    def check(self, event):
        s = self.state
        s.event = event
        s.project()
        print(self.role, s.seed, event, len(s.sent), flush=True)
        self.until(lambda: self.compare(s))
        for reader in self.readers.values():
            reader.check(s)
        if self.reverse and event in ('announce', 'large'):
            # Delete a single visible prefix from the model, not from the speaker.
            wrong = copy.copy(s)
            wrong.sent = s.sent.copy()
            del wrong.sent[next(iter(wrong.sent))]
            wrong.project()
            self.reject('rib', self.compare, wrong)
            self.reject('wire', self.diff, wrong)
            for reader in self.readers.values():
                reader.reverse(wrong)
            self.reverse = False
        s.frames.clear()
        for sock in [self.sink] + ([self.source] if 'a' in s.up else []):
            sock.sendall(wire.msg(4))

    def history(self, seed, large=False):
        rng, s = random.Random(seed), self.state
        s.seed = seed
        pid = 7 if s.add else 0
        key = (f'192.0.{rng.randrange(3, 255)}.0/24', pid)
        routes = [key, (REJECT, pid), (HIDDEN, pid), (f'2001:db8:{rng.randrange(1,65535):x}::/48', pid)]
        if large:
            routes += [(f'10.{i//256}.{i%256}.0/24', pid) for i in range(1100)]
        self.send(routes, rng.randrange(1, 100))
        self.check('large' if large else 'announce')
        if s.add:
            self.send([(key[0], 8)], 100)
            self.check('alternate')
        changed = rng.randrange(101, 200)
        if large and 'mrt' in self.readers:
            self.readers['mrt'].during_change(key, changed)
        else:
            self.send([key], changed)
        self.check('change')
        events = ['reload', 'restart', 'add', 'withdraw'] + (['drain'] if self.role == 'rs' else [])
        rng.shuffle(events)
        for event in events:
            if event == 'withdraw':
                self.send([key])
            elif event == 'restart':
                self.source.close()
                def stale():
                    rows = self.cli('rib')
                    assert rows and all(r.get('stale') for r in rows), rows[:1]
                self.until(stale)
                self.open_source(True)
            elif event == 'drain':
                sp.check_call([*self.command, 'gshut', '--neighbor', self.peers['b']], stdout=sp.DEVNULL)
                s.drained = True
                self.check(event)
                sp.check_call([*self.command, 'gshut', '--neighbor', self.peers['b'], '--clear'], stdout=sp.DEVNULL)
                s.drained, event = False, 'clear'
            elif event == 'reload':
                s.permit = not s.permit
                self.configure()
            elif event == 'add':
                s.configured.add('c')
                self.configure()
                self.check(event)
                s.configured.remove('c')
                self.configure()
                event = 'remove'
            self.check(event)
        if seed % 2:
            self.send([('2001:db8:ffff::/48', pid)], 5)
            while True:
                kind, body = read(self.source)
                if kind == 3:
                    assert body[:2] == b'\x06\x01', body.hex()
                    break
        else:
            self.source.sendall(wire.msg(3, b'\x06\x02'))
            # Closing with unread EORs can reset TCP before Cease arrives,
            # causing graceful retention instead of an explicit teardown.
            self.source.shutdown(socket.SHUT_WR)
            while self.source.recv(65536):
                pass
        self.source.close()
        s.up.remove('a')
        s.sent.clear()
        self.check('limit' if seed % 2 else 'loss')
        if seed % 2:
            sp.check_call([*self.command, 'neighbor', self.peers['a'], 'enable'], stdout=sp.DEVNULL)
        self.open_source()
        self.check('reset')

    def run(self, args):
        with ExitStack() as self.stack:
            for reader in self.readers.values():
                self.stack.callback(reader.close)
            self.settings = ''.join('\n' + r.config() + '\n' for r in self.readers.values())
            self.configure()
            log = self.stack.enter_context((self.root / 'daemon.log').open('w'))
            self.process = self.stack.enter_context(sp.Popen(['rustbgpd', self.path], stdout=log, stderr=sp.STDOUT))
            self.stack.callback(self.process.terminate)
            def ready():
                assert (self.root / 'grpc.sock').exists(), (self.root / 'daemon.log').read_text()[-2000:]
            self.until(ready)
            for reader in self.readers.values():
                reader.start()
            self.sink = self.connect(self.peers['b'], self.asn('b'), FAMILIES)
            for f in FAMILIES:
                self.sink.sendall(wire.eor(f))
            self.open_source()
            for i in range(args.count):
                self.history(args.seed + i, args.large and i == 0 and self.role == 'rs')
            if self.role == 'rr':
                import reflect
                self.configure('\n' + reflect.config())
                reflect.run(self)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--readers', nargs='*', choices=['glass', 'bmp', 'mrt', 'gnmi'], default=['glass', 'bmp', 'mrt', 'gnmi'])
    parser.add_argument('--role', choices=['rs', 'rr'], nargs='+', default=['rs', 'rr'])
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--count', type=int, default=1)
    parser.add_argument('--add-path', action='store_true')
    parser.add_argument('--large', action='store_true')
    parser.add_argument('--slow', action='store_true')
    parser.add_argument('--reverse', action='store_true')
    if not __debug__:
        parser.error('assertions required')
    args = parser.parse_args()
    if args.count < 1 or (args.slow and not (args.large and 'rs' in args.role)):
        parser.error('use a positive count and pair --slow with --large and the route server')
    for role in args.role:
        with tempfile.TemporaryDirectory() as root:
            Lab(root, role, args).run(args)
