"""Fold the two collectors' JSON independently; decode the late Loc-RIB feed directly."""
import json
from datetime import datetime
import socket
import struct
import subprocess as sp
import time
from contextlib import ExitStack
from uuid import uuid4

import wire

PM = 'pmacct/pmbmpd@sha256:4739c866c868ab605c4da7659e8921c5e04fbff4075580ab811e65518da0071b'
GO = 'sbezverk/gobmp@sha256:20e00b3a2d9d1ca2620970490159997817ac5cf19d47412ff36ad580e377e6ee'


class View:
    def __init__(self):
        self.peers, self.stats, self.routes = set(), {}, {}
        self.transitions = {}
        self.receipts = {}

    def peer(self, ip, up):
        if up:
            self.peers.add(ip)
        else:
            self.peers.discard(ip)
        self.routes = {k: v for k, v in self.routes.items() if k[0] != ip}

    def route(self, ip, out, prefix, pid, med):
        key = ip, bool(out), prefix, pid
        if med is None:
            self.routes.pop(key, None)
        else:
            self.routes[key] = med

    def pm(self, row):
        if row['event_type'] == 'log_init':
            return
        kind, ip = row['bmp_msg_type'], row.get('peer_ip')
        if kind == 'init':
            assert row['bmp_init_info_sysname'] == 'outside'
        elif kind in ('peer_up', 'peer_down'):
            self.peer(ip, kind == 'peer_up')
        elif kind == 'route_monitor' and 'ip_prefix' in row:
            out = row.get('is_out', 0)
            assert out == row['is_post'], row
            self.route(ip, out, row['ip_prefix'], row.get('as_path_id', 0),
                       None if row['log_type'] == 'withdraw' else row['med'])
        elif kind == 'stats':
            t, value = row['counter_type'], row['counter_value']
            if t in (18, 19, 20, 21, 22, 23):
                raw = bytes.fromhex(value.replace('-', ''))
                if len(raw) == 11:
                    afi, safi = struct.unpack('!HB', raw[:3])
                    t = t, afi, safi
                value = int.from_bytes(raw[-8:], 'big')
            self.stats[ip, t] = value

    def go(self, row):
        kind, d = row['msg_type'], row['msg_data']
        # Console messages from different producer queues can arrive out of
        # order. A late Peer Down must not erase rows from the next session.
        stamp = datetime.fromisoformat(d['timestamp'])
        if kind == 10:
            ip = d['remote_ip']
            if ip not in self.transitions or stamp > self.transitions[ip]:
                self.transitions[ip] = stamp
                if d['action'] == 'add':
                    self.peers.add(ip)
                else:
                    self.peers.discard(ip)
                for key in list(self.receipts):
                    if key[0] == ip and self.receipts[key] < stamp:
                        self.routes.pop(key, None)
                        del self.receipts[key]
        elif kind == 1:
            self.stats[d['remote_ip']] = d
        elif 'prefix' in d:
            out = d['is_adj_rib_out']
            assert out == d['is_adj_rib_out_post_policy'] and not d['is_adj_rib_in_post_policy'], d
            ip = d['peer_ip']
            key = ip, out, f"{d['prefix']}/{d['prefix_len']}", d.get('path_id', 0)
            if stamp >= self.transitions.get(ip, stamp) and stamp >= self.receipts.get(key, stamp):
                self.receipts[key] = stamp
                self.route(*key, d['base_attrs']['med'] if d['action'] == 'add' else None)

    def consume(self, log, apply):
        while True:
            pos = log.tell()
            line = log.readline()
            if not line.endswith(b'\n'):
                log.seek(pos)
                return
            if line.startswith(b'{'):
                apply(json.loads(line))


class Reader:
    def __init__(self, lab):
        self.lab, self.stack = lab, ExitStack()
        self.pm, self.go = View(), View()
        self.late = self.conn = None
        self.port, self.bounced = lab.port(), False

    def config(self):
        net = 'outside-' + uuid4().hex
        sp.check_output(['docker', 'network', 'create', '--internal', net])
        self.stack.callback(sp.check_output, ['docker', 'network', 'rm', net])
        root = self.lab.root / 'bmp'
        root.mkdir()
        self.pm_path = root / 'events'
        self.pm_path.touch()
        def launch(name, image, *args):
            log = self.stack.enter_context((root / name).open('wb'))
            cid = sp.check_output(['docker', 'run', '-d', '--network', net, '--name', net + name,
                                   '-v', f'{root}:/out', image, *args], text=True).strip()
            self.stack.callback(sp.check_output, ['docker', 'rm', '-f', cid])
            if name == 'go':
                stream = self.stack.enter_context(sp.Popen(['docker', 'logs', '-f', cid], stdout=log))
                self.stack.callback(stream.terminate)
            return sp.check_output(['docker', 'inspect', '-f',
                                    '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', cid], text=True).strip()
        pm = launch('pm', PM, '-l', '5000', '-o', '/out/events')
        go = launch('go', GO, '--source-port=5000', '--dump=console', '--v=1')
        self.go_log = self.stack.enter_context((root / 'go').open('rb'))
        self.pm_log = self.stack.enter_context(self.pm_path.open('rb'))
        return f'''[bmp]
sys_name = "outside"
[[bmp.collectors]]
address = "{pm}:5000"
reconnect_interval = 1
monitor = ["rib_in_pre", "rib_out_post"]
[[bmp.collectors]]
address = "{go}:5000"
reconnect_interval = 1
monitor = ["rib_in_pre", "rib_out_post", "loc_rib"]
[[bmp.collectors]]
address = "127.0.0.1:{self.port}"
reconnect_interval = 1
monitor = ["loc_rib"]
'''

    def start(self):
        # Adj-RIB feeds are live-only. Both collectors must precede the speakers.
        def ready():
            assert self.pm_path.stat().st_size
            self.go.consume(self.go_log, self.go.go)
            assert '0.0.0.0' in self.go.peers
        self.lab.until(ready)

    def reconnect(self):
        if self.late is None:
            self.late = self.stack.enter_context(socket.create_server(('127.0.0.1', self.port)))
            self.late.settimeout(12)
        else:
            assert self.conn is not None
            self.conn.close()
        self.conn = self.stack.enter_context(self.late.accept()[0])
        self.conn.setblocking(False)
        self.buf, self.raw, self.eors = b'', View(), set()

    def capture(self):
        assert self.conn is not None
        try:
            while data := self.conn.recv(65536):
                self.buf += data
            raise EOFError('late collector disconnected')
        except BlockingIOError:
            pass
        while len(self.buf) >= 6:
            version, size, kind = struct.unpack('!BIB', self.buf[:6])
            assert version == 3 and size >= 6
            if len(self.buf) < size:
                break
            m, self.buf = self.buf[:size], self.buf[size:]
            if kind == 4:
                continue
            ip = socket.inet_ntop(socket.AF_INET6, m[16:32]) if m[7] & 128 else socket.inet_ntoa(m[28:32])
            if kind in (2, 3):
                self.raw.peer(ip, kind == 3)
            elif kind == 0:
                assert m[6] == 3, 'non-Loc-RIB route on Loc-RIB-only collector'
                for family, p, pid, attrs in wire.parse_update(m[67:]):
                    if not p:
                        self.eors.add(family)
                    else:
                        self.raw.route(ip, False, p, pid, attrs['med'] if attrs else None)

    def compare(self, name, view, state):
        a, b, loc = self.lab.peers['a'], self.lab.peers['b'], '0.0.0.0'
        peers = {self.lab.peers[n] for n in state.up}
        adj = {(a, False, p, i): m for (p, i), m in state.sent.items()}
        adj.update({(b, True, p, i): m for (p, i), m in state.exported.items()})
        best = {(loc, False, p, 0): m for (p, _), m in state.best.items()}
        expected = best if view is self.raw else adj if view is self.pm else adj | best
        assert view.peers == (peers if view is self.pm else peers | {loc}), (name, view.peers, peers)
        assert view.routes == expected, (name, list(view.routes.items())[:8], list(expected.items())[:8])

    def check(self, state):
        if self.late is None or (state.event == 'reload' and not self.bounced):
            self.bounced = self.late is not None
            self.reconnect()
        def settled():
            self.capture()
            self.pm.consume(self.pm_log, self.pm.pm)
            self.go.consume(self.go_log, self.go.go)
            assert self.eors == {'v4', 'v6', 'vpn', 'vpn6'}, self.eors
            for name, view in [('late', self.raw), ('pmacct', self.pm), ('gobmp', self.go)]:
                self.compare(name, view, state)
        self.lab.until(settled)
        if self.lab.slow and state.event == 'large':
            a, b, loc = self.lab.peers['a'], self.lab.peers['b'], '0.0.0.0'
            deadline = time.monotonic() + 75
            while loc not in self.go.stats or b not in self.go.stats or (a, (22, 2, 1)) not in self.pm.stats:
                assert time.monotonic() < deadline, (self.go.stats, self.pm.stats)
                time.sleep(.2)
                settled()
            if state.add:
                assert all((a, t) not in self.pm.stats for t in (7, 18, 20))
            else:
                assert self.pm.stats[a, 7] == self.pm.stats[a, 18] == len(state.sent)
                assert self.pm.stats[a, 20] == len(state.accepted)
            assert self.go.stats[loc]['local_rib'] == len(state.best)
            assert self.go.stats[b]['post_policy_adj_rib_out'] == len(state.exported)
            for afi in (1, 2):
                for kind, rows in [(19, state.sent), (21, state.accepted), (22, state.rejected)]:
                    value = self.pm.stats.get((a, (kind, afi, 1)))
                    assert value == (None if state.add and kind != 22 else sum((':' in p) == (afi == 2) for p, _ in rows))

    def reverse(self, wrong):
        for name, view in [('late', self.raw), ('pmacct', self.pm), ('gobmp', self.go)]:
            self.lab.reject(name, self.compare, name, view, wrong)

    def close(self):
        self.stack.close()
