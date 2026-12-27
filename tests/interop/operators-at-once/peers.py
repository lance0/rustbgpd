"""Check the receiver tables, not just the sender's desired advertisements."""

import re
import socket
import subprocess
import time

from receiver import Receiver, wire

PATH = '198.51.100.0/24'
FLOW = b'\x01\x18\xcb\x00\x71'  # destination 203.0.113.0/24
FAMILIES = ('v4', 3)


class Peer(Receiver):
    def begin(self, port):
        # Hold the session at OpenConfirm while another client deletes it.
        self.sock = socket.create_connection(('127.0.0.1', port), 4, (self.address, 0))
        self.sock.sendall(wire.open_msg(64512, self.address, FAMILIES, False, restart=30, enhanced=True))
        assert self.read()[0] == 1 and self.read()[0] == 4

    def update(self, body):
        data = wire._Reader(body)
        withdrawn, fields = data.block(2), data.block(2)
        if not withdrawn and not data and fields:
            # Only FlowSpec uses MP_REACH here. The existing receiver keeps
            # raw community bytes and sweeps stale rules at End-of-RIB.
            super().update(body)
            return
        for family, prefix, _, attrs in wire.parse_update(body):
            assert family == 'v4'
            if not prefix:
                self.eor.add(family)
            elif attrs is None:
                self.table.pop((family, prefix), None)
            else:
                self.table[family, prefix] = attrs['nh'], attrs.get('comm', [])

    def closed(self, subcode):
        notices = []
        deadline = time.monotonic() + 5
        try:
            while time.monotonic() < deadline:
                kind, body = self.read()
                if kind == 3:
                    notices.append(body[:2])
                else:
                    assert kind in (2, 4), (kind, body)
            raise TimeoutError(self.address)
        except EOFError:
            self.close()
        expected = [] if subcode is None else [bytes([6, subcode])]
        assert notices == expected, (self.address, notices, expected)


class Peers:
    def __init__(self, lab, bird, half):
        self.lab, self.bird, self.half = lab, bird, half
        self.log = (lab.root / 'peers.log').open('a')
        self.raw = {n: Peer(f'127.0.0.{n}', FAMILIES, self.log)
                    for n in range(11, 15) if not (n == 13 and bird)}
        self.router = None

    def start(self):
        if self.bird:
            self.start_bird()
        for n, peer in self.raw.items():
            if self.half and n == 14:
                peer.begin(self.lab.port)
            else:
                peer.connect(self.lab.port)

    def start_bird(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.13', 0))
            port = sock.getsockname()[1]
        root = self.lab.root
        config = root / 'bird.conf'
        config.write_text(f'''log stderr all;
router id 192.0.2.13;
protocol device {{ }}
protocol bgp dut {{
  local 127.0.0.13 port {port} as 64512;
  neighbor 127.0.0.1 port {self.lab.port} as 64512;
  strict bind on;
  multihop;
  connect retry time 1;
  connect delay time 1;
  graceful restart off;
  ipv4 {{ import all; export none; }};
}}
''')
        self.control = root / 'bird.ctl'
        with (root / 'bird.log').open('w') as log:
            self.router = subprocess.Popen(['bird', '-d', '-c', config, '-s', self.control, '-P', root / 'bird.pid'],
                                           stdout=log, stderr=log)

    def check(self, state):
        if not state.live.present:
            self.raw[14].closed(3)  # Cease / Peer De-configured
        if state.disabled and self.raw[13].sock:
            self.raw[13].closed(2)  # Cease / Administrative Shutdown
        deadline = time.monotonic() + 5
        while True:
            differences = {}
            for n, peer in self.raw.items():
                if not peer.sock:
                    continue
                peer.drain()
                expected = {}
                if n != 11 or not state.live.deny:
                    drain = n == 12 and state.drained
                    if state.path:
                        expected['v4', PATH] = ('192.0.2.1', [0xffff0000] if drain else [])
                    if state.flow:
                        expected[3, FLOW] = (b'\xff\xff\0\0' if drain else b'', bytes.fromhex('8006000000000000'), b'')
                if peer.table != expected or peer.eor != set(FAMILIES):
                    differences[n] = peer.table, expected, peer.eor
            if self.bird:
                routes = subprocess.check_output(['birdc', '-s', self.control, 'show', 'route', 'table', 'master4'],
                                                 text=True, timeout=2)
                if re.findall(r'^(\S+/\d+)\s', routes, re.M) != ([PATH] if state.path else []):
                    differences[13] = routes
            if not differences:
                return
            if time.monotonic() >= deadline:
                raise AssertionError(differences)
            time.sleep(.01)

    def stopped(self, planned):
        for peer in self.raw.values():
            peer.closed(None if planned else 2)

    def close(self):
        for peer in self.raw.values():
            peer.close()
        self.log.close()
        if self.router and self.router.poll() is None:
            self.router.terminate()
            try:
                self.router.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.router.kill()
                self.router.wait(timeout=3)
                raise
