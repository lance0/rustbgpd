"""Recording router at the bridge gateway. A BGP connection per speaker."""

import importlib.util
import json
import select
import socket
import struct
import threading
import time
from ipaddress import ip_address
from pathlib import Path

from flow_neighbors import CONTROLLERS, wait_for

# older-neighbors already imported another module called wire.
spec = importlib.util.spec_from_file_location('comparison', Path(__file__).resolve().parents[1] /
                                             'daemon-comparison' / 'wire.py')
assert spec and spec.loader
wire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wire)
wire.FAMILIES.update(fs4=(1, 133), fs6=(2, 133))
wire._NAMES.update({pair: f for f, pair in wire.FAMILIES.items()})
FAMILIES = ('v4', 'v6', 'fs4', 'fs6')
GATEWAY = '10.231.142.1'


def updates(body):
    packet = wire._Reader(body)
    withdrawn = packet.block(2)
    attrs, mp = wire._read_attrs(wire._Reader(packet.block(2)))
    if not any(f.startswith('fs') for f, _ in mp.values()):
        for family, net, _, path in wire.parse_update(body):
            if path is not None:
                assert 0xffff029a in path['comm'], path
            yield family, net, 666 if path is not None else None
        return
    assert not withdrawn and not packet and len(mp) == 1
    (code, (family, data)), = mp.items()
    width = 4 if family == 'fs4' else 16
    value = None
    if code == 14:
        assert not data.block() and data.num() == 0
        action, = attrs['ext']
        kind, value = struct.unpack('!If', bytes.fromhex(action))
        assert kind == 0x80060000 and not attrs.get('unknown'), attrs
    elif not data:
        yield family, '', None  # End-of-RIB
    while data:
        rule = wire._Reader(data.block())
        assert rule.num() == 1 and rule.num() == width * 8
        if width == 16:
            assert rule.num() == 0
        net = f'{ip_address(rule.take(width))}/{width * 8}'
        assert not rule, 'extra match component'
        yield family, net, value


class Recorder:
    def __init__(self, out):
        self.log = (out / 'wire.jsonl').open('w')
        self.lock = threading.Lock()
        self.table, self.sessions = {}, {}
        self.threads = [threading.Thread(target=self.run, args=(s, ip)) for s, ip in CONTROLLERS.items()]
        self.gr = True
        self.restarting = set()
        self.paused = self.done = False
        self.maximum = self.trips = 0
        self.error = None

    def __enter__(self):
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *exc):
        self.done = True
        for t in self.threads:
            t.join(6)
            assert not t.is_alive()
        self.log.close()
        if self.error:
            raise self.error

    def snapshot(self):
        with self.lock:
            if self.error:
                raise self.error
            return self.table.copy()

    def slow(self, active):
        self.paused = active

    def limit(self, maximum):
        self.maximum = maximum

    def restart(self, gr, prepare=False):
        with self.lock:
            self.gr = gr
            if gr and not prepare:
                self.restarting.update(CONTROLLERS)
            old = self.sessions.copy()
            for sock in old.values():
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # Concurrent daemon restart.
        def up():
            with self.lock:
                return all(s in self.sessions and self.sessions[s] is not old.get(s) for s in CONTROLLERS)
        wait_for(up, 35, label='recording router restart')

    def run(self, slot, address):
        try:
            while not self.done:
                try:
                    with socket.create_connection((address, 179), 3, (GATEWAY, 0)) as sock:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                        self.session(slot, sock, self.gr)
                except (ConnectionError, EOFError):
                    pass  # Speaker not started yet, restart, or deliberate disconnect.
                finally:
                    with self.lock:
                        self.sessions.pop(slot, None)
                        for key in [k for k in self.table if k[0] == slot]:
                            del self.table[key]
                time.sleep(.1)
        except Exception as exc:
            self.error = exc

    def session(self, slot, sock, gr):
        def record(direction, frame):
            with self.lock:
                print(json.dumps([time.monotonic_ns(), slot, direction, frame.hex()]), file=self.log)

        def receive():
            head = wire.exact(sock, 19)
            frame = head + wire.exact(sock, int.from_bytes(head[16:18], 'big') - 19)
            record('rx', frame)
            return wire.parse_msg(frame)

        def send(frame):
            sock.sendall(frame)
            record('tx', frame)

        send(wire.open_msg(64512, GATEWAY, FAMILIES, False, restart=10 if gr else 0,
                           restarting=slot in self.restarting))
        kind, body = receive()
        if kind == 3:
            return
        assert kind == 1
        asn, _, offered, _, _, caps = wire.parse_open(body, details=True)
        assert asn == 64512 and offered.issuperset(FAMILIES)
        if gr:
            assert set(caps['gr']).issuperset(FAMILIES), caps
        send(wire.msg(4))
        assert receive()[0] == 4
        for family in FAMILIES:
            send(wire.eor(family))
        with self.lock:
            self.sessions[slot] = sock
            self.restarting.discard(slot)
        while not self.done:
            if self.paused:
                time.sleep(.005)
                continue
            if not select.select([sock], [], [], .1)[0]:
                continue
            kind, body = receive()
            if kind == 3:
                return
            if kind == 4:
                send(wire.msg(4))
                continue
            assert kind == 2
            with self.lock:
                for family, net, value in updates(body):
                    if net:
                        key = slot, 'fs' if family.startswith('fs') else 'bh', net
                        if value is None:
                            self.table.pop(key, None)
                        else:
                            self.table[key] = value
                limit = self.maximum
                if not limit or sum(s == slot and k == 'fs' for s, k, _ in self.table) <= limit:
                    continue
            send(wire.msg(3, bytes([6, 1])))  # Cease / maximum prefixes reached
            self.trips += 1
            while self.maximum and not self.done:
                time.sleep(.01)
            return
