"""Two dual-homed clients. The receiving client installs the reflected next hop."""

import fcntl
import json
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from lab import Router, attrs, check, eventually, ip, reflect, wire

PREFIX, HOST, PORT = '203.0.113.0/24', '203.0.113.1', 47890


def echo():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x8916, struct.pack('16sH2x4s16x', b'lo:1', socket.AF_INET,
                                          socket.inet_aton(HOST)))
        s.bind((HOST, PORT))
        while True:
            data, peer = s.recvfrom(64)
            s.sendto(data + bytes([int(sys.argv[1])]), peer)


def route(gateway, add):
    # rtnetlink: main table, static unicast, RTA_DST and RTA_GATEWAY.
    msg = struct.pack('=8BI', 2, 24, 0, 0, 254, 4, 0, 1, 0)
    for kind, addr in ((1, PREFIX.split('/')[0]), (5, gateway)):
        msg += struct.pack('=HH4s', 8, kind, socket.inet_aton(addr))
    flags = 5 | (0x500 if add else 0)  # CREATE | REPLACE
    head = struct.pack('=IHHII', 16 + len(msg), 24 if add else 25, flags, 1, 0)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as s:
        s.send(head + msg)
        err = struct.unpack_from('=i', s.recv(4096), 16)[0]
        if err:
            raise OSError(-err, 'route change')


def run(rng):
    source, receiver = rng.sample(range(11, 40), 2)
    peers = {source: 'v4', receiver: 'v4'}
    opts = {n: 'graceful_restart = true\ngr_restart_time = 15' for n in peers}
    primary, backup = attrs(nh=ip(42), lp=200), attrs(nh=ip(43))

    def connect(r, a, returning=False):
        tx = r.peer(source, restart=15)
        tx.put('v4', PREFIX, a)
        tx.send(wire.eor('v4'))
        if returning:
            # The first peer finishing replay must not clear Restart State
            # in the OPEN to the other peer in the restart roster.
            check('first restart OPEN', wire.parse_open(tx.open, True)[-1]['restarting'], True, False)

            def source_finished():
                row = json.loads(r.cli('-j', 'neighbor', ip(source)))
                return any(gate['family'] == 'ipv4_unicast' and gate['waiter_state'] == 'satisfied'
                           for gate in row.get('selection_deferral', []))

            eventually(source_finished)
        rx = r.peer(receiver, restart=15)
        if returning:
            check('restart OPEN after EOR', wire.parse_open(rx.open, True)[-1]['restarting'],
                  True, False)
        rx.send(wire.eor('v4'))
        rx.expect([('v4', PREFIX, reflect(a, source, r))])
        return rx

    first, twin = (Router(i, peers, opts, cluster=ip(1)) for i in (1, 2))
    active, standby = connect(first, primary), connect(twin, backup)

    def install(peer):
        route(peer.table['v4', PREFIX, 0]['nh'], True)

    def probes(stop):
        replies = []
        while not stop.wait(.01):
            # New port per probe so a late reply cannot poison the next sample.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((ip(receiver), 0))
                s.settimeout(.2)
                data = struct.pack('!I', len(replies))
                s.sendto(data, (HOST, PORT))
                try:
                    msg, addr = s.recvfrom(64)
                    assert addr == (HOST, PORT) and msg[:-1] == data
                    replies.append(msg[-1])
                except TimeoutError:
                    replies.append(None)
        return replies

    install(active)
    with ThreadPoolExecutor(1) as pool:
        for planned in (True, False):
            stop = threading.Event()
            worker = pool.submit(probes, stop)
            try:
                time.sleep(.1)
                if planned:
                    first.cli('prepare-restart')
                first.stop()
                try:
                    kind, body = active.frame()
                    assert kind == 3 and body[:2] == bytes([6, 2]) and not planned, (kind, body)
                except EOFError:
                    assert planned
                standby.expect([('v4', PREFIX, reflect(backup, source, twin))], timeout=0)
                # Plain GR keeps the old path. Administrative Cease removes it.
                if planned:
                    first.start()
                    active = connect(first, primary, True)
                else:
                    install(standby)
                time.sleep(.2)
            finally:
                stop.set()
            replies = worker.result()
            lost = replies.count(None)
            print('prepared' if planned else 'drain', 'sent', len(replies), 'lost', lost)
            assert replies and not lost
            check('GR retention' if planned else 'twin takeover', set(replies),
                  {42} if planned else {42, 43}, {42, 43} if planned else {42})
    route(ip(43), False)


if __name__ == '__main__':
    echo()
