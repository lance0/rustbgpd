"""MD5 replacement, TCP-AO rollover and single-hop BFD (Linux UAPI)."""

import json
import socket
import struct
import subprocess
import threading

from lab import Router, attrs, check, eventually, ip, reflect, resources, wire


def md5(key):
    sock = socket.socket()
    opt = struct.pack('=H2x4s120x2xH4x80s', socket.AF_INET, socket.inet_aton(ip(1)), len(key), key.encode())
    sock.setsockopt(socket.IPPROTO_TCP, 14, opt)  # TCP_MD5SIG
    return sock


def install(sock, key, send, receive, select=False):
    # tcp_ao_add: reverse the router's IDs, set Current and RNext only at boot.
    opt = struct.pack('=H2x4s120x64siIH6B80s', socket.AF_INET, socket.inet_aton(ip(1)),
                      b'hmac(sha256)', 0, 3 if select else 0, 0, 32, receive, send, 0, 0,
                      len(key), key.encode())
    sock.setsockopt(socket.IPPROTO_TCP, 38, opt)


def ring(*keys):
    return 'tcp_ao = [' + ', '.join(
        f'{{key="{key}",send_id={sid},recv_id={rid},algorithm="hmac(sha256)",{flag}}}'
        for (key, sid, rid), flag in keys) + ']'


class Bfd(threading.Thread):
    def __init__(self, n, rng):
        super().__init__(daemon=True)
        self.disc, self.state, self.admin = rng.randrange(1, 1 << 32), 1, False
        self.rx, self.tx = (resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                            for _ in range(2))
        self.rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.rx.bind((ip(n), 3784))
        self.rx.settimeout(.05)
        self.tx.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
        self.tx.bind((ip(n), 50000 + n))
        self.stop = threading.Event()
        self.start()
        resources.callback(self.close)

    def run(self):
        remote = 0
        while not self.stop.wait(.04):
            try:
                packet = self.rx.recv(512)
                remote = int.from_bytes(packet[4:8], 'big')
                state = packet[1] >> 6
                self.state = 1 if state == 0 else 2 if state == 1 else 3
            except TimeoutError:
                pass
            self.tx.sendto(struct.pack('!BBBBIIIII', 0x20, (0 if self.admin else self.state) << 6,
                                       3, 24, self.disc, remote, 100000, 100000, 0), (ip(1), 3784))

    def close(self):
        self.stop.set()
        self.join()


def run(rng):
    old, new, a, b = (f'lab-{rng.getrandbits(64):016x}' for _ in range(4))
    first, second = (a, 1, 11), (b, 2, 12)
    preferred = 'preferred=true'
    initial = ring((first, preferred))
    staged = ring((first, preferred), (second, 'preferred=false'))
    selected = ring((first, 'deprecated=true'), (second, preferred))
    profile = '[[bfd_profiles]]\nname="fast"\nmin_tx_interval=100\nmin_rx_interval=100\nmultiplier=3\n'
    r = Router(1, {n: 'v4' for n in (11, 12, 13, 15, 16)}, {
        11: f'md5_password = "{old}"', 13: initial, 15: 'bfd = {profile="fast"}',
        16: 'bfd = {profile="fast",strict=true}'}, extra=profile)
    rx, key = r.peer(12), '192.0.2.0/24'

    def replace(before, after):
        r.path.write_text(r.path.read_text().replace(before, after))
        r.reload()

    def advertise(tx, sender, med, rule):
        a = attrs(nh=ip(sender), med=med)
        tx.put('v4', key, a)
        rx.expect([('v4', key, reflect(a, sender, r))], rule=rule, mutant=[])

    tx = r.peer(11, sock=md5(old))
    advertise(tx, 11, 1, 'MD5')
    replace(old, new)
    rx.expect([])
    tx = r.peer(11, sock=md5(new))
    advertise(tx, 11, 2, 'MD5 replacement')
    tx.put('v4', key, None)
    rx.expect([])
    sock = socket.socket()
    install(sock, *first, select=True)
    tx = r.peer(13, sock=sock)
    advertise(tx, 13, 3, 'AO')
    install(sock, *second)
    replace(initial, staged)
    advertise(tx, 13, 4, 'AO append')
    try:
        replace(staged, selected)
    except subprocess.CalledProcessError as exc:
        assert 'awaiting_peer' in exc.output, exc.output
    else:
        raise AssertionError('selection committed before peer adoption')
    sock.setsockopt(socket.IPPROTO_TCP, 40, struct.pack('=IHBB40x', 3, 0, 12, 2))  # TCP_AO_INFO
    advertise(tx, 13, 5, 'AO adoption')
    r.reload()
    replace(selected, ring((second, preferred)))
    advertise(tx, 13, 6, 'AO retirement')
    tx.put('v4', key, None)
    rx.expect([])

    loose = r.peer(15)
    advertise(loose, 15, 7, 'non-strict before Up')
    with socket.create_connection((ip(1), 179), 2, (ip(16), 0)) as probe:
        try:
            probe.sendall(wire.open_msg(65000, ip(16), ['v4'], False))
            assert probe.recv(19)[18:] != b'\x01', 'strict peer accepted before Up'
        except ConnectionResetError:
            pass
    def status(n):
        return json.loads(r.cli('-j', 'bfd', 'show', ip(n)))[0]

    left, right = Bfd(15, rng), Bfd(16, rng)
    eventually(lambda: status(15)['state'] == status(16)['state'] == 'up')
    strict = r.peer(16)
    strict.expect([('v4', key, reflect(attrs(nh=ip(15), med=7), 15, r))])
    loose.expect([])
    left.close()
    check('BFD Down', loose.frame(), (3, b'\x06\x0a'), (3, b'\x06\x00'))
    rx.expect([])
    strict.expect([])
    right.admin = True
    eventually(lambda: status(16)['remote_administrative_down'])
    advertise(strict, 16, 8, 'AdminDown')
    right.admin, right.state = False, 1
    eventually(lambda: status(16)['state'] == 'up')
    right.close()
    check('strict BFD Down', strict.frame(), (3, b'\x06\x0a'), (3, b'\x06\x00'))
    rx.expect([])
