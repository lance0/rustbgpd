"""Probe the upstream's selected route and both pinned paths independently."""

import errno
import select
import socket
import struct
import time
from pathlib import Path

# The same clock is visible inside and outside the network namespaces.
SAMPLE = struct.Struct('!QBB')  # send time, IP version, router (0 = normal lookup)
TARGET = {4: '198.51.100.1', 6: '2001:db8:100::1'}
PATHS = (0, 10, 11)


def probe():
    sockets = {}
    for v in TARGET:
        for path in PATHS:
            family, protocol = ((socket.AF_INET, socket.IPPROTO_ICMP) if v == 4 else
                                (socket.AF_INET6, socket.IPPROTO_ICMPV6))
            s = socket.socket(family, socket.SOCK_RAW, protocol)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, path)
            sockets[v, path] = s
    with (open('/work/sent', 'wb', buffering=0) as tx,
          open('/work/replies', 'wb', buffering=0) as rx):
        deadline = time.monotonic()
        while True:
            for (v, path), s in sockets.items():
                stamp = SAMPLE.pack(time.monotonic_ns(), v, path)
                packet = struct.pack('!BBHHH', 8 if v == 4 else 128, 0, 0, 7100, path) + stamp
                if v == 4:  # Linux fills the ICMPv6 checksum.
                    total = sum(struct.unpack('!9H', packet))
                    while total >> 16:
                        total = (total & 65535) + (total >> 16)
                    packet = packet[:2] + struct.pack('!H', total ^ 65535) + packet[4:]
                tx.write(stamp)
                try:
                    s.sendto(packet, (TARGET[v], 0))
                except OSError as error:
                    if error.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                        raise
            deadline = max(time.monotonic(), deadline + 0.05)
            # Each raw socket sees all replies of its family. Read one copy.
            while (left := deadline - time.monotonic()) > 0:
                for s in select.select(list(sockets.values()), [], [], left)[0]:
                    packet, addr = s.recvfrom(2048)
                    v = 4 if s.family == socket.AF_INET else 6
                    if s is not sockets[v, 0] or addr[0] != TARGET[v]:
                        continue
                    if v == 4:
                        packet = packet[(packet[0] & 15) * 4:]
                    if len(packet) == 8 + SAMPLE.size and packet[0] == (0 if v == 4 else 129):
                        rx.write(packet[8:])


def offsets(out):
    return {name: (out / name).stat().st_size for name in ('sent', 'replies')}


def measure(out: Path, start, end, cursors):
    def window(name):
        with (out / name).open('rb') as f:
            f.seek(cursors[name])
            return {row for row in SAMPLE.iter_unpack(f.read()) if start <= row[0] < end}

    time.sleep(.1)  # Allow replies to the last send.
    sent = window('sent')
    lost = sent - window('replies')
    result = {}
    for v in TARGET:
        for path in PATHS:
            stamps = sorted(t for t, ip, r in sent if (ip, r) == (v, path))
            gaps = [b - a for a, b in zip([start, *stamps], [*stamps, end], strict=True)]
            if not stamps or max(gaps) > 250_000_000:
                raise RuntimeError(f'probe gap: IPv{v} path {path}: {max(gaps)} ns')
            missing = [t for t in stamps if (t, v, path) in lost]
            result[f'v{v}-{path or "best"}'] = {
                'sent': len(stamps), 'lost': len(missing),
                'first_loss_ns': min(missing, default=0), 'last_loss_ns': max(missing, default=0),
            }
    return result


if __name__ == '__main__':
    probe()
