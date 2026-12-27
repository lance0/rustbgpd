"""Run inside the speaker container, with one TCP connection per collector peer."""
import asyncio as aio
import fcntl
from importlib import import_module
from ipaddress import ip_address
import json
import os
import socket
import struct
import sys

from archive import DAEMON_AS, HEADER, RECEIVERS, address, attributes, frame
from differences import changes

wire = import_module('wire')


def aliases(ips):
    for i, ip in enumerate(ips):
        family = socket.AF_INET6 if ':' in ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            packed = ip_address(ip).packed
            if family == socket.AF_INET6:
                request = struct.pack('16sII', packed, 64, socket.if_nametoindex('eth0'))
            else:
                request = struct.pack('16sH2x4s16x', f'eth0:{i}'.encode(), family, packed)
            fcntl.ioctl(sock, 0x8916, request)
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)


async def read(reader, ip):
    head = await reader.readexactly(19)
    length, kind = struct.unpack('!HB', head[16:])
    body = await reader.readexactly(length - 19)
    if kind == 3:
        raise RuntimeError(f'{ip}: NOTIFICATION {body.hex()}')
    return kind, body


async def connect(ip, asn):
    v6 = ':' in ip
    n = int(ip_address(ip)) & 255
    family = 'v6' if v6 else 'v4'
    async with aio.timeout(30):
        while True:
            try:
                reader, writer = await aio.open_connection(address(2, v6), 179, local_addr=(ip, 0))
                break
            except OSError:
                await aio.sleep(.2)
        writer.write(wire.open_msg(asn, address(n, False), [family], n == 4))
        kind, body = await read(reader, ip)
        remote, _, families, *_, caps = wire.parse_open(body, details=True)
        if kind != 1 or remote != DAEMON_AS or family not in families:
            raise ValueError((ip, remote, families))
        if n == 4 and not caps['add_path'].get(family, 0) & 2:
            raise ValueError(f'{ip}: no Add-Path send')
        writer.write(wire.msg(4))
        if await read(reader, ip) != (4, b''):
            raise ValueError(f'{ip}: expected KEEPALIVE')
    return ip, n, reader, writer


def marker(ip, asn, step):
    # These /24s and /48s do not occur in either pinned feed. Each source
    # has its own destination so even a best-only receiver must see it.
    hop = ip_address(ip).packed
    attrs = b'\x40\x01\x01\0\x40\x02\x06\x02\x01' + asn.to_bytes(4)
    attrs += b'\xc0\x08\x04' + struct.pack('!HH', DAEMON_AS, step)
    if len(hop) == 4:
        prefix = b'\x18\xc6\x12' + hop[-1:]
        attrs += b'\x40\x03\x04' + hop
    else:
        prefix = b'\x30\x20\x01\x0d\xb8' + hop[-2:]
        attrs += b'\x80\x0e\0'
    return prefix, frame(attrs, prefix, hop, table=True)


async def run(out):
    with open('/data/sources') as stream:
        peers = json.load(stream)
    peers.update({ip: DAEMON_AS for pair in RECEIVERS.values() for ip in pair})
    aliases(peers)
    loop = aio.get_running_loop()
    sessions = await aio.gather(*(connect(*item) for item in peers.items()))
    writers = {n: writer for _, n, _, writer in sessions if n >= 10}
    step = received = sent = 0
    pending = set()
    last = loop.time()

    async def receive(ip, n, reader):
        nonlocal last, received
        while True:
            kind, body = await read(reader, ip)
            if kind == 2:
                if n >= 10:
                    # A denied replacement may still elicit a withdrawal.
                    end = 2 + int.from_bytes(body[:2])
                    tail = end + 2 + int.from_bytes(body[end:end + 2])
                    if tail < len(body) or any(code == 14 for code, _, _ in
                                               attributes(body[end + 2:tail])):
                        raise ValueError(f'unexpected announcement to {ip}: {body.hex()}')
                    continue
                last = loop.time()
                channel = n + 10 * (':' in ip)
                if b'\x18\xc6\x12' in body or b'\x30\x20\x01\x0d\xb8' in body:
                    rows = list(changes(body, channel))
                    marks = [(n, key) for key, _, _ in rows if (n, key) in pending]
                    if marks:
                        tag = struct.pack('!HH', DAEMON_AS, step)
                        if len(marks) != len(rows) or any(
                            not attrs or not any(code == 8 and tag in value
                                                 for code, value, _ in attributes(attrs))
                            for _, _, attrs in rows
                        ):
                            raise ValueError('mixed or stale checkpoint markers')
                        pending.difference_update(marks)
                        continue
                received += 1
                out.write(HEADER.pack(step, channel, len(body)) + body)

    async def keepalive():
        while True:
            await aio.sleep(15)
            for _, _, _, writer in sessions:
                writer.write(wire.msg(4))

    async def quiet():
        nonlocal last
        for ip, n, _, writer in sessions:
            if n >= 10:
                key, msg = marker(ip, peers[ip], step)
                pending.update(((3, key), (4, key)))
                writer.write(msg)
        async with aio.timeout(180):
            for writer in writers.values():
                await writer.drain()
            while pending:
                await aio.sleep(.1)
        last = loop.time()
        while loop.time() - last < float(sys.argv[1]):
            await aio.sleep(.1)
        print(step, sent, received, flush=True)
        out.write(HEADER.pack(step, 0, 0))
        out.flush()

    async with aio.TaskGroup() as tasks:
        pumps = [tasks.create_task(receive(ip, n, r)) for ip, n, r, _ in sessions]
        pumps.append(tasks.create_task(keepalive()))
        with open('/data/feed', 'rb') as feed:
            while header := feed.read(HEADER.size):
                new, peer, size = HEADER.unpack(header)
                if new != step:
                    await quiet()
                    step = new
                writer = writers[peer]
                writer.write(feed.read(size))
                sent += 1
                if sent % 256 == 0:
                    await aio.sleep(0)
                    for w in writers.values():
                        if w.transport.get_write_buffer_size() > 65536:
                            await w.drain()
        await quiet()
        for pump in pumps:
            pump.cancel()
    if not received:
        raise RuntimeError('no receiver UPDATEs')


with open('/data/received', 'wb') as output:
    aio.run(run(output))
