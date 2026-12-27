"""Relay raw BGP streams from the driver through separate member addresses."""

import asyncio as aio
import fcntl
import os
import socket
import struct

from cases import server


def aliases(numbers):
    for n in numbers:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            addr = socket.inet_aton(server(4, n))
            req = struct.pack("16sH2x4s16x", f"eth0:{n}".encode(), socket.AF_INET, addr)
            fcntl.ioctl(sock, 0x8916, req)  # SIOCSIFADDR
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            addr = socket.inet_pton(socket.AF_INET6, server(6, n))
            req = struct.pack("16sII", addr, 64, socket.if_nametoindex("eth0"))
            fcntl.ioctl(sock, 0x8916, req)


async def copy(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()


async def relay(reader, writer):
    ip, port, destination = (await reader.readline()).decode().split()
    v = 6 if ':' in ip else 4
    try:
        remote, tx = await aio.open_connection(server(v, int(destination)), int(port), local_addr=(ip, 0))
        try:
            tasks = [aio.create_task(copy(reader, tx)), aio.create_task(copy(remote, writer))]
            _, pending = await aio.wait(tasks, return_when=aio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await aio.gather(*tasks, return_exceptions=True)
        finally:
            tx.close()
    except ConnectionError:
        pass  # Listener not up yet; propagate EOF to the dialing peer.
    finally:
        writer.close()


async def main():
    aliases(range(11, 26))
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    listener = await aio.start_server(relay, server(4, 2), 9000)
    await listener.serve_forever()


if __name__ == '__main__':
    aio.run(main())
