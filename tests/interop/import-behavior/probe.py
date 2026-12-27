"""Two BGP speakers in one network namespace. One JSON exchange per checkpoint."""

import asyncio as aio
import json
import socket
import struct
import sys

import wire
from cases import transport6
from speaker import aliases


class Peer:
    def __init__(self, local, remote, asn, password):
        self.local, self.remote, self.asn = local, remote, asn
        self.password = password
        self.routes = {}
        self.caps: dict = {}
        self.state = "down"
        self.reason = None
        self.writer = None
        self.keepalives = 0

    async def read(self):
        header = await self.reader.readexactly(19)
        length = int.from_bytes(header[16:18], "big")
        return wire.parse_msg(header + await self.reader.readexactly(length - 19))

    async def connect(self):
        ipv6 = ":" in self.remote
        sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET)
        try:
            sock.setblocking(False)
            sock.bind((transport6(self.local) if ipv6 else self.local, 0))
            if not ipv6:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
            if self.password:
                key = self.password.encode()
                sig = struct.pack(
                    "H2x4s120x2xH4x80s",
                    socket.AF_INET,
                    socket.inet_aton(self.remote),
                    len(key),
                    key,
                )
                sock.setsockopt(socket.IPPROTO_TCP, 14, sig)  # Linux TCP_MD5SIG
            await aio.get_running_loop().sock_connect(sock, (self.remote, 179))
            self.reader, self.writer = await aio.open_connection(sock=sock)
        except BaseException:
            sock.close()
            raise
        self.writer.write(
            wire.open_msg(
                self.asn,
                self.local,
                ["v4", "v6"],
                True,
                restart=120,
                llgr=600,
                enhanced=True,
                hold=600,
            )
        )
        kind, body = await self.read()
        if kind == 3:
            raise ConnectionRefusedError(body.hex())
        if kind != 1:
            raise ValueError("expected OPEN")
        asn, rid, families, _, refresh, extra = wire.parse_open(body, details=True)
        # Only send EOR for the intersection with our OPEN, not every
        # family the other side offers (for example RTC on a GoBGP peer).
        families &= {"v4", "v6"}
        self.caps = dict(asn=asn, rid=rid, families=sorted(families), refresh=refresh, **extra)
        self.writer.write(wire.msg(4))
        kind, body = await self.read()
        if kind == 3:
            raise ConnectionRefusedError(body.hex())
        if kind != 4:
            raise ValueError("expected KEEPALIVE")
        self.state = "up"
        self.reason = None
        for family in families:
            self.writer.write(wire.eor(family))

    async def start(self, timeout):
        try:
            async with aio.timeout(timeout):
                while True:
                    try:
                        await self.connect()
                        return
                    except (OSError, aio.IncompleteReadError) as exc:
                        if self.writer:
                            self.writer.close()
                        self.reason = str(exc)
                        await aio.sleep(0.1)
        except TimeoutError:
            if self.writer:
                self.writer.close()

    def announce(self, first):
        if self.state != "up" or "v4" not in self.caps["families"]:
            return
        add = bool(self.caps["add_path"].get("v4", 0) & 1)
        assert self.writer is not None
        attrs: dict = dict(origin=0, nh=self.local, path=[64496], med=31, comm=[64512 << 16 | 700])
        if self.asn == 65000:
            attrs["lp"] = 120
        else:
            attrs["path"].insert(0, self.asn)
        for i in range(first, first + 2):
            self.writer.write(wire.update("v4", [(f"10.1.{i}.0/24", int(add))], [], attrs, add))

    async def receive(self):
        while self.state == "up":
            try:
                kind, body = await self.read()
            except (OSError, aio.IncompleteReadError):
                self.state = "closed"
                return
            if kind == 3:
                self.state = "notification:" + body[:2].hex()
                return
            if kind == 4:
                self.keepalives += 1
                continue
            if kind != 2:
                continue
            add = bool(self.caps["add_path"].get("v4", 0) & 2)
            for family, prefix, pid, attrs in wire.parse_update(body, add):
                if not prefix:
                    continue
                key = family, prefix, pid
                if attrs is None:
                    self.routes.pop(key, None)
                else:
                    if attrs.get("nh") == self.remote:
                        attrs = attrs | {"nh": "self"}
                    self.routes[key] = attrs

    def snapshot(self):
        routes = sorted([(p, attrs) for (_, p, _), attrs in self.routes.items()], key=json.dumps)
        return dict(
            state=self.state,
            caps=self.caps,
            routes=routes,
            keepalives=self.keepalives,
            reason=self.reason,
        )


async def run(case):
    peers = {
        side: {
            name: Peer(local, remote, asn, case["password"] if name == "a" else None)
            for (name, local), asn in zip(case["peers"].items(), case["asns"], strict=True)
        }
        for side, remote in case["addresses"].items()
    }
    sessions = [p for pair in peers.values() for p in pair.values()]
    await aio.gather(*(p.start(case["timeout"]) for p in sessions))
    tasks = [aio.create_task(p.receive()) for p in sessions]
    try:
        for first in (1, 3):
            for pair in peers.values():
                pair["a"].announce(first)
            await aio.sleep(case["settle"])
            for task in tasks:
                if task.done():
                    task.result()
            print(
                json.dumps(
                    {
                        side: {name: p.snapshot() for name, p in pair.items()}
                        for side, pair in peers.items()
                    }
                ),
                flush=True,
            )
            if not sys.stdin.readline():
                raise EOFError("missing checkpoint acknowledgment")
    finally:
        for task in tasks:
            task.cancel()
        for p in sessions:
            if p.writer:
                p.writer.close()
        await aio.gather(*tasks, return_exceptions=True)


if __name__ == "__main__":
    aliases(json.loads(sys.argv[1]), ipv6=transport6 if sys.argv[2] == "frr" else None)
    for line in sys.stdin:
        aio.run(run(json.loads(line)))
