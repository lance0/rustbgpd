"""Run inside the speaker container. Keep a separate Adj-RIB-In per observer."""

import asyncio as aio
from collections import defaultdict
import fcntl
import gzip
import io
import json
import os
import socket
import struct
import time

import wire
from histories import ASNS, ROUTER, history, transport6
from known import KNOWN, canonical, duplicate_replays, table_difference


def aliases(peers, *, ipv6=transport6):
    # Independent TCP endpoints share only this container's private link.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for i, ip in enumerate(peers.values()):
            request = struct.pack(
                "16sH2x4s16x", f"eth0:{i}".encode(), socket.AF_INET, socket.inet_aton(ip)
            )
            fcntl.ioctl(sock, 0x8916, request)  # SIOCSIFADDR
    if ipv6:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            for ip in peers.values():
                addr = socket.inet_pton(socket.AF_INET6, ipv6(ip))
                request = struct.pack("16sII", addr, 64, socket.if_nametoindex("eth0"))
                fcntl.ioctl(sock, 0x8916, request)
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)


class Session:
    def __init__(self, run, daemon, name):
        self.run, self.daemon, self.name = run, daemon, name
        self.local = run.settings["peers"][name]
        self.remote = run.settings["addresses"][daemon]
        self.asn = ASNS[name] if run.role == "rs" else 65000
        self.add = run.role == "add"
        self.families = {"v4", "v6"} if run.role != "vpn" else {"vpn", "rtc", "evpn"}
        if daemon == "frr":
            self.families.discard("rtc")
        self.table = {}
        self.pump = None
        self.sent = {}
        self.retained = {}
        self.role_code = None
        run.configure(self)

    def send(self, frame):
        self.writer.write(frame)
        self.run.raw("tx", self, frame)

    async def read(self):
        head = await self.reader.readexactly(19)
        size, kind = struct.unpack("!HB", head[16:])
        if head[:16] != b"\xff" * 16 or not 19 <= size <= 4096:
            raise ValueError(f"invalid {self.daemon} header {head.hex()}")
        body = await self.reader.readexactly(size - 19)
        self.run.raw("rx", self, head + body)
        if kind == 3:
            self.notified = True
            raise RuntimeError(f"{self.daemon}:{self.name} NOTIFICATION {body.hex()}")
        return kind, body

    async def connect(self, *, replay=True, **options):
        self.caps = {}
        self.notified = False
        self.eors = set()
        self.seen = set()
        self.brackets = {}
        self.markers = []
        self.enhanced = options.get("enhanced", False)
        deadline = time.monotonic() + 20
        while True:
            try:
                async with aio.timeout(4):
                    self.reader, self.writer = await aio.open_connection(
                        self.remote,
                        179,
                        local_addr=(
                            transport6(self.local) if ":" in self.remote else self.local,
                            0,
                        ),
                    )
                    self.send(
                        wire.open_msg(
                            self.asn, self.local, sorted(self.families), self.add,
                            role=self.role_code, **options
                        )
                    )
                    kind, body = await self.read()
                    if kind != 1:
                        raise ValueError("expected OPEN")
                    remote, rid, families, add, refresh, self.caps = wire.parse_open(
                        body, details=True
                    )
                    self.enhanced = options.get("enhanced", False) and self.caps["enhanced"]
                    if (
                        remote != 65000
                        or rid != ROUTER
                        or not self.families <= families
                        or (self.add and not self.families <= add)
                        or not refresh
                    ):
                        raise ValueError(
                            (self.daemon, self.name, remote, rid, families, add, refresh)
                        )
                    self.send(wire.msg(4))
                    if await self.read() != (4, b""):
                        raise ValueError("expected KEEPALIVE")
                    break
            except (OSError, aio.IncompleteReadError) as err:
                if hasattr(self, "writer"):
                    self.writer.close()
                if time.monotonic() > deadline:
                    raise RuntimeError(f"{self.daemon}:{self.name} did not open") from err
                await aio.sleep(0.25)
        # A new OPEN with F=0 discards that family's old routes immediately.
        # Retained rows have a separate lifetime from enhanced refresh.
        self.pending_eor = {k for k in self.retained if self.caps["gr"].get(k[0])}
        for k in self.pending_eor:
            self.table[k] = self.retained[k]
        self.retained.clear()
        self.pump = aio.create_task(self.receive())
        self.keep = aio.create_task(self.keepalive())
        if replay:
            for f in sorted(self.families, key=lambda family: family != "rtc"):
                self.replay(f)

    async def keepalive(self):
        # Restarting the full set can take longer than a keepalive interval.
        # Once this peer has closed, stop writing even if others still run.
        while not self.pump.done():
            done, _ = await aio.wait((self.pump,), timeout=20)
            if not done:
                self.send(wire.msg(4))

    def replay(self, f, *, eor=True):
        for (family, key, pid), attrs in self.sent.items():
            if family == f:
                self.send(wire.update(f, [(key, pid)], [], attrs, self.add))
        if eor:
            self.send(wire.eor(f))

    async def receive(self):
        while True:
            kind, body = await self.read()
            if kind == 4 and not body:
                continue
            if kind == 5:
                afi, subtype, safi = struct.unpack("!HBB", body)
                f = next(f for f in self.families if wire.FAMILIES[f] == (afi, safi))
                if subtype == 0:
                    if self.enhanced:
                        self.send(wire.refresh(f, 1))
                    self.replay(f, eor=False)
                    if self.enhanced:
                        self.send(wire.refresh(f, 2))
                elif self.enhanced:
                    self.run.last_rx = time.monotonic()
                    if subtype == 1 and (self.caps["restart"] is None or f in self.eors):
                        self.brackets[f] = {k for k in self.table if k[0] == f}
                    elif subtype == 2:
                        for k in self.brackets.pop(f, ()):
                            self.table.pop(k, None)
                    self.markers.append((f, subtype))
                continue
            if kind != 2:
                raise ValueError((self.daemon, self.name, kind, body.hex()))
            self.run.last_rx = time.monotonic()
            for f, key, pid, attrs in wire.parse_update(body, self.add):
                if f not in self.families:
                    raise ValueError(f"unnegotiated family {f}")
                if not key:
                    self.eors.add(f)
                    for old in [k for k in self.pending_eor if k[0] == f]:
                        self.table.pop(old, None)
                        self.pending_eor.remove(old)
                    continue
                k = (f, key, pid)
                self.pending_eor.discard(k)
                if f in self.brackets:
                    self.brackets[f].discard(k)
                if attrs is None:
                    self.table.pop(k, None)
                else:
                    self.table[k] = canonical(attrs)
                    self.seen.add(k)

    def change(self, f, ann, withdraw, attrs):
        if f not in self.families:
            return
        for key, pid in withdraw:
            self.sent.pop((f, key, pid), None)
        for key, pid in ann:
            self.sent[f, key, pid] = attrs
        self.send(wire.update(f, ann, withdraw, attrs, self.add))

    async def close(self, *, restarted=False):
        if not self.pump:
            return
        self.pump.cancel()
        self.keep.cancel()
        await aio.gather(self.pump, self.keep, return_exceptions=True)
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except (BrokenPipeError, ConnectionResetError):
            if not restarted:
                raise
        self.table.clear()
        self.pump = None

    def snapshot(self):
        # Path identifiers are scoped to the sending session, not portable
        # between implementations. Preserve multiplicity after applying them.
        paths = defaultdict(list)
        for (f, key, _), attrs in self.table.items():
            paths[f, key].append(attrs)
        for values in paths.values():
            values.sort()
        return paths


class Run:
    def __init__(self, settings, rawlog, log):
        self.settings, self.frames, self.log = settings, rawlog, log
        self.rawlog = io.StringIO()
        self.different = False
        self.role = settings["role"]
        self.sessions = {
            d: {p: Session(self, d, p) for p in settings["peers"]} for d in settings["addresses"]
        }
        self.last_rx = 0
        self.seed = self.step = 0
        self.forget()

    def forget(self):
        self.current = {}
        self.explained = {}  # the event at which each known difference appeared
        self.previous_y = {}
        self.replaced = {}

    def configure(self, s):
        """Specialized histories can change the local OPEN before connecting."""

    def raw(self, direction, s, frame):
        self.rawlog.write(
            f"{time.monotonic():.6f} {self.seed} {self.step} {direction} {s.daemon} {s.name} {frame.hex()}\n"
        )

    difference = table_difference

    def update(self, diffs, event):
        """Report changed differences and known ones whose condition has ended."""
        new = {
            k: [*k, *v]
            for k, v in sorted(diffs.items())
            if self.current.get(k) != v
            or k in self.explained
            and self.difference(self.explained[k], [*k, *v]) not in KNOWN
        }
        gone = sorted(self.current.keys() - diffs.keys())
        self.explained = {k: e for k, e in self.explained.items() if k in diffs and k not in new}
        for k, row in new.items():
            if self.difference(event, row) in KNOWN:
                self.explained[k] = event
        self.current = diffs
        return dict(new=list(new.values()), gone=gone, active=len(diffs))

    def record(self, **fields):
        if fields.get("new"):
            fields["known"] = {
                i: f"{label}: {KNOWN[label]}"
                for i, row in enumerate(fields["new"])
                if (label := self.difference(fields["event"], row)) in KNOWN
            }
            if fields.get("violations"):
                fields["known_violations"] = duplicate_replays(fields)
        print(canonical(dict(seed=self.seed, step=self.step, **fields)), file=self.log, flush=True)
        if fields.get("new") or fields.get("violations"):
            self.different = True
        if fields.get("end"):
            if self.different:
                self.frames.write(self.rawlog.getvalue())
            self.rawlog.seek(0)
            self.rawlog.truncate()
            self.different = False

    def select(self, names):
        return [ss[name] for ss in self.sessions.values() for name in names]

    async def settle(self, minimum=0.0):
        quiet = self.settings["quiet"]
        start = time.monotonic()
        while True:
            now = time.monotonic()
            for ss in self.sessions.values():
                for s in ss.values():
                    if s.pump and s.pump.done():
                        raise RuntimeError(
                            f"closed session {s.daemon}:{s.name} at {self.seed}:{self.step}"
                        ) from s.pump.exception()
            wait = max(start + max(minimum, quiet), self.last_rx + quiet) - now
            if wait <= 0:
                return
            if now - start > 15:
                raise RuntimeError("no quiet interval")
            await aio.sleep(wait)

    def compare(self):
        mismatches = {}
        for name in "xyz":
            local = self.sessions["rust"][name]
            if not local.pump:
                continue
            ours = local.snapshot()
            for d, ss in self.sessions.items():
                if d == "rust":
                    continue
                s = ss[name]
                theirs = s.snapshot()
                for f, k in ours.keys() | theirs.keys():
                    if f not in s.families:
                        continue
                    a, b = ours.get((f, k), []), theirs.get((f, k), [])
                    if a != b:
                        mismatches[d, name, f, k] = (a, b)
        return mismatches

    async def step_event(self, event):
        kind, peer, *args = event
        if self.role == "rr" and "go" in self.sessions:
            # The last advertisement counts for as long as GoBGP keeps the route.
            sent, held = (self.sessions[d]["y"].table for d in ("rust", "go"))
            kept = {k: v for k, v in self.previous_y.items() if k in held}
            self.previous_y = kept | sent
        sessions = self.select(peer)
        if kind == "change":
            for s in sessions:
                s.change(*args)
        elif kind in ("join", "up"):
            await aio.gather(*(s.connect() for s in sessions))
        elif kind == "down":
            await aio.gather(*(s.close() for s in sessions))
        elif kind == "refresh":
            for s in sessions:
                s.send(wire.refresh(args[0]))
        else:
            raise ValueError(kind)
        await self.settle(0.3 if kind != "change" else 0)
        diffs = self.compare()
        changed = diffs != self.current
        if changed:
            # Keep a separate convergence interval before declaring a difference.
            await self.settle(0.6)
            diffs = self.compare()
        self.record(event=event, **self.update(diffs, event))

    async def reset(self):
        # A previous history may have exposed a missing withdrawal. Start
        # fresh TCP sessions, rather than assuming a mass withdraw cleared it.
        await aio.gather(*(s.close() for s in self.select("abcxyz")))
        for s in self.select("abcxyz"):
            s.sent.clear()
        self.forget()
        await aio.sleep(1.1)
        await aio.gather(*(s.connect() for s in self.select("abcxy")))
        await self.settle(0.4)
        stale = [(s.daemon, s.name, k) for s in self.select("xy") for k in s.table if k[0] != "rtc"]
        if stale:
            raise RuntimeError(f"nonempty table between histories: {stale[:10]}")

    async def run(self):
        await aio.gather(*(s.connect() for s in self.select("abcxy")))
        await self.settle(0.5)
        only = self.settings["only"]
        indexes = set(map(int, only.split(","))) if only else None
        for seed in self.settings["seeds"]:
            self.seed = seed
            events = self.settings["events"] or history(
                self.role, self.seed, self.settings["peers"]
            )
            self.step = 0
            self.record(begin=events)
            for self.step, event in enumerate(events, 1):
                if indexes is None or self.step in indexes:
                    await self.step_event(event)
            self.record(
                end=True,
                counts={
                    d: {n: len(s.table) for n, s in ss.items()} for d, ss in self.sessions.items()
                },
            )
            print(self.seed, "completed", len(self.current), "active differences", flush=True)
            if self.seed != self.settings["seeds"][-1]:
                await self.reset()
        for s in self.select("abcxyz"):
            if s.pump:
                s.send(wire.msg(3, b"\x06\x02"))
        await aio.gather(*(s.close() for s in self.select("abcxyz")))


def main(run_class):
    with (
        open("run.json") as config,
        gzip.open("frames.gz", "wt", compresslevel=1) as frames,
        open("tables.jsonl", "w") as log,
    ):
        settings = json.load(config)
        aliases(settings["peers"])
        run = run_class(settings, frames, log)
        try:
            aio.run(run.run())
        except Exception:
            # Keep the partial history for a protocol or setup failure.
            frames.write(run.rawlog.getvalue())
            raise


if __name__ == "__main__":
    main(Run)
