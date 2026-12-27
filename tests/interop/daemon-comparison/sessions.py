"""Act as BGP peers across reconnects. Check each daemon against the same inputs."""

import asyncio as aio
from collections import defaultdict
import time
from typing import cast

import wire
from histories import ROUTER
from lifecycle import LLGR_STALE, NO_LLGR, SCENARIOS, TAG, session_history
from known import canonical, session_difference
from speaker import Run, main


async def control(action):
    async with aio.timeout(150):
        reader, writer = await aio.open_unix_connection("control")
        try:
            writer.write(action.encode() + b"\n")
            if await reader.readline() != b"ok\n":
                raise RuntimeError(f"daemon control failed: {action}")
        finally:
            writer.close()
            await writer.wait_closed()


class SessionRun(Run):
    difference = session_difference

    async def connect(self, s, *, restarting=False, preserve=True, replay=True):
        if not self.settings.get("sessions", True):
            await s.connect(replay=replay)
            self.record(open=[s.daemon, s.name, False, False, s.caps], at=time.monotonic())
            return
        # y returns without GR; x requests enhanced refresh, y plain.
        gr = s.name != "y" or self.scenario != "return"
        llgr = self.scenario == "llgr"
        if "rtc" in s.families and s.name in "xyz":
            s.sent["rtc", "*", 0] = dict(path=[], nh=s.local, lp=100, origin=0)
        await s.connect(
            replay=replay,
            restart=3 if gr else 0,
            restarting=gr and restarting,
            forwarding=s.families if gr and preserve else (),
            llgr=6 if llgr else 0,
            enhanced=s.name == "x",
        )
        self.record(open=[s.daemon, s.name, gr, s.enhanced, s.caps], at=time.monotonic())

    async def connect_all(self, names, **kwargs):
        await aio.gather(*(self.connect(s, **kwargs) for s in self.select(names)))

    def change(self, event):
        _, peer, family, ann, withdraw, attrs = event
        for s in self.select(peer):
            s.change(family, ann, withdraw, attrs)
        # Decode the input once for canonical label, RD and EVPN identities.
        add = self.role == "add"
        raw = wire.update(family, ann, withdraw, attrs, add)
        for f, key, pid, values in wire.parse_update(raw[19:], add):
            route = (f, key, pid)
            if peer == "a":
                self.stale.pop(route, None)
            if add:
                if values is not None and self.deny and TAG in values.get("comm", ()):
                    old = self.routes[peer].get(route)
                    if old and TAG not in old.get("comm", ()):
                        self.replaced[peer, *route] = canonical(old)
                else:
                    self.replaced.pop((peer, *route), None)
            if values is None:
                self.routes[peer].pop(route, None)
            else:
                if self.role not in ("rs", "pcb", "rpki-rs"):
                    values = dict(values, oid=self.settings["peers"][peer], cluster=[ROUTER])
                self.routes[peer][route] = values

    def stale_paths(self, ss):
        if ss["a"].caps["restart"] is None:
            return
        for (f, k, _), attrs in self.stale.items():
            # a advertised all its families. A helper-only receiver can
            # advertise an empty GR family list of its own (RFC 4724 §3).
            if f not in ss["a"].families:
                continue
            if self.long_stale:
                if f not in ss["a"].caps["llgr"] or NO_LLGR in attrs.get("comm", ()):
                    continue
                attrs = dict(attrs, comm=sorted([*attrs.get("comm", ()), LLGR_STALE]))
            yield f, k, canonical(attrs)

    def expected(self, ss, name):
        # Every generated destination has a single source, including two
        # independent Add-Path paths. No dependency on best-path tie-breaks.
        paths = defaultdict(list)
        for source, routes in self.routes.items():
            if name == "y" and source == "c" and self.role in ("rr", "add"):
                continue
            for (f, k, _), attrs in routes.items():
                if f not in ss[name].families:
                    continue
                comm = attrs.get("comm", ())
                if self.deny and TAG in comm:
                    continue
                paths[f, k].append(canonical(attrs))
        if self.phase != "no-f":
            for f, k, path in self.stale_paths(ss):
                paths[f, k].append(path)
        if "rtc" in ss[name].families:
            # Each observer has another connected default subscriber.
            # RFC 4684 §3.2 permits a local default or a reflected default
            # with the reflector's own ID and next hop.
            attrs = dict(path=[], nh=ss[name].remote, lp=100, origin=0)
            paths["rtc", "*"].append(canonical(attrs))
        for values in paths.values():
            values.sort()
        return paths

    def compare(self):
        diffs = {}
        for d, ss in self.sessions.items():
            for name in "xyz":
                s = ss[name]
                if not s.pump or name == self.paused:
                    continue
                expected = self.expected(ss, name)
                actual = s.snapshot()
                for f, k in expected.keys() | actual.keys():
                    a, b = expected.get((f, k), []), actual.get((f, k), [])
                    if (
                        f == "rtc"
                        and k == "*"
                        and b
                        == [
                            canonical(
                                dict(
                                    path=[],
                                    nh=s.remote,
                                    lp=100,
                                    origin=0,
                                    oid=ROUTER,
                                    cluster=[ROUTER],
                                )
                            )
                        ]
                    ):
                        continue
                    if a != b:
                        diffs[d, name, f, k] = (a, b)
        return diffs

    async def sample(self, event, minimum: float = 0, *, refresh=None):
        await self.settle(minimum)
        diffs = self.compare()
        if diffs != self.current:
            await self.settle(0.6)
            diffs = self.compare()
        violations = []
        if refresh:
            for s, family, before in refresh:
                missing = before - s.seen
                marks = [kind for f, kind in s.markers if f == family]
                if missing:
                    violations.append([s.daemon, s.name, family, "replay", sorted(missing)])
                # Overlapping requests carry no request IDs. A second BoRR
                # restarts the stale set; require completion and stable routes.
                if s.enhanced and (
                    not marks or marks[0] != 1 or marks[-1] != 2 or family in s.brackets
                ):
                    violations.append([s.daemon, s.name, family, "markers", marks])
        self.record(
            event=event,
            at=time.monotonic(),
            violations=violations,
            markers={s.daemon: s.markers for s, _, _ in refresh} if refresh else {},
            **self.update(diffs, event),
        )

    async def recover(self, subset, scenario):
        self.phase = scenario
        for s in self.select("a"):
            s.sent.clear()
        await self.connect_all("a", restarting=True, preserve=scenario != "no-f", replay=False)
        # The helper may send its own initial table before the restarting
        # speaker. Use a short selection deferral bound (RFC 4724 section 4.1).
        await self.settle(0.2)
        for i, event in enumerate(self.replay):
            if subset == "all" or subset == "some" and i % 2 == 0:
                self.change(event)
        if scenario not in ("late", "one", "no-f"):
            for s in self.select("a"):
                for f in sorted(s.families):
                    s.send(wire.eor(f))
            self.stale.clear()

    async def restart(self, missing, order):
        # A clean daemon restart may send Cease. Do not count the previous
        # connection's table as evidence that the new process replayed it.
        old = {s: s.table.copy() for s in self.select("xyz") if s.caps["restart"] is not None}
        await control("restart")
        await aio.gather(*(s.close(restarted=True) for s in self.select("abcxyz")))
        for s, table in old.items():
            if not s.notified:
                s.retained = table
        self.routes[missing].clear()
        await self.connect_all("xyz")
        for source in order:
            await self.connect_all(source)
        # A missing configured source holds the planned-restart EOR for
        # up to 30 seconds. Wait for actual markers, not UPDATE silence.
        deadline = time.monotonic() + 33
        while (
            any(s.caps["restart"] is not None and s.eors != s.families for s in self.select("xyz"))
            and time.monotonic() < deadline
        ):
            await self.settle(0.25)
        self.record(
            returned=order,
            missing=missing,
            eors={d: {p: sorted(ss[p].eors) for p in "xyz"} for d, ss in self.sessions.items()},
            violations=[
                [s.daemon, s.name, f, "missing-eor", []]
                for s in self.select("xyz")
                if s.caps["restart"] is not None
                for f in sorted(s.families - s.eors)
            ],
        )

    async def step_event(self, event):
        kind, peer, *args = event
        minimum = 0.0 if kind == "change" else 0.3
        refresh = []
        if kind == "change":
            self.change(event)
        elif kind in ("join", "up"):
            await self.connect_all(peer, restarting=kind == "up")
        elif kind == "down":
            if peer == "a":
                self.phase = "gr"
                self.stale = self.routes[peer]
                self.routes[peer] = {}
                source = self.sessions["rust"][peer]
                self.replay = [
                    ["change", peer, f, [[key, pid]], [], dict(attrs, med=300)]
                    for (f, key, pid), attrs in source.sent.items()
                ]
                self.lost = time.monotonic()
            await aio.gather(*(s.close() for s in self.select(peer)))
        elif kind == "expire":
            elapsed = {"gr": 3, "llgr": 9}[args[0]]
            await aio.sleep(max(0, self.lost + elapsed + 0.5 - time.monotonic()))
            self.long_stale = self.scenario == "llgr" and args[0] == "gr"
            if not self.long_stale:
                self.stale.clear()
        elif kind == "recover":
            await self.recover(*args)
        elif kind == "eor":
            f = args[0]
            for s in self.select(peer):
                if f in s.families:
                    s.send(wire.eor(f))
            self.stale = {key: v for key, v in self.stale.items() if key[0] != f}
        elif kind in ("refresh", "overlap"):
            # A shared FRR update subgroup schedules its replay at 500 ms.
            minimum = 0.65 if "frr" in self.sessions else 0.3
            f = args[0]
            for s in self.select(peer):
                if f not in s.families:
                    continue
                s.seen.clear()
                s.markers.clear()
                refresh.append((s, f, {k for k in s.table if k[0] == f}))
                s.send(wire.refresh(f))
            if kind == "overlap":
                self.change(args[1])
                for s, _, _ in refresh:
                    s.send(wire.refresh(f))
        elif kind == "pause":
            self.paused = peer
            for s in self.select(peer):
                cast(aio.Transport, s.writer.transport).pause_reading()
            start = time.monotonic()
            for change in args[0]:
                self.change(change)
                await self.sample(["while-paused", peer, change])
            await aio.sleep(max(0, start + 2 - time.monotonic()))
            for s in self.select(peer):
                cast(aio.Transport, s.writer.transport).resume_reading()
            self.paused = None
        elif kind == "policy":
            self.deny = peer
            await control("deny" if peer else "permit")
            # SIGHUP acknowledges delivery, not installation. Allow for a
            # delayed read of the replacement configuration on a busy disk.
            minimum = 3.0
        elif kind == "restart":
            await self.restart(peer, args[0])
        else:
            raise ValueError(kind)
        await self.sample(event, minimum, refresh=refresh)

    def history(self, seed):
        return session_history(self.role, seed, self.settings["peers"])

    async def run(self):
        only = self.settings["only"]
        indexes = set(map(int, only.split(","))) if only else None
        for seed in self.settings["seeds"]:
            self.seed, self.step = seed, 0
            self.forget()
            self.routes = {p: {} for p in "abc"}
            self.stale = {}
            self.long_stale = self.deny = False
            self.phase = self.paused = None
            self.scenario = SCENARIOS[seed % len(SCENARIOS)]
            events = self.history(seed)
            if len(events) != 60:
                raise ValueError(f"{self.role}: generated {len(events)} events instead of 60")
            events = self.settings["events"] or events
            self.record(begin=events, scenario=self.scenario)
            await self.connect_all("abcxy")
            await self.settle(0.5)
            for self.step, event in enumerate(events, 1):
                if indexes is None or self.step in indexes:
                    await self.step_event(event)
            counts = {
                d: {n: len(s.table) for n, s in ss.items()} for d, ss in self.sessions.items()
            }
            for s in self.select("abcxyz"):
                if s.pump:
                    s.send(wire.msg(3, b"\x06\x02"))
                s.sent.clear()
            await aio.gather(*(s.close() for s in self.select("abcxyz")))
            self.record(end=True, counts=counts)
            print(seed, "completed", len(self.current), "active differences", flush=True)
            if seed != self.settings["seeds"][-1]:
                await aio.sleep(1.1)


if __name__ == "__main__":
    main(SessionRun)
