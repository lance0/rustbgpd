"""Origin and upstream path validation across RTR changes and BGP reconnects."""

import asyncio as aio
from collections import defaultdict
from ipaddress import ip_network
from itertools import pairwise
from random import Random
from struct import pack, unpack
import time

import bird
import frr
from histories import ASNS, ROUTER, transport6
from known import canonical
import rustpeer
from sessions import SessionRun

DAEMONS = ("rust", "frr", "bird3", "bird2")
PORT = 3323
# RFC 8210 §6: advertise legal timers to everyone. Only rustbgpd has an
# operator ceiling low enough to exercise actual expiry in a short history.
REFRESH, RETRY, EXPIRE = 2, 1, 600
RUST_EXPIRE = 4


def _asn(role, name):
    # At the reflector, a is an external feed, b a client and c a non-client.
    # ASPA applies on ingress from a, never on the reflected iBGP paths.
    return ASNS[name] if role == "rpki-rs" or name == "a" else 65000


def render(daemon, role, addr, peers, *, sessions=False, deny=False) -> str:
    rs = role == "rpki-rs"
    base = "rs" if rs else "rr"
    cache = peers["x"]
    if daemon == "rust":
        config = rustpeer.render(base, addr, {}, sessions=sessions, deny=deny)
        config += f'''
[rpki]
local_revalidation = {str(not sessions).lower()}
[[rpki.cache_servers]]
address = "{cache}:{PORT}"
refresh_interval = {REFRESH}
retry_interval = {RETRY}
expire_interval = {EXPIRE}
max_expire_interval = {RUST_EXPIRE}

[policy.definitions.validate]
default_action = "permit"
[[policy.definitions.validate.statements]]
match_rpki_validation = "invalid"
action = "deny"
[[policy.definitions.validate.statements]]
match_aspa_validation = "invalid"
action = "deny"
'''
        if not rs and not (sessions or deny):
            config += '\n[policy.definitions.lab-export]\ndefault_action = "permit"\n'
        for name, ip in peers.items():
            group = "members" if rs else "nonclients" if name in "acy" else "clients"
            config += f'''
[[neighbors]]
address = "{ip}"
remote_asn = {_asn(role, name)}
peer_group = "{group}"
import_policy_chain = ["validate"]
'''
            if not rs and name == "a":
                config += 'export_policy_chain = ["lab-export"]\n'
        return config

    if daemon == "frr":
        # Start bgpd with -M rpki. Standalone bgpd over IPv4 has no Zebra
        # IPv6 next hop; exercise IPv4 ROV with RTRlib v1 and retained input.
        config = frr.render(base, addr, {}, sessions=sessions, deny=deny)
        config += f'''rpki
 rpki polling_period {REFRESH}
 rpki retry_interval {RETRY}
 rpki expire_interval {EXPIRE}
 rpki cache tcp {cache} {PORT} preference 1
exit
route-map VALIDATE deny 10
 match rpki invalid
exit
route-map VALIDATE permit 20
exit
router bgp 65000
 no bgp ebgp-requires-policy
 bgp disable-ebgp-connected-route-check
'''
        for name, ip in peers.items():
            config += f''' neighbor {ip} remote-as {_asn(role, name)}
 neighbor {ip} passive
 neighbor {ip} update-source {addr}
 neighbor {ip} timers connect 1
 neighbor {ip} advertisement-interval 0
'''
        config += " address-family ipv4 unicast\n"
        for name, ip in peers.items():
            n = f"  neighbor {ip}"
            config += f"{n} activate\n{n} soft-reconfiguration inbound\n{n} route-map VALIDATE in\n"
            if rs:
                config += f"{n} route-server-client\n"
            elif name not in "acy":
                config += f"{n} route-reflector-client\n"
        return config + " exit-address-family\nexit\n"

    major = int(daemon[-1])
    config = bird.render(base, addr, {}, major=major, sessions=sessions, deny=deny)
    settle = (
        "digest settle time 1 ms 1 ms;"
        if major == 3
        else "min settle time 1 ms; max settle time 1 ms;"
    )
    config += f'''roa4 table vrp4 {{ trie on; {settle} }};
roa6 table vrp6 {{ trie on; {settle} }};
aspa table lab_aspa {{ {settle} }};
protocol rpki cache_lab {{
  roa4 {{ table vrp4; }};
  roa6 {{ table vrp6; }};
  aspa {{ table lab_aspa; }};
  remote {cache} port {PORT};
  min version 2;
  retry {RETRY};
  transport tcp;
}}
'''
    for name, ip in peers.items():
        asn = _asn(role, name)
        config += f"protocol bgp peer_{name} from session_base {{\n  neighbor {ip} as {asn};\n"
        if rs:
            config += "  rs client;\n  interpret communities off;\n"
        elif name not in "acy":
            config += f"  rr client;\n  rr cluster id {ROUTER};\n"
        for family in (4, 6):
            if name in "xyz":
                # Observers never originate. BIRD 2 tries to reload a down
                # import channel if its RPKI tables change during a flap.
                config += f"  ipv{family} {{ import none; }};\n"
                continue
            config += f'''  ipv{family} {{
    import table on;
    rpki reload on;
    import filter {{
      if roa_check(vrp{family}) = ROA_INVALID then reject;
'''
            if asn != 65000:
                config += "      if aspa_check_upstream(lab_aspa) = ASPA_INVALID then reject;\n"
            config += "      accept;\n    };\n  };\n"
        config += "}\n"
    return config


def _record(version, row):
    if row[0] == "aspa":
        if version == 1:
            return b""
        _, customer, providers = row
        # 8210bis §5.12: one announcement replaces the whole provider set.
        body = pack(f"!{1 + len(providers)}I", customer, *providers)
        return pack("!BBBxI", version, 11, bool(providers), 8 + len(body)) + body
    _, net, maximum, origin, announce = row
    body = pack("!BBBx", announce, net.prefixlen, maximum) + net.network_address.packed
    return pack("!BBHI", version, net.version, 0, 12 + len(body)) + body + pack("!I", origin)


class Cache:
    """One shared RTR image. Retain one delta: each step waits for all readers."""

    def __init__(self, lab, tasks):
        self.lab, self.tasks = lab, tasks
        self.names = {ip: d for d, ip in lab.settings["addresses"].items()}
        self.ready = {d: aio.Event() for d in lab.sessions}
        self.clients = {}
        self.epoch, self.serial = 1, 1
        self.vrps = set()
        self.aspas = {}
        self.retired = {}
        self.delta = []
        self.server = None

    def image(self):
        for vrp in sorted(self.vrps, key=lambda v: (v[0].version, *v)):
            yield ("vrp", *vrp, True)
        for customer, providers in self.aspas.items():
            yield ("aspa", customer, providers)

    def update(self, row):
        if row[0] == "vrp":
            _, prefix, maximum, origin, announce = row
            key = ip_network(prefix), maximum, origin
            if (key in self.vrps) != announce:
                (self.vrps.add if announce else self.vrps.remove)(key)
                self.delta.append(("vrp", *key, announce))
        else:
            _, customer, providers = row
            self.retired.pop(customer, None)
            if self.aspas.get(customer, []) != providers:
                if providers:
                    self.aspas[customer] = providers
                else:
                    del self.aspas[customer]
                self.delta.append(row)

    def send(self, daemon, writer, data):
        self.lab.raw("rtr-tx", self.lab.sessions[daemon]["x"], data)
        writer.write(data)

    async def serve(self, reader, writer):
        daemon = self.names[writer.get_extra_info("peername")[0]]
        try:
            while True:
                header = await reader.readexactly(8)
                version, kind, epoch, size = unpack("!BBHI", header)
                body = await reader.readexactly(size - 8)
                self.lab.raw("rtr-rx", self.lab.sessions[daemon]["x"], header + body)
                if daemon == "rust" and self.lab.settings["rtr_version"] == 1 and version == 2:
                    # RFC 8210 §§5.11, 7: negotiate down on a new connection.
                    query = header + body
                    self.send(daemon, writer, pack("!BBHII", 1, 10, 4, 16 + size, size) + query + bytes(4))
                    await writer.drain()
                    return
                expected = {"rust": self.lab.settings["rtr_version"], "frr": 1}.get(daemon, 2)
                if version != expected or (kind, size) not in (
                    (1, 12),
                    (2, 8),
                ):
                    raise ValueError(f"{daemon} unexpected RTR PDU: {(header + body).hex()}")
                self.clients[daemon] = writer, version
                if kind == 2:
                    rows = self.image()
                else:
                    serial = int.from_bytes(body, "big")
                    if epoch != self.epoch or serial not in (self.serial - 1, self.serial):
                        self.send(daemon, writer, pack("!BBHI", version, 8, 0, 8))  # Cache Reset
                        continue
                    rows = self.delta if serial != self.serial else ()
                data = pack("!BBHI", version, 3, self.epoch, 8)
                data += b"".join(_record(version, row) for row in rows)
                data += pack(
                    "!BBHIIIII", version, 7, self.epoch, 24, self.serial, REFRESH, RETRY, EXPIRE
                )
                self.send(daemon, writer, data)
                self.ready[daemon].set()
        except (aio.IncompleteReadError, ConnectionError):
            pass  # A reconnect must query again before the next checkpoint.
        finally:
            if daemon in self.clients and self.clients[daemon][0] is writer:
                del self.clients[daemon]
                self.ready[daemon].clear()
            writer.close()

    async def synchronized(self):
        try:
            async with aio.timeout(15):
                for ready in self.ready.values():
                    await ready.wait()
        except TimeoutError as err:
            missing = [d for d, ready in self.ready.items() if not ready.is_set()]
            raise RuntimeError(
                f"no RTR query for {self.epoch}:{self.serial} from {missing}"
            ) from err

    async def start(self):
        self.server = await aio.start_server(
            lambda r, w: self.tasks.create_task(self.serve(r, w)),
            self.lab.settings["peers"]["x"],
            PORT,
        )
        await self.synchronized()

    async def stop(self):
        if self.server:
            self.server.close()
            for writer, _ in self.clients.values():
                writer.close()
            await self.server.wait_closed()
            self.server = None
            self.clients.clear()
            for ready in self.ready.values():
                ready.clear()

    async def publish(self, row):
        if not self.server:
            raise ValueError("restore the cache before publishing a delta")
        self.delta = []
        self.update(row)
        await self.notify()

    async def clear(self):
        self.delta = [("vrp", *vrp, False) for vrp in self.vrps]
        self.delta.extend(("aspa", customer, []) for customer in self.aspas)
        self.vrps.clear()
        self.aspas.clear()
        if self.delta:
            await self.notify()

    async def notify(self):
        self.serial += 1
        for ready in self.ready.values():
            ready.clear()
        for daemon, (writer, version) in self.clients.items():
            self.send(daemon, writer, pack("!BBHII", version, 0, self.epoch, 12, self.serial))
        await self.synchronized()

    async def restart(self, rows):
        await self.stop()
        self.epoch = (self.epoch + 1) & 0xFFFF
        self.serial = 1
        # For diagnosis only: providers absent from the replacement image.
        self.retired, self.aspas = self.aspas, {}
        self.vrps.clear()
        self.delta = []
        for row in rows:
            self.update(row)
        await self.start()


class Lab(SessionRun):
    def configure(self, s):
        s.families = {"v4"} if s.daemon == "frr" else {"v4", "v6"}
        s.asn = _asn(self.role, s.name)

    async def run(self):
        async with aio.TaskGroup() as tasks:
            self.cache = Cache(self, tasks)
            try:
                await self.cache.start()
                if "frr" in self.sessions:
                    # bgpd polls for initial RTRlib synchronization every three seconds.
                    await aio.sleep(3.1)
                await super().run()
            finally:
                await self.cache.stop()

    async def connect_all(self, names, **kwargs):
        if names == "abcxy":
            # Also runs for explicit --events and reductions ending in an outage.
            self.expired = False
            self.frr_import = {}
            cache = self.cache
            if not cache.server:
                await cache.restart([])
            else:
                await cache.clear()
        await super().connect_all(names, **kwargs)

    def change(self, event):
        super().change(event)
        _, source, family, announced, withdrawn, attrs = event
        if family == "v4" and "frr" in self.sessions:
            for key, _ in withdrawn:
                self.frr_import.pop(key, None)
            for key, _ in announced:
                self.frr_import[key] = self.allowed(key, attrs["path"], _asn(self.role, source) != 65000, "frr")

    async def step_event(self, event):
        kind = event[0]
        cache = self.cache
        if kind in ("vrp", "aspa"):
            await cache.publish(event)
        elif kind == "cache-restart":
            await cache.restart(event[1])
            self.expired = False
        elif kind == "cache-down":
            await cache.stop()
            self.lost = time.monotonic()
        elif kind == "cache-expire":
            if not cache.server:
                await aio.sleep(max(0, self.lost + RUST_EXPIRE + 0.25 - time.monotonic()))
                self.expired = True
        elif kind == "cache-up":
            if not cache.server:
                await cache.start()
                self.expired = False
        else:
            return await super().step_event(event)
        await self.sample(event)

    def allowed(self, prefix, path, external, daemon):
        if self.expired and daemon == "rust":
            return True
        route = ip_network(prefix)
        covered = False
        for net, maximum, origin in self.cache.vrps:
            if route.version == net.version and route.subnet_of(net):
                covered = True
                if route.prefixlen <= maximum and origin == path[-1]:
                    break
        else:
            if covered:
                return False
        if external and daemon != "frr" and (daemon != "rust" or self.settings["rtr_version"] == 2):
            # Unknown is permitted. Ignore prepends and reject any attested
            # customer whose provider set excludes the preceding hop.
            for provider, customer in pairwise(path):
                providers = self.cache.aspas.get(customer)
                if provider != customer and providers is not None and provider not in providers:
                    return False
        return True

    def expected(self, ss, name, *, at_import=False):
        paths = defaultdict(list)
        for source, routes in self.routes.items():
            if self.role == "rpki-rr" and source == "c" and name == "y":
                continue
            external = ss[source].asn != 65000
            for (family, key, _), attrs in routes.items():
                if family not in ss[name].families:
                    continue
                if at_import:
                    if not self.frr_import[key]:
                        continue
                elif not self.allowed(key, attrs["path"], external, ss[name].daemon):
                    continue
                if self.role == "rpki-rr" and external:
                    # Direct eBGP ingress is distributed, not reflected.
                    attrs = dict(attrs, lp=100)
                    del attrs["oid"], attrs["cluster"]
                paths[family, key].append(canonical(attrs))
        return paths

    def history(self, seed):
        r = Random(seed)
        sessions = self.settings["sessions"]
        self.scenario = "validation-sessions" if sessions else "validation-tables"
        tag = r.randrange(1, 224)
        customer = 4200000000 + r.randrange(1000000) * 16
        events = []

        def prefix(i):
            return f"2001:db8:{tag:x}:{i:x}::/64" if i % 2 else f"10.{tag}.{i}.0/24"

        def change(i, *, withdraw=False, path=None):
            source = "abc"[i % 3]
            family = "v6" if i % 2 else "v4"
            route = [[prefix(i), 0]]
            if withdraw:
                return ["change", source, family, [], route, {}]
            nh = self.settings["peers"][source]
            attrs = dict(
                nh=transport6(nh) if i % 2 else nh,
                path=path or [ASNS[source], customer + i],
                origin=r.randrange(3),
                comm=[(64496 << 16) + r.randrange(1, 300)],
            )
            if _asn(self.role, source) == 65000:
                attrs["lp"] = r.choice((90, 100, 110))
            return ["change", source, family, route, [], attrs]

        def vrp(i, origin, add=True, *, short=False):
            net = ip_network(prefix(i))
            return ["vrp", str(net.supernet()), net.prefixlen - int(short), origin, add]

        advertised = set()
        covered = set()
        authorized = {}

        def churn():
            i = r.randrange(6, 10)
            first = ASNS["abc"[i % 3]]
            action = r.randrange(5)
            if action == 0:
                choices = [[first], [64499], [64499, first], []]
                choices.remove(authorized.get(i, []))
                authorized[i] = r.choice(choices)
                return ["aspa", customer + i, authorized[i]]
            if action == 1:
                covered.symmetric_difference_update([i])
                return vrp(i, customer + i, i in covered, short=True)
            if i in advertised and action == 2:
                advertised.remove(i)
                return change(i, withdraw=True)
            advertised.add(i)
            path = [first] * r.randint(1, 2) + r.choice(([], [64499])) + [customer + i]
            return change(i, path=path)

        # Distinct owners, with one permanent IPv4 control route (10).
        initial = [0, 1, 2, 3, 4, 5, 10]
        r.shuffle(initial)
        events.extend(change(i) for i in initial)
        a = ASNS["a"]
        # Two overlapping covering VRPs: any matching authorization suffices.
        origin = [
            vrp(0, 64499),
            vrp(0, customer),
            vrp(0, customer, False),
            vrp(0, 64499, False),
        ]
        upstream = [
            ["aspa", customer + 3, [a]],
            ["aspa", customer + 3, [64499]],
            ["aspa", customer + 3, []],
        ]
        while origin or upstream:
            events.append(r.choice([seq for seq in (origin, upstream) if seq]).pop(0))
        events.extend([vrp(1, customer + 1, short=True), ["aspa", customer, [64499]]])
        events.extend(churn() for _ in range(r.randrange(2, 7)))
        events.append(["join", "z"])
        if sessions:
            events.extend([["refresh", "x", "v4"], ["down", "y"]])
        # The same attestation rejects a's path but not b's iBGP path on the RR.
        events.append(change(4, path=[a, customer]))
        events.append(["aspa", customer, [a]])
        events.extend(churn() for _ in range(r.randrange(2, 6)))
        events.append(["cache-restart", [vrp(2, 64499), ["aspa", customer + 3, [64499]]]])
        covered.clear()
        authorized.clear()
        if sessions:
            events.extend([["up", "y"], ["refresh", "y", "v4"]])
        events.extend(churn() for _ in range(r.randrange(2, 6)))
        events.extend(
            [
                vrp(0, customer, short=True),
                ["cache-down"],
                ["cache-expire"],
                change(0),
                change(3),
                ["cache-up"],
                vrp(0, customer, False, short=True),
                ["aspa", customer + 3, []],
                vrp(2, 64499, False),
            ]
        )
        while len(events) < 60:
            events.append(churn())
        assert len(events) == 60
        return events
