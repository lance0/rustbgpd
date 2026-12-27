"""RFC 9107: a feeds BGP-LS, b and c offer exits, x and y have distinct
vantages. Late joiner z sees the ordinary reflector best throughout.
"""

from ipaddress import IPv4Address
from math import inf
from random import Random
from struct import pack, unpack

from histories import ROUTER
from known import canonical
from sessions import SessionRun

# FRR 10.7.1 can receive BGP-LS but has no per-client SPF vantage.
DAEMONS = ("rust",)
NODES = {"x": "192.0.2.1", "y": "192.0.2.2", "b": "192.0.2.3", "c": "192.0.2.4"}


def render(daemon, role, addr, peers, *, sessions=False, deny=False):
    if daemon not in DAEMONS:
        raise ValueError(daemon)
    sections = [
        f'''[global]
asn = 65000
router_id = "{ROUTER}"
cluster_id = "{ROUTER}"
listen_addresses = ["{addr}"]
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd"

[global.telemetry]
log_format = "text"'''
    ]
    for name, ip in peers.items():
        neighbor = f'''[[neighbors]]
address = "{ip}"
remote_asn = 65000
hold_time = 90
route_reflector_client = true'''
        if name == "a":
            neighbor += '\nfamilies = ["linkstate"]\ndisable_ipv4_unicast = true'
        else:
            neighbor += '\nfamilies = ["ipv4_unicast"]'
        if name in "xy":
            neighbor += f'\norr_vantage = "{NODES[name]}"'
        if sessions:
            neighbor += """
graceful_restart = true
gr_restart_time = 3
gr_peer_restart_time_max = 3
gr_stale_routes_time = 4"""
        else:
            neighbor += "\ngraceful_restart = false"
        sections.append(neighbor)
    return "\n\n".join(sections) + "\n"


def _tlv(kind, value):
    return pack("!HH", kind, len(value)) + value


def _link(local, remote):
    # RFC 9552 §§5.2.1–2: OSPFv2, area zero. Each router's interface
    # address also identifies its vantage or BGP next hop.
    def node(ip):
        return _tlv(512, pack("!I", 65000)) + _tlv(514, bytes(4)) + _tlv(515, ip)

    src = IPv4Address(NODES[local]).packed
    dst = IPv4Address(NODES[remote]).packed
    body = pack("!BQ", 3, 0) + _tlv(256, node(src)) + _tlv(257, node(dst))
    return _tlv(2, body + _tlv(259, src) + _tlv(260, dst)).hex()


PAIRS = ("xb", "xc", "yb", "yc", "xy")
LINKS = {edge: _link(*edge) for pair in PAIRS for edge in (pair, pair[::-1])}


def _costs(vantage, routes):
    # Reconstruct the directed edges from the actual inputs, including
    # partial replay and --only reductions, not the generator's plan.
    edges = []
    for (src, dst), key in LINKS.items():
        attrs = routes.get(("ls", key, 0))
        if attrs is None:
            continue
        ((_, code, value),) = attrs["unknown"]
        kind, size, cost = unpack("!HHH", bytes.fromhex(value))
        if (code, kind, size) != (29, 1095, 2):
            raise ValueError("expected a BGP-LS OSPF metric")
        edges.append((src, dst, cost))
    # At most three hops on four nodes. An absent vantage leaves both
    # exits at unknown cost, so the ordinary BGP tie-breaks decide.
    distance = {vantage: 0}
    for _ in range(len(NODES) - 1):
        for src, dst, cost in edges:
            candidate = distance.get(src, inf) + cost
            if candidate < distance.get(dst, inf):
                distance[dst] = candidate
    return {NODES[node]: cost for node, cost in distance.items()}


class Lab(SessionRun):
    def configure(self, s):
        s.asn = 65000
        s.families = {"ls"} if s.name == "a" else {"v4"}

    def expected(self, ss, name):
        graph = self.routes["a"]
        # GR keeps the previous topology until replay, EOR or expiry.
        # No LLGR is configured for the topology feed.
        if self.stale and not self.long_stale and ss["a"].caps["restart"] is not None:
            graph = self.stale | graph
        costs = _costs(name, graph) if name != "z" else {}

        def rank(path):
            # Equal AS paths, origins and session types; both sources are
            # iBGP clients with router IDs equal to their session addresses.
            return (
                -path["lp"],
                path.get("med", 0),
                costs.get(path["nh"], inf),
                IPv4Address(path["oid"]),
            )

        best = {}
        for peer in "bc":
            for (family, key, _), path in self.routes[peer].items():
                old = best.get((family, key))
                if old is None or rank(path) < rank(old):
                    best[family, key] = path
        return {key: [canonical(path)] for key, path in best.items()}

    def history(self, seed):
        r = Random(seed)
        tag = r.randrange(1, 225)
        feed = self.settings["peers"]["a"]

        def link(pair, cost):
            rows = [[LINKS[edge], 0] for edge in (pair, pair[::-1])]
            if cost is None:
                return ["change", "a", "ls", [], rows, {}]
            metric = _tlv(1095, pack("!H", cost)).hex()
            attrs = dict(nh=feed, path=[], origin=0, lp=100, unknown=[[0x80, 29, metric]])
            return ["change", "a", "ls", rows, [], attrs]

        def route(peer, index, *, remove=False, nh=None, lp=100, med=0):
            rows = [[f"10.{tag}.{index}.0/24", 0]]
            if remove:
                return ["change", peer, "v4", [], rows, {}]
            attrs = dict(nh=nh or NODES[peer], path=[65101, 64496], origin=0, lp=lp, med=med)
            return ["change", peer, "v4", rows, [], attrs]

        def churn():
            if r.randrange(2):
                return link(r.choice(PAIRS), r.choice([None, 1, 5, 10, r.randrange(1, 60)]))
            peer = r.choice("bc")
            return route(
                peer,
                r.randrange(2, 6),
                remove=r.randrange(5) == 0,
                nh=r.choice([NODES[peer], NODES[peer], "198.51.100.1"]),
                lp=r.choice([90, 100, 100, 110]),
                med=r.choice([0, 0, 10]),
            )

        # Keep prefix 1 contested throughout. A change to the near link
        # first ties, then loses to the two-hop path via the other vantage.
        # Removing the inter-vantage link makes the direct path win again.
        near = r.randrange(1, 5)
        bridge = r.randrange(6, 11)
        far = r.randrange(30, 60)
        base = dict(xb=near, xc=far, yb=far, yc=near, xy=bridge)

        def restore():
            return [link(pair, base[pair]) for pair in r.sample(PAIRS, len(PAIRS))]

        events = [route("b", 1), route("c", 1), *restore()]
        r.shuffle(events)
        events.append(["join", "z"])
        pair = r.choice(["xb", "yc"])
        events.extend(
            [
                link(pair, near + bridge),
                link(pair, near + bridge + 1),
                link("xy", None),
                link("xy", bridge),
                link(pair, near),
                route("b", 2),
                route("c", 2, lp=110),
                route("c", 2, med=10),
                route("c", 2),
                route(r.choice("bc"), 2, remove=True),
            ]
        )
        events.extend(churn() for _ in range(r.randrange(3, 9)))
        events.append(["change", "a", "ls", [], [[key, 0] for key in LINKS.values()], {}])
        events.extend([route("c", 3), route("b", 3), *restore()])

        if self.settings["sessions"]:
            events.append(["down", "a"])
            if r.randrange(2):
                events.extend([["expire", "a", "gr"], ["recover", "a", "all", "expiry"]])
            else:
                # A returning speaker with F set replays no links. Only
                # the LS EOR should remove the retained graph.
                events.extend([["recover", "a", "none", "late"], ["eor", "a", "ls"]])
                events.extend(restore())
            observer = pair[0]
            events.extend(
                [
                    ["down", observer],
                    link(pair, far),
                    ["up", observer],
                    ["overlap", observer, "v4", link(pair, near)],
                ]
            )
        events.extend([["refresh", "x", "v4"], ["refresh", "y", "v4"]])
        while len(events) < 60:
            events.append(churn())
        return events
