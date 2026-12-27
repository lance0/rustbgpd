"""RFC 9107 ORR positions and RFC 7911 Add-Path limits, with a policy."""
from ipaddress import IPv4Address, IPv6Address
from struct import pack
from lab import Router, attrs, ip, reflect
from orr import NODES, PAIRS, _tlv
INF = 1 << 60
ADDR = {'v4': dict(NODES),
        'v6': {n: '2001:db8:77::' + NODES[n].rsplit('.', 1)[1] for n in NODES}}
SOURCES = (12, 13, 14)
NODE = {12: 'c', 13: 'b', 14: 'b'}  # standard best 12; x prefers 13, y prefers 12
X, Y, W, Z, P, Q = 15, 16, 17, 18, 19, 20

def _link(a, b):
    def node(n):
        return (_tlv(512, pack('!I', 65000)) + _tlv(514, bytes(4))
                + _tlv(515, IPv4Address(NODES[n]).packed))
    body = pack('!BQ', 3, 0) + _tlv(256, node(a)) + _tlv(257, node(b))
    desc = b''.join((_tlv(259, IPv4Address(ADDR['v4'][a]).packed),
                     _tlv(260, IPv4Address(ADDR['v4'][b]).packed),
                     _tlv(261, IPv6Address(ADDR['v6'][a]).packed),
                     _tlv(262, IPv6Address(ADDR['v6'][b]).packed)))
    return _tlv(2, body + desc).hex()

def _put_topology(conn, costs):
    for pair in PAIRS:
        metric = _tlv(1095, pack('!H', costs[pair])).hex()
        link = attrs(nh=ip(11), path=[], unknown=[[0x80, 29, metric]])
        for local, remote in ((pair[0], pair[1]), (pair[1], pair[0])):
            conn.put('ls', _link(local, remote), link)

def _order(costs, vantage):
    if not vantage:
        return sorted(SOURCES, key=lambda s: int(IPv4Address(ip(s))))
    edges = {}
    for pair, cost in costs.items():
        edges[pair[0], pair[1]] = edges[pair[1], pair[0]] = cost
    dist = {vantage: 0}
    for _ in range(len(NODES) - 1):
        for (a, b), cost in edges.items():
            if a in dist:
                dist[b] = min(dist.get(b, INF), dist[a] + cost)
    return sorted(SOURCES, key=lambda s: (
        dist.get(NODE[s], INF), int(IPv4Address(ip(s)))))

def run(rng):
    tag = rng.randrange(1, 225)
    near_b, near_c = rng.randrange(1, 6), rng.randrange(1, 6)
    far, bridge = rng.randrange(30, 51), rng.randrange(6, 13)
    initial = dict(xb=near_b, xc=far, yb=far, yc=near_c, xy=bridge)
    final = dict(xb=far, xc=near_c, yb=near_b, yc=far, xy=bridge)
    deny = _order(initial, 'x')[0]
    safe, denied = (64512 << 16) | tag, (65000 << 16) | 666
    med = rng.randrange(0, 100)
    prefixes = {'v4': f'10.{tag}.1.0/24', 'v6': f'2001:db8:{tag:x}:1::/64'}

    def route(s, family):
        comm = sorted([safe, denied]) if s == deny else [safe]
        return attrs(nh=ADDR[family][NODE[s]], med=med, comm=comm,
                     large=[[64512, tag, 1]], ext=['0002fde800000001'])

    vx = ADDR['v4']
    options = {X: f'orr_vantage = "{vx["x"]}"', Y: f'orr_vantage = "{vx["x"]}"',
               W: f'orr_vantage = "{vx["y"]}"', Z: 'orr_vantage = "192.0.2.99"',
               P: 'add_path = { send = true, send_max = 2 }',
               Q: ('add_path = { send = true, send_max = 1 }\n'
                   f'orr_vantage = "{vx["x"]}"\n'
                   'export_policy = [{ match_community = ["65000:666"], action = "deny" }]')}
    family = 'v4 v6'
    peers = {11: 'ls', **{s: family for s in SOURCES}, **{c: family for c in (X, Y, W, Z, P, Q)}}
    r = Router(1, peers, options=options)
    conns = {11: r.peer(11), **{s: r.peer(s) for s in SOURCES},
             **{c: r.peer(c, add=c in (P, Q)) for c in (X, Y, W, Z, P, Q)}}
    _put_topology(conns[11], initial)
    for s in SOURCES:
        for fam in ('v4', 'v6'):
            conns[s].put(fam, prefixes[fam], route(s, fam))

    def rows(seq):
        return [(fam, prefixes[fam], reflect(route(s, fam), s, r))
                for fam in ('v4', 'v6') for s in seq]

    def verify(costs, old=None):
        std, ox, oy = (_order(costs, v) for v in (None, 'x', 'y'))
        eligible = [s for s in ox if s != deny]
        wrong = ox[0] if ox[0] != std[0] else oy[0]
        conns[X].expect(rows([ox[0]]), rule='positions.topology-change' if old
                        else 'positions.orr-vantage', mutant=rows([old[1][0]] if old else [std[0]]))
        conns[Y].expect(rows([ox[0]]), rule='positions.shared-position', mutant=rows([oy[0]]))
        conns[W].expect(rows([oy[0]]), rule='positions.orr-vantage-y', mutant=rows([ox[0]]))
        conns[Z].expect(rows([std[0]]), rule='positions.unresolved-vantage', mutant=rows([wrong]))
        conns[P].expect(rows(std[:2]), rule='positions.addpath-limit', mutant=rows(std))
        if old:
            conns[Q].expect(rows([eligible[0]]), rule='positions.topology-change',
                            mutant=rows([old[3][0]]))
        else:
            conns[Q].expect(rows([eligible[0]]), rule='positions.addpath-policy', mutant=rows([ox[0]]))
            conns[Q].expect(rows([eligible[0]]), rule='positions.addpath-limit', mutant=rows(eligible[:2]))
            conns[Q].expect(rows([eligible[0]]), rule='positions.addpath-orr',
                            mutant=rows([[s for s in std if s != deny][0]]))
        return (std, ox, oy, eligible)

    old = verify(initial)
    conns[11].expect([], rule='positions.ls-isolation', mutant=rows([old[0][0]])[:1])
    _put_topology(conns[11], final)
    verify(final, old)
