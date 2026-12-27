"""Twelve route-server members with individual filters and retained rejects."""

import random
from pathlib import Path
from runpy import run_path

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
import wire
from network import routes

N, BASE = 12, 11
V4 = pb.ADDRESS_FAMILY_IPV4_UNICAST
IGNORE = ('192.0.2.253/32', '192.0.2.254/32')

def _pfx(row):
    return f'{row.prefix}/{row.prefix_length}'

# The operator driver has a different module named oracle.
_norm_wire = run_path(str(Path(__file__).resolve().parents[1] / 'exchange-filters/oracle.py'))['signature']


def _norm_pb(row):
    return _norm_wire(dict(origin=row.origin, path=row.as_path, nh=row.next_hop,
                           med=row.med_attr if row.HasField('med_attr') else None, comm=row.communities,
                           large=[list(map(int, s.split(':'))) for s in row.large_communities],
                           ext=[f'{v:016x}' for v in row.extended_communities]))

class Part:
    kinds = ('announce', 'change', 'withdraw', 'large', 'refuse')

    def __init__(self):
        self.peers = {BASE + m: (64601 + m, ['v4']) for m in range(N)}
        self.asn = tuple(64601 + m for m in range(N))
        self.owned = tuple(tuple(f'198.51.100.{m * 4 + q}/32' for q in range(3)) for m in range(N))
        self.denied = tuple(f'198.51.100.{((m + 1) % N) * 4}/32' for m in range(N))
        self.shared = tuple(f'198.51.100.{48 + q}/32' for q in range(4))
        self.bulk = tuple(tuple(f'198.18.{m}.{q}/32' for q in range(240)) for m in range(N))
        self.refused = tuple((f'203.0.113.{m}/32', f'203.0.113.{128 + m}/32') for m in range(N))
        self.owner = {p: m for m in range(N) for p in self.owned[m] + self.bulk[m]}
        self.valid = set(self.shared) | set(self.owner)
        self.routes, self.rejected, self.steps = [{} for _ in range(N)], [{} for _ in range(N)], 0
        for m in range(N):
            self.routes[m][self.owned[m][0]] = self._attrs(m, random.Random(m))

    def config(self):
        out = ['[policy.reject_retention]\nenabled = true\ncapacity = 1024']
        for m in range(N):
            inp, exp = f'ex_in_{m}', f'ex_out_{m}'
            out.append(f'[policy.definitions.{inp}]\ndefault_action = "deny"')
            for p in (f'198.18.{m}.0/24', f'198.51.100.{m*4}/30', '198.51.100.48/30'):
                out.append(f'[[policy.definitions.{inp}.statements]]\nprefix = "{p}"\nge = 32\n'
                           f'le = 32\naction = "permit"')
            out.append(f'[policy.definitions.{exp}]\ndefault_action = "permit"\n'
                       f'[[policy.definitions.{exp}.statements]]\nprefix = "{self.denied[m]}"\naction = "deny"')
            out.append(f'[[neighbors]]\naddress = "127.0.0.{BASE + m}"\nremote_asn = {self.asn[m]}\n'
                       f'families = ["ipv4_unicast"]\nroute_server_client = true\nrs_control_communities = false\n'
                       f'graceful_restart = false\nimport_policy_chain = ["{inp}"]\nexport_policy_chain = ["{exp}"]')
        return '\n'.join(out) + '\n'

    def _attrs(self, m, rng, old=None):
        a = dict(origin=rng.randrange(3), path=[self.asn[m]] + [rng.randrange(65001, 65040) for _ in range(rng.randrange(3))],
                 nh=f'192.0.2.{10 + m}', med=rng.randrange(40) * 16 + m,
                 comm=sorted({(64513 << 16) | rng.randrange(1, 5), (64514 << 16) | rng.randrange(1, 5)}),
                 large=sorted([[64600, rng.randrange(1, 4), m + 1], [64601, rng.randrange(1, 4), 100 + m]]),
                 ext=sorted([f'0002{64600:08x}{m + 1:04x}', f'0003{64600:08x}{rng.randrange(1, 5):04x}']))
        if old is not None and _norm_wire(a) == _norm_wire(old):
            a['med'] = ((a['med'] // 16 + 1) % 40) * 16 + m
        return a

    def act(self, lab, kind, n):
        self.steps += 1
        rng = random.Random((n << 8) ^ self.steps)
        m = rng.randrange(N)
        if kind == 'announce':
            choices = [p for p in self.owned[m] + self.shared if p not in self.routes[m]]
            p = rng.choice(choices) if choices else rng.choice(self.owned[m] + self.shared)
            a = self._attrs(m, rng, self.routes[m].get(p))
            self.routes[m][p] = a
            lab.peers[BASE + m].put('v4', p, a)
        elif kind == 'change':
            avail = [(j, p) for j in range(N) for p in self.routes[j]]
            if avail:
                m, p = rng.choice(avail)
                a = self._attrs(m, rng, self.routes[m][p])
            else:
                p = rng.choice(self.owned[m])
                a = self._attrs(m, rng)
            self.routes[m][p] = a
            lab.peers[BASE + m].put('v4', p, a)
        elif kind == 'withdraw' and (avail := [(j, p) for j in range(N) for p in self.routes[j]]):
            m, p = rng.choice(avail)
            del self.routes[m][p]
            lab.peers[BASE + m].put('v4', p, None)
        elif kind == 'large':
            subset = sorted(rng.sample(self.bulk[m], rng.randrange(160, 241)))
            gone = [p for p in self.bulk[m] if p not in subset]
            a = self._attrs(m, rng)
            self.routes[m] = {p: a for p in subset} | {p: a for p, a in self.routes[m].items() if p not in self.bulk[m]}
            lab.peers[BASE + m].send(wire.update('v4', [(p, 0) for p in subset], [(p, 0) for p in gone], a))
        elif kind == 'refuse':
            p = rng.choice(self.refused[m])
            a = self._attrs(m, rng, self.rejected[m].get(p))
            self.rejected[m][p] = a
            lab.peers[BASE + m].put('v4', p, a)
        elif kind != 'withdraw':
            raise ValueError(kind)

    def restore(self, lab):
        for m in range(N):
            for p, a in sorted(self.routes[m].items()):
                lab.peers[BASE + m].put('v4', p, a)
            for p, a in sorted(self.rejected[m].items()):
                lab.peers[BASE + m].put('v4', p, a)

    def _best(self):
        best = {}
        for m, entries in enumerate(self.routes):
            for p, a in entries.items():
                rank = (len(a['path']), a['origin'], a['med'], m)
                if p not in best or rank < best[p][0]:
                    best[p] = (rank, m, a)
        return {p: (m, a) for p, (_, m, a) in best.items()}


    def check(self, lab):
        rib, pol, best = rpc.RibServiceStub(lab.ch), rpc.PolicyServiceStub(lab.ch), self._best()
        for m in range(N):
            addr = f'127.0.0.{BASE + m}'
            req = pb.ListRoutesRequest(neighbor_address=addr, afi_safi=V4, page_size=1000)
            rows = routes(rib.ListReceivedRoutes, req)
            got = {_pfx(r): _norm_pb(r) for r in rows}
            assert len(got) == len(rows), ('duplicate received', addr, rows)
            want = {p: _norm_wire(a) for p, a in self.routes[m].items()}
            assert got == want, ('received', addr, got, want)
            rej = pol.ListRejectedRoutes(pb.ListRejectedRoutesRequest(peer_address=addr), timeout=2)
            gotr = {_pfx(r): r for r in rej.routes}
            assert rej.retention_enabled and rej.peer_address == addr and len(gotr) == len(rej.routes)
            assert set(gotr) == set(self.rejected[m]), (addr, set(gotr), set(self.rejected[m]))
            for p, a in self.rejected[m].items():
                rr = gotr[p]
                large = sorted(tuple(map(int, s.split(':'))) for s in rr.large_communities)
                assert rr.reason == 'policy_reject' and rr.afi_safi == V4 and rr.next_hop == a['nh'], (addr, p, rr)
                assert rr.as_path == ' '.join(map(str, a['path'])) and sorted(rr.communities) == sorted(a['comm']), (addr, p, rr)
                assert large == sorted(tuple(x) for x in a['large']), (addr, p, rr)
        rows = routes(rib.ListBestRoutes, pb.ListRoutesRequest(afi_safi=V4, page_size=1000))
        got = {_pfx(r): (_norm_pb(r), r.peer_address) for r in rows if _pfx(r) not in IGNORE}
        want = {p: (_norm_wire(a), f'127.0.0.{BASE + src}') for p, (src, a) in best.items()}
        assert got == want, ('best', got, want)
        for m in range(N):
            addr = f'127.0.0.{BASE + m}'
            req = pb.ListRoutesRequest(neighbor_address=addr, afi_safi=V4, page_size=1000)
            sent = {_pfx(r): _norm_pb(r) for r in routes(rib.ListAdvertisedRoutes, req)}
            want = {p: _norm_wire(a) for p, (src, a) in best.items() if src != m and p != self.denied[m]}
            assert sent == want, ('sent', addr, sent, want)
            table = {k: _norm_wire(a) for (f, k, _), a in lab.peers[BASE + m].table.items() if f == 'v4' and k}
            assert table == want, ('wire', addr, table, want)

    def watch(self, i, family, key, attrs):
        if attrs is None:
            return
        assert family == 'v4' and key in self.valid and key not in IGNORE, ('forbidden', i, key, attrs)
        m, path = i - BASE, attrs['path']
        src = self.asn.index(path[0]) if path and path[0] in self.asn else None
        assert src is not None and 64512 not in path, ('foreign', i, key, attrs)
        assert src != m, ('split horizon', i, key, attrs)
        if key in self.owner:
            assert self.owner[key] == src, ('wrong source', i, key, attrs)
        assert attrs['nh'] == f'192.0.2.{10 + src}', ('next hop', i, key, attrs)
        assert key != self.denied[m], ('individual filter', i, key, attrs)
