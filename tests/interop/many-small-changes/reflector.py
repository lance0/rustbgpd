"""One origin per NLRI; client 12 subscribes, 13 accepts every target."""

import json

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from lab import FAMILIES, attrs
from network import ip
from targets import rt_hex

FAMS = ['v4', 'v6', 'vpn', 'vpn6']
RT = '64512:100'
MEMBER = f'65100|{RT}'


class Part:
    peers = {i: (64512, FAMS + (['rtc'] if i == 12 else [])) for i in (11, 12, 13)}
    kinds = ('unicast_add', 'unicast_change', 'unicast_withdraw', 'vpn_add', 'vpn_change',
             'vpn_withdraw', 'rtc_join', 'rtc_leave')

    def __init__(self):
        self.routes = {(f, 1): self.attributes(f, 1) for f in FAMS}
        self.joined = True

    def config(self):
        return ''.join(f'''[[neighbors]]
address = "{ip(i)}"
remote_asn = 64512
route_reflector_client = true
graceful_restart = false
families = {json.dumps([FAMILIES[f] for f in fams])}
''' for i, (_, fams) in self.peers.items())

    def attributes(self, f, n):
        a = attrs(nh='2001:db8::11' if f.endswith('6') else '192.0.2.11',
                  med=n % 1000, lp=100 + n % 50, comm=[64512 << 16 | n % 100])
        if f.startswith('vpn'):
            a.update(ext=[rt_hex(RT)], label=100 + n % 1000)
        return a

    def prefix(self, f, k):
        return f'2001:db8:{k}::/48' if f.endswith('6') else f'10.11.{k}.0/24'

    def send(self, lab, key):
        f, k = key
        a = self.routes.get(key, {}).copy()
        p = self.prefix(f, k)
        if f.startswith('vpn'):
            p = f'64512:1|{a.pop("label", 100)}|{p}'
        lab.peers[11].put(f, p, a or None)

    def membership(self, lab):
        lab.peers[12].put('rtc', MEMBER, attrs(path=[], nh='192.0.2.12') if self.joined else None)

    def restore(self, lab):
        self.membership(lab)
        for key in self.routes:
            self.send(lab, key)

    def act(self, lab, kind, n):
        family, op = kind.split('_')
        if family == 'rtc':
            self.joined = op == 'join'
            self.membership(lab)
            return
        choices = FAMS[:2] if family == 'unicast' else FAMS[2:]
        active = sorted(k for k in self.routes if k[0] in choices)
        if active and op != 'add':
            key = active[n % len(active)]
        else:
            key = choices[n % 2], 2 + n % 200
        if op == 'withdraw':
            self.routes.pop(key, None)
        else:
            self.routes[key] = self.attributes(key[0], n)
        self.send(lab, key)

    def watch(self, i, f, k, a):
        assert i != 11 and (f != 'rtc' or (i == 12 and k == '*')), (i, f, k, a)

    def check(self, lab):
        rib = rpc.RibServiceStub(lab.ch)
        for i in self.peers:
            want = {}
            if i == 12:
                want['rtc', '*', 0] = attrs(path=[], nh='192.0.2.1')
            for (f, k), a in self.routes.items():
                vpn = f.startswith('vpn')
                if i != 11 and (not vpn or i == 13 or self.joined):
                    p = ('64512:1|' if vpn else '') + self.prefix(f, k)
                    want[f, p, 0] = a | dict(oid=ip(11), cluster=['192.0.2.1'])
            got = lab.peers[i].table
            assert got == want, (i, got, want)
        for view in (1, 2):
            addr = ip(11) if view == 2 else ''
            routes = rib.ListVpnRibRoutes(pb.ListVpnRibRoutesRequest(view=view, neighbor_address=addr), timeout=2)
            got = {(r.afi_safi, r.route_distinguisher_str, r.prefix, tuple(r.labels), r.peer_address,
                    r.next_hop, tuple(r.extended_communities)) for r in routes.routes}
            assert got == {(FAMILIES[f], '64512:1', self.prefix(f, k), (a['label'],), ip(11),
                            a['nh'], ('RT:' + RT,)) for (f, k), a in self.routes.items() if 'label' in a}, got
            method = rib.ListReceivedRoutes if addr else rib.ListBestRoutes
            rows = method(pb.ListRoutesRequest(neighbor_address=addr), timeout=2).routes
            assert {(f'{r.prefix}/{r.prefix_length}', r.local_pref, r.med_attr) for r in rows
                    if r.peer_address == ip(11)} == {(self.prefix(f, k), a['lp'], a['med'])
                    for (f, k), a in self.routes.items() if 'label' not in a}, rows
        rows = rib.ListRtcRibRoutes(pb.ListRtcRibRoutesRequest(view=2, neighbor_address=ip(12)), timeout=2).routes
        assert [(r.origin_as, r.route_target) for r in rows] == ([(65100, 'RT:' + RT)] if self.joined else [])
