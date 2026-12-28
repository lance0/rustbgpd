"""Compare public best-route walks and all Loc/Adj-Out metric totals."""
from collections import Counter
from ipaddress import ip_address
import re
from struct import pack

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from config_mix import CONFIG_FAMILY
from layout import ip
from special import flow_key


def key(f, r):
    if f in ('v4', 'v6'):
        return f'{r.prefix}/{r.prefix_length}'
    if f == 'vpn':
        return f'{r.route_distinguisher_str}|{r.prefix}'
    if f == 'lu4':
        return r.prefix
    if f == 'rtc':
        return '*' if r.is_default else f'{r.origin_as}|{r.route_target}'
    if f == 'flow':
        return flow_key(r)
    if f == 'ls':
        return (pack('!HH', r.nlri_type, len(r.payload)) + r.payload).hex()
    admin, local = map(int, r.rd.split(':'))
    rd = pack('!HHI', 0, admin, local)
    ident = pack('!I', int(r.ethernet_tag)) if r.route_type == 3 else bytes.fromhex(r.esi.replace(':', ''))
    raw = rd + ident + b'\x20' + ip_address(r.ip).packed
    return f'{r.route_type}:' + raw.hex()


SERIES = re.compile(r'^bgp_rib_(loc|adj_out)_prefixes\{([^}]+)\} (\S+)', re.M)
LABEL = re.compile(r'(\w+)="([^"]+)"')


class Views:
    def __init__(self, s):
        self.why = ''
        rib = rpc.RibServiceStub(s.channel)
        self.metrics = rpc.ControlServiceStub(s.channel).GetMetrics
        best = pb.FAMILY_ROUTE_VIEW_BEST
        self.walks = [
            ('v4', rib.ListBestRoutes, pb.ListRoutesRequest(afi_safi=pb.ADDRESS_FAMILY_IPV4_UNICAST)),
            ('v6', rib.ListBestRoutes, pb.ListRoutesRequest(afi_safi=pb.ADDRESS_FAMILY_IPV6_UNICAST)),
            ('vpn', rib.ListVpnRibRoutes, pb.ListVpnRibRoutesRequest(view=best)),
            ('lu4', rib.ListLabeledRibRoutes, pb.ListLabeledRibRoutesRequest(view=best)),
            ('rtc', rib.ListRtcRibRoutes, pb.ListRtcRibRoutesRequest(view=best)),
            ('evpn', rib.ListBestEvpnRoutes, pb.ListBestEvpnRoutesRequest()),
            ('flow', rib.ListFlowSpecRoutes, pb.ListFlowSpecRequest()),
            ('ls', rib.ListBgpLsRibRoutes, pb.ListBgpLsRibRoutesRequest(view=best)),
        ]

    def check(self, out, loc):
        actual = Counter()
        for f, call, request in self.walks:
            request.page_size = 1000
            request.page_token = ''
            while True:
                page = call(request, timeout=15)
                for r in page.routes:
                    nh = '' if f == 'flow' else r.next_hop
                    drain = ('65535:0' if f in ('lu4', 'vpn', 'rtc') else 0xffff0000) in r.communities
                    label, ext = None, ()
                    if f in ('vpn', 'lu4'):
                        label, = r.labels
                        ext = tuple(sorted(int.from_bytes(pack('!HHI', 2, *map(int, x.split(':')[1:])), 'big')
                                           for x in r.extended_communities if x.startswith('RT:')))
                    elif f in ('evpn', 'flow'):
                        ext = tuple(sorted(r.extended_communities))
                    actual[f, key(f, r), nh, tuple(r.as_path), drain, label, ext] += 1
                if not page.next_page_token:
                    break
                request.page_token = page.next_page_token
        if actual != loc:
            self.why = 'API', (loc-actual).most_common(5), (actual-loc).most_common(5)
            return False
        want, got = Counter(), Counter()
        for i, routes in [(0, loc), *out.items()]:
            for route, count in routes.items():
                want[ip(i) if i else '', CONFIG_FAMILY[route[0]]] += count
        text = self.metrics(pb.MetricsRequest(), timeout=5).prometheus_text
        for kind, raw, value in SERIES.findall(text):
            labels = dict(LABEL.findall(raw))
            peer = labels['peer'] if kind == 'adj_out' else ''
            got[peer, labels['family']] = int(value)
        if want != got:
            self.why = 'metrics', (want-got).most_common(5), (got-want).most_common(5)
            return False
        return True
