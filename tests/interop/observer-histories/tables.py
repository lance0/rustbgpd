"""Quiet-point unicast oracle: compare fenced walks to the senders and receivers."""
import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from layout import ip
from oracle_mix import accepted, imported, rank


def key(route):
    return ('v6' if ':' in route.prefix else 'v4', f'{route.prefix}/{route.prefix_length}', route.path_id)


def attributes(r):
    a: dict = dict(origin=r.origin, path=list(r.as_path), nh=r.next_hop)
    for field, name in [('med_attr', 'med'), ('local_pref_attr', 'lp')]:
        if r.HasField(field):
            a[name] = getattr(r, field)
    if r.communities:
        a['comm'] = sorted(r.communities)
    if r.extended_communities:
        a['ext'] = sorted(f'{value:016x}' for value in r.extended_communities)
    if r.large_communities:
        a['large'] = sorted(list(map(int, value.split(':'))) for value in r.large_communities)
    assert not r.atomic_aggregate and not r.HasField('aggregator'), r
    return a


def walk(call, address=''):
    req = pb.ListRoutesRequest(neighbor_address=address, page_size=9)
    page = call(req, timeout=5)
    version, total = page.page_version, page.total_count
    rows = list(page.routes)
    while page.next_page_token:
        assert page.routes and len(rows) < total, (address, total, len(rows))
        req.page_token, req.page_size = page.next_page_token, 1000
        page = call(req, timeout=5)
        assert page.page_version == version and page.total_count == total, page.page_version
        rows.extend(page.routes)
    assert len(rows) == total, (address, total, len(rows))
    return rows


def indexed(rows):
    table = {(r.peer_address, *key(r)): attributes(r) for r in rows}
    assert len(table) == len(rows), 'duplicate route in walk'
    return table


def difference(name, expected, seen):
    for k in expected.keys() | seen.keys():
        if expected.get(k) != seen.get(k):
            return name, k, expected.get(k), seen.get(k)


class Tables:
    def __init__(self, s):
        self.s = s
        self.rib = rpc.RibServiceStub(s.channel)
        self.pre = rpc.PolicyServiceStub(s.channel).ListPrePolicyRoutes

    def cursor(self):
        first = self.rib.ListBestRoutes(pb.ListRoutesRequest(page_size=1), timeout=5)
        assert first.next_page_token
        return first.next_page_token

    def expect_invalidated(self, token):
        try:
            self.rib.ListBestRoutes(pb.ListRoutesRequest(page_token=token), timeout=5)
        except grpc.RpcError as error:
            if error.code() == grpc.StatusCode.ABORTED:
                return
            raise
        raise AssertionError('old Best cursor survived a table mutation')

    def compare(self, lab):
        s = self.s
        inputs, winners = {}, {}
        for i in lab.peers:
            address = ip(i)
            pre = self.pre(pb.ListPrePolicyRoutesRequest(peer_address=address), timeout=5)
            assert not pre.next_page_token, 'fixture exceeds pre-policy page'
            if not pre.session_established or not pre.families or not all(f.complete for f in pre.families):
                return 'pre-policy not ready', address, pre.families
            before = {key(entry.route): attributes(entry.route) for entry in pre.routes}
            assert len(before) == len(pre.routes)
            # ListPrePolicyRoutes and the route walks cover unicast only.
            want = {k: a for k, a in s.sent[i].items() if k[0] in ('v4', 'v6')}
            if diff := difference(('pre-policy', address), want, before):
                return diff
        for i in lab.peers.keys() | s.restarting:
            address = ip(i)
            for (f, prefix, pid), attrs in s.sent[i].items():
                if accepted(s, i, f, prefix, attrs):
                    attrs = imported(s, prefix, attrs)
                    if f in ('v4', 'v6'):
                        inputs[address, f, prefix, pid] = attrs
                    candidate = (i, pid, attrs)
                    old = winners.get((f, prefix))
                    if old is None or rank(candidate, {}) < rank(old, {}):
                        winners[f, prefix] = candidate
        received = walk(self.rib.ListReceivedRoutes)
        if diff := difference('received', inputs, indexed(received)):
            return diff
        best = walk(self.rib.ListBestRoutes)
        stale = {ip(i) for i in s.restarting}
        for r in received + best:
            if r.stale != (r.peer_address in stale):
                return 'GR stale', r.peer_address, r.prefix, r.stale
        selected = {(ip(i), f, prefix, pid): a for (f, prefix), (i, pid, a) in winners.items()
                    if f in ('v4', 'v6')}
        if diff := difference('best', selected, indexed(best)):
            return diff
        for i in lab.peers:
            rows = walk(self.rib.ListAdvertisedRoutes, ip(i))
            adv = {key(r): attributes(r) for r in rows}
            assert len(adv) == len(rows), ('duplicate advertised path', i)
            # Adj-Out is before UPDATE encoding. Reflection adds ORIGINATOR_ID
            # and CLUSTER_LIST; eBGP strips LOCAL_PREF and iBGP supplies its default.
            sent = {}
            for k, a in adv.items():
                if i <= 4:
                    a.pop('lp', None)
                else:
                    a.setdefault('lp', 100)
                sent[k] = a
            actual = {k: {field: v for field, v in a.items() if field not in ('oid', 'cluster')}
                      for k, a in lab.table[i].items() if k[0] in ('v4', 'v6')}
            if diff := difference(('advertised', i), sent, actual):
                return diff
        self.best, self.received = best, received

    def mp_stale(self, lab):
        """Check the stale flag of every non-unicast best row during GR."""
        stale = {ip(i) for i in self.s.restarting}
        walks = [
            ('vpn', self.rib.ListVpnRibRoutes, pb.ListVpnRibRoutesRequest(view=pb.FAMILY_ROUTE_VIEW_BEST)),
            ('lu', self.rib.ListLabeledRibRoutes,
             pb.ListLabeledRibRoutesRequest(view=pb.FAMILY_ROUTE_VIEW_BEST)),
            ('evpn', self.rib.ListBestEvpnRoutes, pb.ListBestEvpnRoutesRequest()),
        ]
        for name, call, request in walks:
            request.page_size, request.page_token = 1000, ''
            while True:
                page = call(request, timeout=5)
                for r in page.routes:
                    if r.stale != (r.peer_address in stale):
                        return 'GR stale', name, r.peer_address, r.stale
                if not page.next_page_token:
                    break
                request.page_token = page.next_page_token
        return None
