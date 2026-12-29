"""Check list identities against the fixture, not another daemon view."""

import asyncio
from ipaddress import IPv4Address
from time import monotonic

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc

SHARED = '198.51.100.1'
SOURCE = '127.0.0.11'
SENDERS = {f'127.0.0.{i}' for i in range(11, 50)}


async def walk(s, name, method, request):
    start = monotonic()
    bulk, seen, shared = bytearray(s.routes), set(), set()
    version = None
    while not s.stop.is_set():
        page = await s.call(name, method, request, timeout=10)
        if page is None:
            return  # An invalidated walk has no result.
        assert page.HasField('page_version') and len(page.routes) <= request.page_size
        if not request.live_paging:
            if version is None:
                version = page.page_version
            assert page.page_version == version and page.total_count == len(SENDERS)
        for row in page.routes:
            p, peer = row.prefix, row.peer_address
            assert row.prefix_length == 32 and not row.path_id
            if p.startswith('10.'):
                i = int(IPv4Address(p)) - (10 << 24)
                assert 0 <= i < len(bulk) and not bulk[i] and peer == SOURCE and row.next_hop == '192.0.2.11', row
                bulk[i] = 1
                continue
            key = (p, peer) if name in ('received', 'fenced') else p
            assert key not in seen, key
            seen.add(key)
            if p == SHARED:
                assert peer in SENDERS and row.next_hop == '192.0.2.' + peer.split('.')[-1]
                shared.add(peer)
            elif p in s.sent:
                assert peer == SOURCE and row.next_hop == '192.0.2.11'
            else:
                assert p.startswith('198.18.0.') and p in s.keys and peer == '0.0.0.0', row
        if not page.next_page_token:
            assert shared == SENDERS if name in ('received', 'fenced') else len(shared) == 1
            assert bulk.count(1) == (0 if name == 'fenced' else s.routes)
            s.record(name + '-walk', 'OK', monotonic() - start)
            return
        assert page.next_page_token != request.page_token
        request.page_token = page.next_page_token


async def tables(s, name, method, **kwargs):
    async with s.channel() as ch:
        call = getattr(rpc.RibServiceStub(ch), method)
        while not s.stop.is_set():
            req = pb.ListRoutesRequest(afi_safi=pb.ADDRESS_FAMILY_IPV4_UNICAST, **kwargs)
            await walk(s, name, call, req)
            await s.pause(.25)


async def other_reads(s):
    async with s.channel() as ch:
        rib, policy = rpc.RibServiceStub(ch), rpc.PolicyServiceStub(ch)
        while not s.stop.is_set():
            flows = await s.call('flow', rib.ListFlowSpecRoutes, pb.ListFlowSpecRequest(page_size=1000))
            if flows is not None:
                seen = set()
                for row in flows.routes:
                    c, = row.components
                    assert c.type == 1 and c.prefix.endswith('/32') and c.prefix not in seen
                    seen.add(c.prefix)
                    if c.prefix == '203.0.113.254/32':
                        assert row.peer_address == SOURCE
                    else:
                        assert c.prefix[:-3] in s.keys and row.peer_address == '0.0.0.0'
                assert '203.0.113.254/32' in seen and not flows.next_page_token
            vpn = await s.call('vpn', rib.ListVpnRibRoutes, pb.ListVpnRibRoutesRequest(view=pb.FAMILY_ROUTE_VIEW_BEST))
            if vpn is not None:
                v, = vpn.routes
                assert not vpn.next_page_token and (v.route_distinguisher_str, v.prefix) == ('65000:1', '10.5.1.0/24'), v
                assert list(v.labels) == [100] and v.next_hop == '192.0.2.51'
            evpn = await s.call('evpn', rib.ListBestEvpnRoutes, pb.ListBestEvpnRoutesRequest())
            if evpn is not None:
                e, = evpn.routes
                assert not evpn.next_page_token and (e.route_type, e.rd, e.mac, e.ip) == (
                    2, '65000:1', '02:00:00:00:00:01', '192.0.2.1'), e
            denied = await s.call('rejected', policy.ListRejectedRoutes, pb.ListRejectedRoutesRequest(peer_address=SOURCE))
            if denied is not None:
                row, = denied.routes
                assert (row.prefix, row.prefix_length, row.reason) == ('198.51.100.2', 32, 'policy_reject'), row
            answer = await s.call('explain', rib.ExplainBestPath, pb.ExplainBestPathRequest(prefix=SHARED, prefix_length=32))
            if answer is not None:
                rows = [answer.best_route, *(c.route for c in answer.candidates)]
                assert len(rows) == len(SENDERS) and {r.peer_address for r in rows} == SENDERS
                assert all(r.prefix == SHARED and r.prefix_length == 32 for r in rows)
            diff = await s.call('compare', policy.ComparePolicy, pb.ComparePolicyRequest(
                rpol_source='policy probe { default-action reject }', policies=['probe'],
                peer='127.0.0.12', direction='export', limit=1000))
            if diff is not None:
                assert diff.compiled and diff.routes_evaluated == diff.newly_rejected > 0, diff
            await s.pause(.5)


async def run(s):
    async with asyncio.TaskGroup() as group:
        group.create_task(other_reads(s))
        group.create_task(tables(s, 'fenced', 'ListReceivedRoutes', page_size=20,
                                 prefix_filter=SHARED, prefix_filter_length=32))
        for name in ('received', 'best', 'advertised'):
            peer = '127.0.0.12' if name == 'advertised' else ''
            group.create_task(tables(s, name, f'List{name.title()}Routes', page_size=1000,
                                     live_paging=True, neighbor_address=peer))
    for name in ('fenced-walk', 'received-walk', 'best-walk', 'advertised-walk',
                 'flow', 'vpn', 'evpn', 'rejected', 'explain', 'compare'):
        assert s.samples.get(name + ':OK'), f'no completed {name}'
