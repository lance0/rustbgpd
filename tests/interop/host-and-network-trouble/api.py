"""Operator reads and durable transactions over the private local socket."""

import asyncio
from collections import Counter
import os
import re
import subprocess
import ssl
import time
import urllib.request

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc


HOST = os.environ['LAN4'] + '1'
BASE = '''config_epoch = 2
[global]
asn = 65000
worker_threads = 2
router_id = "192.0.2.1"
cluster_id = "192.0.2.1"
listen_port = 179
ebgp_requires_policy = false
runtime_state_dir = "/state"
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[global.telemetry.grpc_uds]
path = "/run/lab/grpc.sock"
[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
tls_cert_file = "/run/lab/cert"
tls_key_file = "/run/lab/key"
tls_client_ca_file = "/run/lab/ca"
[security.grpc.roles]
"lab" = "operator"
[mrt]
output_dir = "/history"
max_files = 2
[peer_groups.spare]
'''


def certificates():
    # A one-day leaf for both endpoints. Only the daemon sees shifted time.
    for cmd in ('req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 '
                '-addext keyUsage=critical,keyCertSign,cRLSign -subj /CN=issuer -keyout ca.key -out ca',
                'req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=lab '
                f'-addext subjectAltName=IP:{HOST} -keyout key -out csr',
                'x509 -req -in csr -CA ca -CAkey ca.key -days 1 -copy_extensions copy -out cert'):
        subprocess.run(['openssl', *cmd.split()], cwd='/run/lab', check=True)


async def tls():
    # Force a fresh handshake. A successful client-side TLS 1.3 connect alone
    # does not imply that the server accepted the client certificate.
    ctx = ssl.create_default_context(cafile='/run/lab/ca')
    ctx.load_cert_chain('/run/lab/cert', '/run/lab/key')
    ctx.set_alpn_protocols(['h2'])
    try:
        async with asyncio.timeout(2):
            reader, writer = await asyncio.open_connection(HOST, 50051, ssl=ctx)
            writer.write(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + b'\0\0\0\4\0\0\0\0\0')
            frame = await reader.readexactly(9)
            writer.close()
            return frame[3] == 4  # HTTP/2 SETTINGS
    except (ssl.SSLError, ConnectionError, asyncio.IncompleteReadError) as e:
        print('TLS:', e)
        return False


def metrics(timeout=2.0):
    with urllib.request.urlopen(f'http://{HOST}:9179/metrics', timeout=timeout) as r:
        return r.read().decode()


class Api:
    def __init__(self):
        self.channel = grpc.aio.insecure_channel('unix:/run/lab/grpc.sock')
        self.cfg = rpc.ConfigServiceStub(self.channel)
        self.control = rpc.ControlServiceStub(self.channel)
        self.neighbors = rpc.NeighborServiceStub(self.channel)
        self.rib = rpc.RibServiceStub(self.channel)
        self.inject = rpc.InjectionServiceStub(self.channel)
        self.rpki = rpc.RpkiServiceStub(self.channel)

    async def plan(self, text):
        return await self.cfg.PlanConfigTransaction(pb.PlanConfigTransactionRequest(candidate_toml=text))

    async def apply(self, text, confirm='', refuse=False, timeout=3):
        plan = await self.plan(text)
        assert plan.status == 2, plan
        try:
            row = await self.cfg.ApplyConfigTransaction(pb.ApplyConfigTransactionRequest(
                candidate_toml=text, expected_runtime_snapshot_token=plan.runtime_snapshot_token,
                confirm_id=confirm, confirm_timeout_seconds=timeout if confirm else 0))
        except grpc.aio.AioRpcError as e:
            assert refuse and e.code() == grpc.StatusCode.FAILED_PRECONDITION, e
            assert re.search('space|permission|read-only', str(e.details()), re.I), e
            return
        assert not refuse and row.status == 2, row
        if confirm:
            assert row.confirmation.status == 2, row

    async def dns(self, text):
        for port in (3323, 11019):
            bad = text.replace(os.environ['LAN4'] + f'2:{port}', f'collector.invalid:{port}')
            assert bad != text
            try:
                plan = await self.plan(bad)
            except grpc.aio.AioRpcError as e:
                assert e.code() == grpc.StatusCode.INVALID_ARGUMENT and 'address' in str(e.details()), e
            else:
                assert plan.status == 3 and 'address' in str(plan), plan

    async def origin(self):
        row = await self.rpki.ValidateRouteOrigin(pb.ValidateRouteOriginRequest(
            prefix='192.0.2.0', prefix_length=24, origin_asn=65000))
        assert row.validation == pb.ROUTE_ORIGIN_VALIDATION_VALID and row.complete, row
        assert [(v.prefix, v.prefix_length, v.max_length, v.origin_asn, v.authorizes)
                for v in row.covering_vrps] == [('192.0.2.0', 24, 24, 65000, True)], row

    async def accepted(self, session, serial):
        caches = (await self.rpki.ListCaches(pb.ListRpkiCachesRequest())).caches
        assert len(caches) == 1, caches
        row = caches[0]
        return row.connected and (row.accepted.session_id, row.accepted.serial) == (session, serial)

    async def last_event(self):
        events = (await self.rib.ListRouteEvents(pb.ListRouteEventsRequest(limit=1))).events
        return events[-1].event_id

    async def recovered(self, peers):
        rows = (await self.neighbors.ListNeighbors(pb.ListNeighborsRequest())).neighbors
        if len(rows) != 4 or any(n.state != 6 or n.stale for n in rows):
            return False
        best = peers.best
        counts = Counter(best.values())
        for method in (self.rib.ListBestRoutes, self.rib.ListReceivedRoutes):
            page = await method(pb.ListRoutesRequest(page_size=1000))
            actual = {f'{r.prefix}/{r.prefix_length}': r.peer_address for r in page.routes}
            if page.next_page_token or actual != best or len(page.routes) != len(best):
                return False
            if any(r.stale or r.llgr_stale for r in page.routes):
                return False
        for peer in peers.all:
            page = await self.rib.ListAdvertisedRoutes(pb.ListRoutesRequest(
                neighbor_address=peer.addr, page_size=1000))
            shown = {f'{r.prefix}/{r.prefix_length}': (r.origin, list(r.as_path), r.next_hop, r.local_pref)
                    for r in page.routes}
            if page.next_page_token or len(shown) != len(page.routes) or shown.keys() != peer.table.keys():
                return False
            # This view shows the preference in effect, 100 without the attribute. The
            # reflection attributes are added when encoding and are not part of it.
            for key, wire in peer.table.items():
                want = (wire['origin'], wire['path'], wire['nh'], wire.get('lp', 100))
                assert shown[key] == want, (peer.addr, key, shown[key], want)
        return all(n.prefixes_received == counts[n.config.address] and
                   n.prefixes_sent == len(best) - counts[n.config.address] for n in rows)

    async def lease(self):
        await self.inject.AddLeasedPath(pb.AddLeasedPathRequest(
            path=pb.AddPathRequest(prefix='198.18.255.254', prefix_length=32,
                                   next_hop='192.0.2.9', communities=[0xffffff02]),
            lease=pb.InjectionLease(owner='clock', lease_seconds=5)))

    async def shifted(self, delta, before):
        leases = (await self.inject.ListInjectionLeases(pb.ListInjectionLeasesRequest())).leases
        assert len(leases) == 1 and 0 < leases[0].lease_remaining_ms <= 5000, leases
        dates = subprocess.check_output(['openssl', 'x509', '-in', '/run/lab/cert', '-noout', '-dates'], text=True)
        begin, end = (ssl.cert_time_to_seconds(line.split('=', 1)[1]) for line in dates.splitlines())
        assert await tls() == (begin <= int(time.time()) + delta <= end), delta
        events = (await self.rib.ListRouteEvents(pb.ListRouteEventsRequest(limit=100))).events
        # The caller changed a route after the shift. Older events carry the true time.
        new = [e.timestamp_unix_ms / 1000 for e in events if e.event_id > before]
        assert new and all(abs(when - time.time() - delta) < 2 for when in new), (delta, before, new)
        assert all(a.event_id < b.event_id for a, b in zip(events, events[1:])), events[-3:]
        status = await self.cfg.GetConfigTransactionStatus(pb.GetConfigTransactionStatusRequest())
        assert status.confirmation.status == 2, status
