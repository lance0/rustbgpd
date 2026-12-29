"""One controller process. Its JSON file is authoritative, never its last RPC."""

import json
import socket
import sys
import threading
import time
from pathlib import Path

import grpc

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'proto'))
pb, rpc = grpc.protos_and_services('rustbgpd.proto')
LOCAL = '0.0.0.0'
LEASE = 300  # seconds; without a write for that long the daemon withdraws the rules
BLACKHOLE = 65535 << 16 | 666


def lose_reply(address, method, request, metadata):
    # Relay the request but close both sockets at the first response HEADERS.
    # Do not let the gRPC library transparently replay on another connection.
    with socket.create_server(('127.0.0.1', 0)) as proxy:
        intercepted = threading.Event()
        def relay():
            with proxy.accept()[0] as client, socket.create_connection(address, 5) as server:
                def send():
                    while chunk := client.recv(65536):
                        server.sendall(chunk)
                writer = threading.Thread(target=send, daemon=True)
                writer.start()
                with server.makefile('rb') as reader:
                    while True:
                        head = reader.read(9)
                        assert len(head) == 9
                        if head[3] == 1:
                            intercepted.set()
                            break
                        client.sendall(head + reader.read(int.from_bytes(head[:3], 'big')))
                client.shutdown(socket.SHUT_RDWR)
                writer.join(5)

        thread = threading.Thread(target=relay, daemon=True)
        thread.start()
        with grpc.insecure_channel(f'127.0.0.1:{proxy.getsockname()[1]}',
                                   options=[('grpc.enable_retries', 0)]) as channel:
            try:
                getattr(rpc.InjectionServiceStub(channel), method)(request, metadata=metadata, timeout=5)
            except grpc.RpcError as exc:
                assert exc.code() == grpc.StatusCode.UNAVAILABLE, exc
            else:
                raise AssertionError('unexpected reply')
        thread.join(5)
        assert not thread.is_alive() and intercepted.is_set()


class Client:
    def __init__(self, out, slot, address):
        self.out, self.slot, self.address = out, slot, address
        self.file = out / f'wanted-{slot}.json'
        self.owner = 'mitigation-' + slot
        self.channel = None
        self.renew_at = time.monotonic() + LEASE / 3
        self.calls = (out / f'calls-{slot}.jsonl').open('a', buffering=1)

    def record(self, **fields):
        print(json.dumps(dict(ns=time.monotonic_ns(), **fields)), file=self.calls)

    def connect(self, token):
        if self.channel:
            self.channel.close()
            self.reader.join(5)
            assert not self.reader.is_alive()
        self.channel = grpc.insecure_channel(self.address + ':50051')
        self.rib = rpc.RibServiceStub(self.channel)
        self.service = rpc.InjectionServiceStub(self.channel)
        self.metadata = [('authorization', 'Bearer ' + token)]
        events = rpc.EventServiceStub(self.channel).WatchEvents(pb.WatchEventsRequest(), metadata=self.metadata)
        events.initial_metadata()
        neighbors = self.call(rpc.NeighborServiceStub(self.channel).ListNeighbors, pb.ListNeighborsRequest())
        self.sessions = {n.config.address: n.state == pb.SESSION_STATE_ESTABLISHED for n in neighbors.neighbors}
        self.blackholes, self.failure = set(), None
        self.generation = None
        # Subscribe first. No other process writes unicast during the snapshot.
        local = self.table(LOCAL)
        self.blackholes.update(k for k in local if k.startswith('bh '))
        self.record(connect=True, local=local, sessions=self.sessions)

        def consume():
            try:
                for e in events:
                    self.record(event=e.event_type, peer=e.peer_address, prefix=e.prefix, length=e.prefix_length)
                    if e.event_type in (1, 2, 3):
                        key = f'bh {e.prefix}/{e.prefix_length}'
                        if e.event_type == 2:
                            self.blackholes.discard(key)
                        else:
                            self.blackholes.add(key)
                    elif e.event_type in (11, 12):
                        self.sessions[e.peer_address] = e.event_type == 11
                    elif e.event_type == pb.BGP_EVENT_TYPE_STREAM_LAGGED:
                        self.failure = str(e)
            except grpc.RpcError as exc:
                self.failure = str(exc)
                self.record(disconnected=exc.code().name)
            else:
                self.failure = 'watch ended'
        self.reader = threading.Thread(target=consume, daemon=True)
        self.reader.start()
        return self.reconcile()

    def call(self, method, request):
        return method(request, timeout=5, metadata=self.metadata)

    def flow_rows(self, local, adv):
        request = pb.ListFlowSpecRequest(page_size=1000,
            received_peer_address=LOCAL if local else '', advertised_peer_address=adv)
        while True:
            response = self.call(self.rib.ListFlowSpecRoutes, request)
            assert response.received_view == local and response.advertised_view == bool(adv), response
            assert all(r.selected for r in response.received_routes)
            if local:
                yield from (r.route for r in response.received_routes)
            else:
                yield from response.routes
            if not response.next_page_token:
                return
            request.page_token = response.next_page_token

    def table(self, peer):
        local = peer == LOCAL
        adv = peer if not local else ''
        table = {}
        for r in self.flow_rows(local, adv):
            c, = r.components
            a, = r.actions
            assert c.type == 1 and not c.offset and a.HasField('traffic_rate') and r.peer_address == LOCAL, r
            assert r.afi_safi == (4 if ':' in c.prefix else 3) and len(r.extended_communities) == 1, r
            if local:
                assert r.injection_owner == self.owner and r.lease_remaining_ms > 0, r
                self.adopt(r.lease_generation)
            key = 'fs ' + c.prefix
            assert key not in table, r
            table[key] = a.traffic_rate.rate
        method = self.rib.ListReceivedRoutes if local else (
            self.rib.ListAdvertisedRoutes if adv else self.rib.ListBestRoutes)
        page = self.call(method, pb.ListRoutesRequest(neighbor_address=peer))
        assert not page.next_page_token
        for r in page.routes:
            key = f'bh {r.prefix}/{r.prefix_length}'
            assert BLACKHOLE in r.communities and key not in table, r
            if local:
                assert r.injection_owner == self.owner and r.lease_remaining_ms > 0, r
                self.adopt(r.lease_generation)
            table[key] = 666
        return table

    def adopt(self, generation):
        if self.generation is not None:
            assert self.generation == generation, 'lease changed within a connected run'
        self.generation = generation

    def mutate(self, key, value, expected, cut=False):
        kind, cidr = key.split()
        lease = pb.InjectionLease(owner=self.owner, lease_seconds=LEASE)
        delete = dict(owner=self.owner, allow_missing=True)
        if kind == 'fs':
            fields = dict(afi_safi=4 if ':' in cidr else 3, components=[dict(type=1, prefix=cidr)])
            if value is None:
                method, req = 'DeleteFlowSpec', pb.DeleteFlowSpecRequest(**fields, **delete)
            else:
                rule = pb.AddFlowSpecRequest(**fields, communities=[64512 << 16 | 1])
                rule.actions.add().traffic_rate.rate = value
                method, req = 'AddLeasedFlowSpec', pb.AddLeasedFlowSpecRequest(rule=rule, lease=lease)
        else:
            ip, length = cidr.split('/')
            fields = dict(prefix=ip, prefix_length=int(length))
            if value is None:
                method, req = 'DeletePath', pb.DeletePathRequest(**fields, **delete)
            else:
                path = pb.AddPathRequest(**fields, next_hop=LOCAL, communities=[BLACKHOLE, 0xffffff01])
                method, req = 'AddLeasedPath', pb.AddLeasedPathRequest(path=path, lease=lease)
        start = time.monotonic_ns()
        if cut:
            lose_reply((self.address, 50051), method, req, self.metadata)
            self.record(start=start, method=method, key=key, value=value, outcome='lost',
                        observed=self.table(LOCAL).get(key))
        else:
            reply = self.call(getattr(self.service, method), req)
            outcome = reply.outcome if value is None else reply.result.outcome
            if value is not None:
                self.adopt(reply.generation)
            self.record(start=start, method=method, key=key, value=value, outcome=outcome)
            assert outcome == expected, (key, reply, expected)
        return start

    def renew(self):
        reply = self.call(self.service.RenewLease, pb.RenewLeaseRequest(
            owner=self.owner, generation=self.generation, lease_seconds=LEASE))
        self.adopt(reply.generation)
        self.renew_at = time.monotonic() + LEASE / 3
        self.record(renewed=reply.lease_remaining_ms)

    def reconcile(self, wanted=None, *, stop=0, cut=0, duplicate=''):
        if wanted is not None:
            temp = self.file.with_suffix('.tmp')
            temp.write_text(json.dumps(wanted))
            temp.replace(self.file)
        wanted = json.loads(self.file.read_text())
        local = self.table(LOCAL)
        starts = {}
        for key in sorted(local.keys() - wanted.keys()):
            starts[key] = self.mutate(key, None, 1)
        for key, value in wanted.items():
            if local.get(key) != value:
                n = len(starts) + 1
                starts[key] = self.mutate(key, value, 2 if key in local else 1, n == cut)
                if n == stop:
                    print(json.dumps({'paused': starts}), flush=True)
                    sys.stdin.readline()  # Parent kills this process here.
                if n == cut and self.table(LOCAL).get(key) != value:
                    self.mutate(key, value, 1)
        if duplicate:
            self.mutate(duplicate, wanted[duplicate], 3)
        return starts

    def check(self, peers):
        wanted = json.loads(self.file.read_text())
        for peer in (LOCAL, '', *peers):
            actual = self.table(peer)
            if actual != wanted:
                return [peer, actual, wanted]
        assert not self.failure, self.failure
        # Every group checks both owners, so this runs well inside the lease.
        if time.monotonic() >= self.renew_at:
            self.renew()
        if self.blackholes != {k for k in wanted if k.startswith('bh ')} or self.sessions != dict.fromkeys(peers, True):
            return ['stream', sorted(self.blackholes), self.sessions]
        return None

    def rotate(self, token):
        try:
            self.table(LOCAL)
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.UNAUTHENTICATED, exc
            self.record(old_token=exc.code().name)
        else:
            raise AssertionError('old token still accepted')
        self.metadata = [('authorization', 'Bearer ' + token)]
        return self.table(LOCAL)


if __name__ == '__main__':
    client = Client(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
    for line in sys.stdin:
        op, args = json.loads(line)
        print(json.dumps(getattr(client, op)(**args)), flush=True)
    if client.channel:
        client.channel.close()
        client.reader.join(5)
