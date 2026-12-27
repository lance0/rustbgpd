"""RPKI cache leaves and returns with different data for one input route."""

import socket
import threading

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from rs_config_render_rpki_export import RtrCache

PREFIX = '192.0.2.254/32'
ADDRESS = '192.0.2.254'
ORIGIN = 65100
NO_ADVERTISE = 0xFFFFFF02
FILLER = '192.0.2.128'
PEER = '127.0.0.92'

EXPECTED = {
    'valid': 'valid',
    'wrong_origin': 'invalid',
    'max_length': 'invalid',
    'uncovered': 'not_found',
}
ROAS = {
    'valid': [(ADDRESS, 32, 32, ORIGIN)],
    'wrong_origin': [(ADDRESS, 32, 32, ORIGIN + 1)],
    'max_length': [(ADDRESS, 31, 31, ORIGIN)],
    'uncovered': [],
}


class Cache(RtrCache):
    """The shared RTR cache, with a short retry and explicit reconnection."""

    def __init__(self):
        self.closed = False
        self.retry = 1
        super().__init__([])

    def accept(self):
        self.listener.settimeout(0.1)
        while not self.closed:
            try:
                stream, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self.session, args=(stream,), daemon=True).start()

    def leave(self):
        with self.lock:
            sessions = list(self.sessions)
            self.sessions.clear()
        for stream, _ in sessions:
            try:
                stream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            stream.close()

    def replace(self, roas):
        self.leave()
        self.publish(roas)

    def close(self):
        self.closed = True
        self.leave()
        self.listener.close()


class Part:
    kinds = tuple(EXPECTED)

    def __init__(self):
        self.cache = Cache()
        self.expected = 'not_found'
        self.generation = 0

    def config(self):
        return f'''
[rpki]
local_revalidation = true

[[rpki.cache_servers]]
address = "127.0.0.1:{self.cache.port}"
refresh_interval = 2
retry_interval = 1
expire_interval = 600

[policy.definitions.validation-route-observe]
default_action = "permit"
[[policy.definitions.validation-route-observe.statements]]
match_rpki_validation = "invalid"
action = "permit"

[[neighbors]]
address = "{PEER}"
remote_asn = 64512
families = ["ipv4_unicast"]
graceful_restart = false
import_policy_chain = ["validation-route-observe"]
export_policy_chain = ["silent"]
'''

    def attrs(self):
        return dict(origin=0, path=[ORIGIN], lp=100, nh='192.0.2.92',
                    comm=[NO_ADVERTISE])

    def act(self, lab, kind, n):
        self.generation += 1
        rows = list(ROAS[kind])
        # A non-covering ROA makes every replacement a different cache image,
        # without changing the state of our route.
        rows.append((FILLER, 32, 32, 100000 + self.generation * 4096 + n % 4096))
        self.expected = EXPECTED[kind]
        self.cache.replace(rows)

    def restore(self, lab):
        lab.peers[92].put('v4', PREFIX, self.attrs())

    def check(self, lab):
        # Some changes leave the route's state as it was, so wait for the data too.
        state, = rpc.RpkiServiceStub(lab.ch).ListCaches(
            pb.ListRpkiCachesRequest(), timeout=2).caches
        assert state.accepted.serial == len(self.cache.tables) - 1, state
        rib = rpc.RibServiceStub(lab.ch)
        page = rib.ListReceivedRoutes(pb.ListRoutesRequest(
            neighbor_address=PEER, prefix_filter=ADDRESS,
            prefix_filter_length=32), timeout=2)
        rows = [r for r in page.routes
                if r.peer_address == PEER and r.prefix == ADDRESS and r.prefix_length == 32]
        assert len(rows) == 1, rows
        assert rows[0].validation_state == self.expected, rows[0]
        for index, peer in lab.peers.items():
            assert all(key[1] != PREFIX for key in peer.table), (index, peer.table)

    def watch(self, i, f, k, a):
        assert k != PREFIX, ('validation route exported', i, f, k, a)

    def close(self):
        self.cache.close()
