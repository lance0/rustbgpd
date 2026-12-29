"""A leased unicast and FlowSpec controller, with two different subscribers."""


import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
import model
from daemon import until
from network import ip
from receiver import Receiver, wire

OWNER = 'controller'


def decode(peer, body):
    packet = wire._Reader(body)
    withdrawn, fields = packet.block(2), packet.block(2)
    if not withdrawn and not packet and fields:
        Receiver.update(peer, body)
        return
    for f, k, pid, a in wire.parse_update(body):
        if a:
            assert k.startswith('198.51.'), ('unexpected export', k, a)
            peer.table[f, k, pid] = a
        else:
            peer.table.pop((f, k, pid), None)


class Part:
    kinds = ('path_add', 'path_change', 'path_withdraw', 'flow_add', 'flow_change', 'flow_withdraw',
             'renew', 'lease_expire')
    peers = {31: (64512, ['v4', 3]), 32: (64512, ['v4'])}

    def __init__(self):
        self.paths, self.flows = {0: self.path(0, 1)}, {0: model.rule(0)}
        self.seconds = 120

    def config(self):
        return '''[[neighbors]]
address = "127.0.0.31"
remote_asn = 64512
families = ["ipv4_unicast", "ipv4_flowspec"]
[[neighbors]]
address = "127.0.0.32"
remote_asn = 64512
families = ["ipv4_unicast"]
'''

    def path(self, k, n):
        return pb.AddPathRequest(prefix=f'198.51.{100+k}.0', prefix_length=24, next_hop='192.0.2.10',
                                 as_path=[65100], origin=n % 3, local_pref=100 + n % 90, med=n % 1000,
                                 communities=[64512 << 16 | (1 + n % 99)])

    def add(self, lab, r):
        inj = rpc.InjectionServiceStub(lab.ch)
        lease = pb.InjectionLease(owner=OWNER, lease_seconds=self.seconds)
        if isinstance(r, pb.AddPathRequest):
            reply = inj.AddLeasedPath(pb.AddLeasedPathRequest(path=r, lease=lease), timeout=2)
        else:
            reply = inj.AddLeasedFlowSpec(pb.AddLeasedFlowSpecRequest(rule=r, lease=lease), timeout=2)
        assert reply.result.outcome and (not self.gen or self.gen == reply.generation), reply
        self.gen = reply.generation

    def restore(self, lab):
        self.gen = None
        for r in [*self.paths.values(), *self.flows.values()]:
            self.add(lab, r)

    def act(self, lab, kind, n):
        inj = rpc.InjectionServiceStub(lab.ch)
        if kind in ('renew', 'lease_expire'):
            if not self.gen:
                self.paths[0] = self.path(0, n)
                self.add(lab, self.paths[0])
            self.seconds = 5 if kind == 'lease_expire' else 60
            reply = inj.RenewLease(pb.RenewLeaseRequest(owner=OWNER, generation=self.gen,
                                                       lease_seconds=self.seconds), timeout=2)
            assert reply.generation == self.gen and 0 < reply.lease_remaining_ms <= self.seconds * 1000
            if kind == 'lease_expire':
                until(lambda: not inj.ListInjectionLeases(pb.ListInjectionLeasesRequest(), timeout=2).leases, 7)
                self.paths.clear()
                self.flows.clear()
                self.gen, self.seconds = None, 120
            return
        family, op = kind.split('_')
        table = self.paths if family == 'path' else self.flows
        k = sorted(table)[n % len(table)] if table and op != 'add' else n % 4
        if k not in table or op != 'withdraw':
            table[k] = self.path(k, n) if family == 'path' else model.rule(k * 4, int(table.get(k) == model.rule(k * 4)))
            self.add(lab, table[k])
        if op == 'withdraw':
            r = table.pop(k)
            if family == 'path':
                reply = inj.DeletePath(pb.DeletePathRequest(prefix=r.prefix, prefix_length=24, owner=OWNER), timeout=2)
            else:
                reply = inj.DeleteFlowSpec(pb.DeleteFlowSpecRequest(afi_safi=3, components=r.components,
                                                                   owner=OWNER), timeout=2)
            assert reply.outcome == 1, reply

    def check(self, lab):
        inj, rib = rpc.InjectionServiceStub(lab.ch), rpc.RibServiceStub(lab.ch)
        leases = inj.ListInjectionLeases(pb.ListInjectionLeasesRequest(), timeout=2).leases
        assert [(r.owner, r.generation, r.lease_seconds) for r in leases if r.lease_remaining_ms] == (
            [(OWNER, self.gen, self.seconds)] if self.gen else []), leases
        page = inj.ListLeasedKeys(pb.ListLeasedKeysRequest(owner=OWNER), timeout=2)
        paths = {r.prefix for r in self.paths.values()}
        flows = {model.key(r): r for r in self.flows.values()}
        assert all(r.generation == self.gen and r.lease_remaining_ms for r in page.keys)
        assert {r.path.prefix for r in page.keys if r.HasField('path')} == paths
        assert {model.key(r.flow_spec) for r in page.keys if r.HasField('flow_spec')} == flows.keys()
        expected = {('v4', r.prefix + '/24', 0): dict(origin=r.origin, path=[65100], nh=r.next_hop,
                    lp=r.local_pref, med=r.med, comm=list(r.communities)) for r in self.paths.values()}
        for i in (32, 31):
            if i == 31:
                expected.update({k: model.attrs(r) for k, r in flows.items()})
            assert lab.peers[i].table == expected, (i, lab.peers[i].table, expected)
        for method, addr in [(rib.ListBestRoutes, ''), (rib.ListReceivedRoutes, '0.0.0.0')]:
            rows = method(pb.ListRoutesRequest(neighbor_address=addr), timeout=2).routes
            local = [r for r in rows if r.peer_address == '0.0.0.0']
            assert {r.prefix for r in local} == paths, local
            assert all(r.injection_owner == OWNER and r.lease_generation == self.gen for r in local), local
        for addr in ('', ip(31)):
            page = rib.ListFlowSpecRoutes(pb.ListFlowSpecRequest(afi_safi=3, advertised_peer_address=addr, page_size=1000), timeout=2)
            assert {model.key(r) for r in page.routes} == flows.keys(), page
            for row in page.routes:
                model.check_row(flows[model.key(row)], row)
