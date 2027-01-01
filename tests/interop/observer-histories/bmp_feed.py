"""RFC 7854, 8671 and 9069. Keep the primary live across a probe reconnect."""
import select
import socket
from struct import unpack

import wire
from layout import ip

# RFC 9069 Loc-RIB streamed families (configuration.md "Streamed families (v1)").
LOC_FAMILIES = {'v4', 'v6', 'vpn', 'vpn6'}
LOC_PAIRS = frozenset(wire.FAMILIES[f] for f in LOC_FAMILIES)


def unicast(routes):
    return {k: v for k, v in routes.items() if k[0] in ('v4', 'v6')}


class Collector:
    def __init__(self, s, port):
        self.peers = {ip(i): i for i in s.peers}
        self.listener = socket.create_server((s.host, port))
        self.listener.settimeout(10)
        self.conn = None

    def accept(self):
        if self.conn:
            self.conn.close()
        self.conn, _ = self.listener.accept()
        self.conn.settimeout(5)
        self.adj, self.loc, self.eor = {}, {}, set()
        self.loc_up = False
        assert self.message()[0] == 4, 'missing BMP Initiation'
        while self.eor != LOC_FAMILIES:
            self.apply(*self.message())

    def message(self):
        version, length, kind = unpack('!BIB', wire.exact(self.conn, 6))
        assert version == 3 and 6 <= length <= 1 << 20, (version, length)
        return kind, wire.exact(self.conn, length - 6)

    def apply(self, kind, body):
        if kind == 1:  # Statistics Report
            return
        assert kind in (0, 2, 3) and len(body) >= 42, (kind, len(body))
        ptype, flags = body[:2]
        if ptype == 3:
            assert not flags and body[2:26] == bytes(24)
            if kind == 3:
                assert not self.loc_up
                self.loc_up = True
                opens = wire._Reader(body[62:])
                pairs = []
                for _ in range(2):
                    opens.take(16)
                    size = opens.num(2)
                    assert opens.num() == 1
                    details = wire.parse_open(opens.take(size - 19), details=True)[-1]
                    pairs.append(set(details['family_pairs']))
                assert pairs[0] == pairs[1] == LOC_PAIRS, pairs
                return
            assert self.loc_up and kind == 0
            table, add = self.loc, False
        else:
            assert ptype == 0
            i = self.peers[socket.inet_ntoa(body[22:26])]
            if kind == 2:
                del self.adj[i]
                return
            if kind == 3:
                assert i not in self.adj, ('missing Peer Down', i)
                opens = wire._Reader(body[62:])
                caps = []
                for _ in range(2):
                    opens.take(16)
                    size = opens.num(2)
                    assert opens.num() == 1
                    caps.append(wire.parse_open(opens.take(size - 19))[3])
                self.adj[i] = ({}, {}, {}, 'v4' in caps[0] & caps[1])
                return
            before, post, after, add = self.adj[i]
            assert flags & 0x50 in (0, 0x40, 0x50), ('unexpected O/L', flags)
            table = after if flags & 0x10 else post if flags & 0x40 else before
        typ, data = wire.parse_msg(body[42:])
        assert typ == 2
        for f, prefix, pid, attrs in wire.parse_update(data, add):
            if ptype == 3:
                assert f in LOC_FAMILIES, ('loc_rib family outside v1 scope', f)
            if not prefix:
                if ptype == 3:
                    assert f not in self.eor
                    self.eor.add(f)
            elif attrs is None:
                table.pop((f, prefix, pid), None)
            else:
                table[f, prefix, pid] = attrs

    def drain(self):
        while select.select([self.conn], [], [], 0)[0]:
            self.apply(*self.message())

    def close(self):
        if self.conn:
            self.conn.close()
        self.listener.close()


class BMP:
    def __init__(self, s):
        self.live = Collector(s, s.bmp)
        self.probe = Collector(s, s.bmp + 1)

    def start(self):
        self.live.accept()
        self.probe.accept()

    def check(self, lab, best, received, reference):
        ref_received, ref_best = reference
        # Loc-RIB and post-policy Adj-RIB-In stream only v4, v6, vpn and vpn6.
        loc = {(f, k, 0): a for (f, k), (_, _, a) in ref_best.items() if f in LOC_FAMILIES}
        post = {}
        for (peer, f, k, pid), attrs in ref_received.items():
            if f in LOC_FAMILIES:
                post.setdefault(peer, {})[f, k, pid] = attrs
        for reader in (self.live, self.probe):
            reader.drain()
            if reader.adj.keys() != lab.peers.keys():
                self.why = 'Peer Up/Down', reader.adj.keys(), lab.peers.keys()
                return False
            if self.why_diff('loc_rib', loc, reader.loc):
                return False
            for i, (_, post_routes, _, _) in reader.adj.items():
                if self.why_diff(('rib_in_post', i), post.get(ip(i), {}), post_routes):
                    return False
        for i, (before, _, after, _) in self.live.adj.items():
            if self.why_diff(('rib_in_pre', i), lab.s.sent[i], before) or \
                    self.why_diff(('rib_out_post', i), lab.table[i], after):
                return False
            # Only retained unicast is rebuilt on a collector reconnect.
            if self.why_diff(('probe rib_in_pre', i), unicast(before),
                             unicast(self.probe.adj[i][0])):
                return False
        return True

    def why_diff(self, name, want, got):
        from tables import difference

        self.why = difference(name, want, got)
        return self.why

    def reconnect(self):
        self.probe.accept()
        self.probe.drain()
        assert self.probe.adj.keys() == self.live.adj.keys(), 'missing Peer Up replay'
        assert all(not after for _, _, after, _ in self.probe.adj.values()), 'unexpected Adj-RIB-Out replay'
        assert all(k[0] in ('v4', 'v6') for before, _, _, _ in self.probe.adj.values()
                   for k in before), 'unexpected non-unicast Adj-RIB-In replay'
        assert self.probe.loc == self.live.loc, 'incomplete Loc-RIB at EOR'

    def close(self):
        self.live.close()
        self.probe.close()
