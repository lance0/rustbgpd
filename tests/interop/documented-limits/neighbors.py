"""Neighbor limits: dynamic admission, ranges, prefix caps, Add-Path, queues, timers."""
import socket
import struct
import time
import rustbgpd_pb2 as pb
import wire
from lab import Lab, config, refused, until
def metric(d, name, **labels):
    for line in d.metrics().splitlines():
        if line == name or line.startswith((name + ' ', name + '{')):
            if all(f'{k}="{v}"' in line for k, v in labels.items()):
                return float(line.rsplit(None, 1)[1])
    return None
def state(d, addr):
    return d.service('Neighbor').GetNeighborState(pb.GetNeighborStateRequest(address=addr))
def ready(d, addr):
    until(lambda: state(d, addr).state == pb.SESSION_STATE_ESTABLISHED)
class Peer:
    def __init__(self, s, asn=65001, hold=90, families=('v4',), add=False):
        self.s, self.f = s, s.makefile('rb')
        s.sendall(wire.open_msg(asn, '127.0.0.1', families, add=add, hold=hold))
        self.open, ka = None, False
        while self.open is None or not ka:
            kind, body = self.recv()
            if kind == 3: raise AssertionError(f'BGP NOTIFICATION {body[:2].hex()}')
            if kind == 1:
                self.open = wire.parse_open(body, details=True); s.sendall(wire.msg(4))
            elif kind == 4: ka = True
    def recv(self, timeout=5):
        self.s.settimeout(timeout)
        head = self.f.read(19)
        if len(head) < 19: raise EOFError
        length = struct.unpack('!H', head[16:18])[0]
        body = self.f.read(length - 19)
        if len(body) < length - 19: raise EOFError
        return head[18], body
    def update(self, announce, withdraw=(), attrs=None, add=False):
        attrs = attrs or {'origin': 0, 'path': [65001], 'nh': '192.0.2.2'}
        self.s.sendall(wire.update('v4', announce, withdraw, attrs, add=add))
    def notification(self, timeout=5):
        while (msg := self.recv(timeout))[0] != 3: pass
        return msg[1]

    def close(self): self.f.close(); self.s.close()

def connect(src, rcvbuf=None, **kw):
    s = socket.socket()
    if rcvbuf: s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.bind((src, 0)); s.connect(('127.0.0.1', 1179))
    return Peer(s, **kw)

def dropped(src):
    try: connect(src)
    except (EOFError, OSError): return True
    return False

def raw_notification(s, timeout=5):
    s.settimeout(timeout); f = s.makefile('rb')
    while True:
        head = f.read(19); length = struct.unpack('!H', head[16:18])[0]
        body = f.read(length - 19)
        if head[18] == 3: return body

def dynamic(range_extra, group_extra, global_=''):
    return config(f'''[peer_groups.g]
families = ["ipv4_unicast"]
{group_extra}
[[dynamic_neighbors]]
prefix = "127.0.0.0/8"
peer_group = "g"
remote_asn = 65001
{range_extra}''', global_=global_)

def case_dynamic_limit():
    text = lambda limit: dynamic('', '', f'dynamic_neighbor_limit = {limit}')
    with Lab(text(1)) as d:
        assert metric(d, 'bgp_dynamic_neighbor_slots_limit') == 1
        p1 = connect('127.0.0.2'); ready(d, '127.0.0.2')
        assert (metric(d, 'bgp_dynamic_neighbor_slots_used'),
                metric(d, 'bgp_dynamic_neighbor_slots_headroom')) == (1, 0)
        assert dropped('127.0.0.3')
        until(lambda: metric(d, 'bgp_inbound_connections_dropped_total', reason='dynamic_limit') == 1)
        until(lambda: 'dynamic neighbor limit reached' in d.logs())
        assert metric(d, 'bgp_dynamic_neighbor_slots_used') == 1
        p1.close()
        until(lambda: metric(d, 'bgp_dynamic_neighbor_slots_used') == 0)
        assert metric(d, 'bgp_dynamic_neighbor_slots_headroom') == 1
        p2 = connect('127.0.0.3'); ready(d, '127.0.0.3')
        with d.unchanged():
            with refused('INVALID_ARGUMENT', 'dynamic_neighbor_limit must be greater than 0'):
                d.plan(text(0))
        assert d.reload(text(2)).outcome == 'complete'
        assert metric(d, 'bgp_dynamic_neighbor_slots_limit') == 2
        p3 = connect('127.0.0.4'); ready(d, '127.0.0.4')
        assert (metric(d, 'bgp_dynamic_neighbor_slots_used'),
                metric(d, 'bgp_dynamic_neighbor_slots_headroom')) == (2, 0)
        assert state(d, '127.0.0.3').state == pb.SESSION_STATE_ESTABLISHED
        p2.close(); p3.close()

def case_dynamic_ranges():
    def text(ranges):
        return config(f'''[peer_groups.wide]
families = ["ipv4_unicast"]
[peer_groups.narrow]
families = ["ipv4_unicast"]
{ranges}''')
    ranges = ('[[dynamic_neighbors]]\nprefix = "127.0.0.0/8"\npeer_group = "wide"\nremote_asn = 65001\n'
              '[[dynamic_neighbors]]\nprefix = "127.0.0.0/24"\npeer_group = "narrow"\nremote_asn = 65001')
    with Lab(text(ranges)) as d:
        ns = d.service('Neighbor'); p = connect('127.0.0.5'); ready(d, '127.0.0.5')
        st = state(d, '127.0.0.5')
        assert st.is_dynamic and (st.accepted_dynamic_range.prefix,
                                  st.accepted_dynamic_range.peer_group) == ('127.0.0.0/24', 'narrow')
        ns.DeleteDynamicNeighbor(pb.DeleteDynamicNeighborRequest(prefix='127.0.0.0/24'))
        assert state(d, '127.0.0.5').accepted_dynamic_range.peer_group == 'narrow'
        q = connect('127.0.0.6'); ready(d, '127.0.0.6')
        st = state(d, '127.0.0.6')
        assert (st.accepted_dynamic_range.prefix, st.accepted_dynamic_range.peer_group) == ('127.0.0.0/8', 'wide')
        add = lambda prefix: ns.AddDynamicNeighbor(pb.AddDynamicNeighborRequest(
            range=pb.DynamicNeighborRange(prefix=prefix, peer_group='narrow', remote_asn=65001)))
        add('127.0.0.0/24')
        with refused('ALREADY_EXISTS', 'dynamic range 127.0.0.0/24 already exists'):
            add('127.0.0.9/24')
        with d.unchanged():
            with refused('INVALID_ARGUMENT', 'duplicate effective prefix'):
                d.plan(text(ranges + '\n[[dynamic_neighbors]]\nprefix = "127.0.0.9/24"\npeer_group = "narrow"\nremote_asn = 65001'))
        p.close(); q.close()

def case_prefix_peer_group():
    def text(neighbor_extra=''):
        return config(f'''[peer_groups.g]
hold_time = 30
families = ["ipv4_unicast"]
max_prefixes_ipv4_unicast = 2
max_prefix_action = "block"
max_prefix_warning_percent = 50
[[neighbors]]
address = "127.0.0.2"
remote_asn = 65001
peer_group = "g"
{neighbor_extra}''')
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.2', 179)); srv.listen(1)
    try:
        with Lab(text()) as d:
            p = Peer(srv.accept()[0]); ready(d, '127.0.0.2')
            def row():
                return next(r for r in state(d, '127.0.0.2').inbound_prefix_limits
                            if (r.family, r.stage) == ('ipv4_unicast', 'accepted'))
            p.update([('198.51.100.0/24', 0), ('198.51.101.0/24', 0)])
            until(lambda: row().usage == 2)
            assert (row().limit, row().headroom, row().blocking) == (2, 0, False)
            assert metric(d, 'bgp_max_prefix_warning_total', peer='127.0.0.2',
                          family='ipv4_unicast', stage='accepted') == 1
            p.update([('198.51.102.0/24', 0)]); until(lambda: row().blocking)
            assert (row().usage, row().limit, row().headroom) == (2, 2, 0)
            assert row().reason == 'inbound_prefix_limit_reached'
            until(lambda: metric(d, 'bgp_max_prefix_blocked_total', peer='127.0.0.2',
                                 family='ipv4_unicast', stage='accepted') == 1)
            assert state(d, '127.0.0.2').prefixes_received == 2
            assert d.reload(text('max_prefixes_ipv4_unicast = 3\n')).outcome == 'complete'
            until(lambda: row().limit == 3)
            p.update([('198.51.102.0/24', 0)]); until(lambda: row().usage == 3)
            assert not row().blocking
            assert d.reload(text()).outcome == 'complete'
            until(lambda: row().limit == 2)
            assert (row().usage, row().headroom, row().blocking) == (3, 0, False)
            p.update([('198.51.103.0/24', 0)])
            until(lambda: row().blocking and row().usage == 3)
            p.update([], [('198.51.101.0/24', 0), ('198.51.102.0/24', 0)])
            until(lambda: row().usage == 1 and not row().blocking)
            p.update([('198.51.103.0/24', 0)]); until(lambda: row().usage == 2)
            assert not row().blocking; p.close()
    finally: srv.close()

def case_add_path_receive_max():
    text = dynamic('', 'add_path = { receive = true, receive_max = 2 }\nmax_prefix_action = "block"')
    shutdown = dynamic('', 'add_path = { receive = true, receive_max = 2 }\nmax_prefix_action = "shutdown"')
    with Lab(text) as d:
        p = connect('127.0.0.20', add=True); ready(d, '127.0.0.20')
        assert p.open[-1]['add_path']['v4'] == 1
        row = state(d, '127.0.0.20').paths_limits[0]
        assert (row.family, row.configured_receive_max, row.advertised_receive_max,
                row.received_receive_max) == ('ipv4_unicast', 2, 2, 0)
        assert not row.HasField('effective_send_limit')
        counters = dict(peer='127.0.0.20', family='ipv4_unicast')
        rib = lambda: metric(d, 'bgp_rib_prefixes', peer='127.0.0.20', family='ipv4_unicast')
        p.update([('198.51.100.0/24', 1), ('198.51.100.0/24', 2)], add=True)
        until(lambda: rib() == 2)
        p.update([('198.51.100.0/24', 3)], add=True)
        until(lambda: metric(d, 'bgp_add_path_receive_limit_attempts_total', action='block', **counters) == 1)
        assert rib() == 2
        p.update([('198.51.100.0/24', 3)], [('198.51.100.0/24', 1)], add=True)
        until(lambda: rib() == 2)
        p.update([], [('198.51.100.0/24', 3), ('198.51.100.0/24', 2)], add=True)
        until(lambda: rib() == 0)
        assert d.reload(shutdown).outcome == 'complete'
        p.update([('198.51.100.0/24', 1), ('198.51.100.0/24', 2), ('198.51.100.0/24', 3)], add=True)
        body = p.notification(); assert body[:2] == b'\x06\x01', body[:2].hex()
        until(lambda: metric(d, 'bgp_add_path_receive_limit_attempts_total', action='shutdown', **counters) == 1)
        for stage in ('received', 'accepted'):
            assert metric(d, 'bgp_max_prefix_exceeded_total', stage=stage, **counters) in (None, 0.0)
        assert metric(d, 'bgp_max_prefix_exceeded_total', peer='127.0.0.20',
                      family='aggregate', stage='accepted') in (None, 0.0)
        until(lambda: state(d, '127.0.0.20').admin_state == pb.NEIGHBOR_ADMIN_STATE_MAX_PREFIX_LATCHED)
        p.close()

def case_slow_peer_queue():
    text = dynamic('', 'slow_peer_threshold_pct = 1\nslow_peer_duration = 1\nslow_peer_isolation = true')
    text = text.replace('remote_asn = 65001', 'remote_asn = 0')
    with Lab(text) as d:
        sender = connect('127.0.0.30'); receiver = connect('127.0.0.31', rcvbuf=2048, asn=65002)
        ready(d, '127.0.0.30'); ready(d, '127.0.0.31')
        base = [(65000, 1, i) for i in range(299)]
        for i in range(500):
            attrs = {'origin': 0, 'path': [65001], 'nh': '192.0.2.2', 'large': base + [(65000, 2, i)]}
            sender.update([(f'10.{i//250}.{i%250}.0/24', 0)], attrs=attrs)
        until(lambda: metric(d, 'bgp_peer_slow', peer='127.0.0.31') == 1, timeout=10)
        assert state(d, '127.0.0.31').slow_peer
        assert metric(d, 'bgp_peer_outbound_writer_bytes', peer='127.0.0.31') > 0
        until(lambda: 'peer flagged slow' in d.logs())
        receiver.s.settimeout(0.2)
        try:
            while receiver.s.recv(65536): pass
        except TimeoutError: pass
        until(lambda: metric(d, 'bgp_peer_slow', peer='127.0.0.31') == 0, timeout=10)
        assert not state(d, '127.0.0.31').slow_peer
        sender.close(); receiver.close()

def case_session_timers():
    peers = '\n'.join(f'''[[neighbors]]
address = "127.0.0.{40+i}"
remote_asn = 65001
peer_group = "g"
hold_time = 3
min_hold_time = 3''' for i in range(2))
    with Lab(config(f'''[peer_groups.g]
families = ["ipv4_unicast"]
{peers}''')) as d:
        s = socket.socket(); s.bind(('127.0.0.40', 0)); s.connect(('127.0.0.1', 1179))
        s.sendall(wire.open_msg(65001, '127.0.0.1', ('v4',), False, hold=0))
        assert raw_notification(s)[:2] == b'\x02\x06'; s.close()
        until(lambda: metric(d, 'bgp_notifications_sent_total', peer='127.0.0.40', code='2', subcode='6') == 1)
        p = connect('127.0.0.41', hold=3); ready(d, '127.0.0.41')
        started = time.monotonic(); body = p.notification(timeout=6); elapsed = time.monotonic() - started
        assert body[:2] == b'\x04\x00', body[:2].hex()
        assert 2.0 <= elapsed <= 5.5, elapsed
        until(lambda: metric(d, 'bgp_notifications_sent_total', peer='127.0.0.41', code='4', subcode='0') == 1)
        st = state(d, '127.0.0.41')
        assert st.state == pb.SESSION_STATE_IDLE and 'Hold Timer Expired' in st.last_error
        p.close()
