"""EVPN route events: ListEvpnEvents and the WatchEvents EVPN category.

The history has no per-event id, so it is synchronized by content: the full
retained sequence must be append-only and each live event must equal the
history row that carries it. Winners are checked against the sender oracle.
"""
from ipaddress import ip_address, ip_network
from struct import pack

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from layout import ip


def _rd(text):
    if text.startswith(('0x', '0X')):
        return bytes.fromhex(text[2:])
    admin, local = text.split(':')
    if '.' in admin:
        return pack('!BB4sH', 1, 0, ip_address(admin).packed, int(local))
    return pack('!HHI', 0, int(admin), int(local))


def _esi(text):
    raw = bytes.fromhex(text.replace(':', ''))
    assert len(raw) == 10, text
    return raw


def _tag(text):
    return 0xFFFFFFFF if text in ('MAX_ET', 'max_et', '4294967295') else int(text)


def evpn_key(e):
    """Rebuild the wire key `type:hex` from an EvpnRouteEntry."""
    rd = _rd(e.rd)
    if e.route_type == 1:
        return '1:' + (rd + _esi(e.esi) + pack('!I', _tag(e.ethernet_tag))).hex()
    if e.route_type == 2:
        mac = bytes.fromhex(e.mac.replace(':', ''))
        rawhop = ip_address(e.ip).packed if e.ip else b''
        return '2:' + (rd + pack('!I', _tag(e.ethernet_tag)) + b'\x30' + mac
                       + bytes([len(rawhop) * 8]) + rawhop).hex()
    if e.route_type == 3:
        rawhop = ip_address(e.ip).packed
        return '3:' + (rd + pack('!I', _tag(e.ethernet_tag)) + bytes([32]) + rawhop).hex()
    if e.route_type == 4:
        rawhop = ip_address(e.ip).packed
        return '4:' + (rd + _esi(e.esi) + bytes([32]) + rawhop).hex()
    if e.route_type == 5:
        net = ip_network(e.prefix)
        raw = net.network_address.packed
        return '5:' + (rd + pack('!I', _tag(e.ethernet_tag)) + bytes([net.prefixlen]) + raw).hex()
    raise ValueError(e.route_type)


def expected_fields(attrs):
    labels = attrs.get('labels', ())
    return dict(
        next_hop=attrs['nh'],
        as_path=tuple(attrs['path']),
        communities=tuple(sorted(attrs.get('comm', ()))),
        extended_communities=tuple(sorted(int(x, 16) for x in attrs.get('ext', ()))),
        label=labels[0] if labels else 0,
        label2=labels[1] if len(labels) > 1 else 0,
    )


def watch(channel):
    stream = rpc.EventServiceStub(channel).WatchEvents(
        pb.WatchEventsRequest(
            categories=[pb.EVENT_CATEGORY_EVPN],
            event_types=[pb.BGP_EVENT_TYPE_EVPN_ROUTE_ADDED,
                         pb.BGP_EVENT_TYPE_EVPN_ROUTE_WITHDRAWN,
                         pb.BGP_EVENT_TYPE_EVPN_ROUTE_BEST_CHANGED]),
        timeout=600)
    stream.initial_metadata()  # Response headers fence the subscription.
    return stream


class EvpnEvents:
    def __init__(self, s):
        self.history = rpc.EventServiceStub(s.channel).ListEvpnEvents
        self.stream = watch(s.channel)
        self.seen = []
        self.winners = {}
        self.why = None

    def recent(self):
        pages, token = [], ''
        while True:
            page = self.history(pb.ListEvpnEventsRequest(limit=256, page_token=token), timeout=5)
            pages.append(list(page.events))
            if not page.next_page_token:
                break
            token = page.next_page_token
        return [event for page in reversed(pages) for event in page]

    def apply(self, bgp):
        assert bgp.category == pb.EVENT_CATEGORY_EVPN, bgp
        assert bgp.afi_safi == pb.ADDRESS_FAMILY_L2VPN_EVPN, bgp
        assert not bgp.prefix and bgp.prefix_length == 0, bgp
        assert bgp.WhichOneof('payload') == 'evpn', bgp
        ev = bgp.evpn
        assert ev.event_type == bgp.event_type and ev.reason == bgp.summary, bgp
        assert ev.peer_address == bgp.peer_address, bgp
        assert ev.previous_peer_address == bgp.previous_peer_address, bgp
        assert ev.timestamp_unix_ms == bgp.timestamp_unix_ms, bgp
        has_route, has_prev = ev.HasField('route'), ev.HasField('previous_route')
        if ev.event_type == pb.BGP_EVENT_TYPE_EVPN_ROUTE_ADDED:
            assert has_route and not has_prev, ev
            key = evpn_key(ev.route)
            assert str(ev.route_type) == key.split(':')[0], (ev.route_type, key)
            assert key not in self.winners, ('EVPN added existing key', key)
            self.winners[key] = ev.route
        elif ev.event_type == pb.BGP_EVENT_TYPE_EVPN_ROUTE_WITHDRAWN:
            assert has_prev and not has_route, ev
            key = evpn_key(ev.previous_route)
            assert key in self.winners, ('EVPN withdrawn missing key', key)
            assert self.winners[key] == ev.previous_route, ('EVPN withdrawn payload', key)
            del self.winners[key]
        elif ev.event_type == pb.BGP_EVENT_TYPE_EVPN_ROUTE_BEST_CHANGED:
            assert has_route and has_prev, ev
            key, previous_key = evpn_key(ev.route), evpn_key(ev.previous_route)
            assert key == previous_key and key in self.winners, ('EVPN changed key', key, previous_key)
            assert self.winners[key] == ev.previous_route, ('EVPN previous best', key)
            self.winners[key] = ev.route
        else:
            raise AssertionError(('EVPN event type', ev.event_type))

    def check(self, lab, best, received, reference):
        _, ref_best = reference
        events = self.recent()
        assert events[:len(self.seen)] == self.seen, 'EVPN history rewritten or evicted'
        for event in events[len(self.seen):]:
            live = next(self.stream)
            assert live == event, ('EVPN live differs from history', live, event)
            self.apply(event)
            self.seen.append(event)
        want = {key: (peer, attrs) for (f, key), (peer, _, attrs) in ref_best.items()
                if f == 'evpn'}
        if set(want) != set(self.winners):
            self.why = ('EVPN winners', sorted(set(want) - set(self.winners)),
                        sorted(set(self.winners) - set(want)))
            return False
        stale = {ip(i) for i in lab.s.restarting}
        for key, (peer, attrs) in want.items():
            entry = self.winners[key]
            got = dict(
                next_hop=entry.next_hop,
                as_path=tuple(entry.as_path),
                communities=tuple(sorted(entry.communities)),
                extended_communities=tuple(sorted(entry.extended_communities)),
                label=entry.label,
                label2=entry.label2,
            )
            if entry.peer_address != peer or got != expected_fields(attrs) or \
                    entry.stale != (peer in stale):
                self.why = ('EVPN route', key, peer, entry.peer_address,
                            expected_fields(attrs), got, entry.stale, peer in stale)
                return False
        return True

    def close(self):
        self.stream.cancel()
