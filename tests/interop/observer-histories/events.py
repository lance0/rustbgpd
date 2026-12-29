"""Rebuild Loc-RIB identities. Route events are invalidations, not attributes."""
import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from tables import attributes, difference, key, walk


def watch(channel):
    stream = rpc.EventServiceStub(channel).WatchEvents(
        pb.WatchEventsRequest(categories=[pb.EVENT_CATEGORY_ROUTE]), timeout=60)
    stream.initial_metadata()  # Response headers fence the subscription.
    return stream


class Events:
    def __init__(self, s):
        self.channel = s.channel
        self.history = rpc.RibServiceStub(s.channel).ListRouteEvents
        self.stream = watch(s.channel)
        self.cursor = 0
        self.winners, self.attrs = {}, {}
        self.changed = set()
        self.filtered = []
        self.slow_channel = None
        self.target = f'unix://{s.grpc}'

    def recent(self, limit=4096):
        return self.history(pb.ListRouteEventsRequest(limit=limit), timeout=5).events

    def apply(self, e):
        assert e.event_id == self.cursor + 1, ('route event gap', self.cursor, e)
        self.cursor = e.event_id
        # Route events are unicast only; no VPN, labeled-unicast, EVPN or RTC
        # event may appear in this stream.
        assert e.afi_safi in (pb.ADDRESS_FAMILY_IPV4_UNICAST,
                              pb.ADDRESS_FAMILY_IPV6_UNICAST), e
        assert (e.afi_safi == pb.ADDRESS_FAMILY_IPV6_UNICAST) == (':' in e.prefix), e
        k = key(e)[:2]
        if e.event_type == pb.ROUTE_EVENT_TYPE_POLICY_FILTERED:
            assert e.target_peer_address and e.reason == 'policy_denied', e
            self.filtered.append(f'{e.prefix}/{e.prefix_length}')
            return
        if e.event_type == pb.ROUTE_EVENT_TYPE_WITHDRAWN:
            assert self.winners.pop(k) == (e.previous_peer_address, e.path_id), e
        else:
            assert e.event_type in (pb.ROUTE_EVENT_TYPE_ADDED, pb.ROUTE_EVENT_TYPE_BEST_CHANGED), e
            assert (k in self.winners) == (e.event_type == pb.ROUTE_EVENT_TYPE_BEST_CHANGED), e
            if k in self.winners:
                assert self.winners[k][0] == e.previous_peer_address, e
            self.winners[k] = e.peer_address, e.path_id
        self.changed.add(k)

    def disconnect(self):
        self.stream.cancel()

    def resume(self):
        self.stream = watch(self.channel)
        # The driver has stopped writes with one change in the disconnected
        # interval. Read past the saved ID, not from the start of the ring.
        previous = self.cursor
        for event in self.recent():
            if event.event_id > self.cursor:
                self.apply(event)
        assert self.cursor > previous, 'missing backfill'

    def check(self, lab, best, received, reference):
        for event in self.recent(512):
            if event.event_id > self.cursor:
                live = next(self.stream)
                assert live.route == event and live.category == pb.EVENT_CATEGORY_ROUTE, (live, event)
                assert live.event_type == event.event_type and live.prefix == event.prefix, live
                assert live.afi_safi == event.afi_safi, live
                self.apply(live.route)
        unicast = {k[1] for i in lab.s.sent for k in lab.s.sent[i] if k[0] in ('v4', 'v6')}
        assert set(self.filtered) <= unicast, ('route event for a non-unicast prefix', self.filtered)
        want = {key(r)[:2]: (r.peer_address, r.path_id) for r in best}
        self.why = difference('winner', want, self.winners)
        if self.why:
            return False
        # Refresh only keys named by events. An attribute-only replacement
        # must invalidate the old cached value even if the winner is unchanged.
        snapshot = {key(r)[:2]: attributes(r) for r in best}
        for k in self.changed:
            if k in snapshot:
                self.attrs[k] = snapshot[k]
            else:
                self.attrs.pop(k, None)
        self.changed.clear()
        self.why = difference('missing attribute event', snapshot, self.attrs)
        return not self.why

    def start_slow(self):
        self.slow_channel = grpc.insecure_channel(self.target, options=[
            ('grpc.default_authority', 'localhost'), ('grpc.use_local_subchannel_pool', 1),
            ('grpc.http2.bdp_probe', 0), ('grpc.http2.lookahead_bytes', 65536)])
        self.slow = watch(self.slow_channel)
        self.saved = self.cursor

    def finish_slow(self, rib):
        history = self.recent()
        assert len(history) == 4096 and history[0].event_id > self.saved + 1, 'cursor did not expire'
        last, skipped, warnings = self.saved, 0, 0
        assert last < self.cursor
        tail = None
        while last < self.cursor:
            event = next(self.slow)
            if event.event_type == pb.BGP_EVENT_TYPE_STREAM_LAGGED:
                assert event.stream_lag.source_category == pb.EVENT_CATEGORY_ROUTE
                assert event.stream_lag.missed_count > 0
                skipped += event.stream_lag.missed_count
                warnings += 1
            else:
                assert event.route.event_id == last + skipped + 1, ('silent gap', last, skipped, event)
                tail = event.route
                last, skipped = tail.event_id, 0
        assert warnings and tail == history[-1], 'missing lag signal or wrong live tail'
        self.slow.cancel()
        # The saved event is no longer retained. Subscribe before taking a new
        # snapshot, compare with the uninterrupted cache, then follow live again.
        self.disconnect()
        self.stream = watch(self.channel)
        rows = walk(rib.ListBestRoutes)
        assert self.attrs == {key(r)[:2]: attributes(r) for r in rows}
        assert self.winners == {key(r)[:2]: (r.peer_address, r.path_id) for r in rows}

    def close(self):
        self.disconnect()
        if self.slow_channel:
            self.slow_channel.close()
