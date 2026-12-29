#!/usr/bin/env python3
"""Offline checks for EVPN live/history comparisons and bounded stream reads."""

import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "everything-on"))

PB = types.ModuleType("rustbgpd_pb2")
PB.EVENT_CATEGORY_EVPN = 1
PB.ADDRESS_FAMILY_L2VPN_EVPN = 2
PB.BGP_EVENT_TYPE_EVPN_ROUTE_ADDED = 3
PB.BGP_EVENT_TYPE_EVPN_ROUTE_WITHDRAWN = 4
PB.BGP_EVENT_TYPE_EVPN_ROUTE_BEST_CHANGED = 5


class WatchEventsRequest:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class ListEvpnEventsRequest(WatchEventsRequest):
    pass


PB.WatchEventsRequest = WatchEventsRequest
PB.ListEvpnEventsRequest = ListEvpnEventsRequest
RPC = types.ModuleType("rustbgpd_pb2_grpc")

with mock.patch.dict(sys.modules, {"rustbgpd_pb2": PB, "rustbgpd_pb2_grpc": RPC}):
    sys.modules.pop("evpn_events", None)
    import evpn_events  # noqa: E402

evpn_events.pb = PB
evpn_events.rpc = RPC


class Route:
    def __init__(self, route_type, **fields):
        self.route_type = route_type
        self.__dict__.update(fields)


class EvpnPayload:
    def __init__(self, route):
        self.event_type = PB.BGP_EVENT_TYPE_EVPN_ROUTE_ADDED
        self.reason = "evpn-added"
        self.peer_address = "127.83.0.7"
        self.previous_peer_address = ""
        self.timestamp_unix_ms = 1234
        self.route = route
        self.route_type = route.route_type if route else 0
        self._has_route = route is not None
        self._has_previous = False

    def HasField(self, name):
        return {"route": self._has_route, "previous_route": self._has_previous}[name]


class Event:
    def __init__(self, route):
        self.category = PB.EVENT_CATEGORY_EVPN
        self.afi_safi = PB.ADDRESS_FAMILY_L2VPN_EVPN
        self.event_type = PB.BGP_EVENT_TYPE_EVPN_ROUTE_ADDED
        self.prefix = ""
        self.prefix_length = 0
        self.peer_address = "127.83.0.7"
        self.previous_peer_address = ""
        self.timestamp_unix_ms = 1234
        self.summary = "evpn-added"
        self.evpn = EvpnPayload(route)

    def WhichOneof(self, name):
        return "evpn" if name == "payload" else None


class FakeRpcError(Exception):
    pass


class FakeStream:
    def __init__(self, events=(), block=False):
        self.events = list(events)
        self.block = block
        self.released = threading.Event()
        self.cancelled = False
        self.timeout = None

    def initial_metadata(self):
        return ()

    def __iter__(self):
        return self

    def __next__(self):
        if self.events:
            return self.events.pop(0)
        if self.block:
            while not self.released.wait(0.01):
                pass
            raise FakeRpcError("cancelled")
        raise StopIteration

    def cancel(self):
        self.cancelled = True
        self.released.set()


class FakeStub:
    def __init__(self, stream, events):
        self.stream = stream
        self.events = events

    def WatchEvents(self, request, timeout):
        self.stream.timeout = timeout
        return self.stream

    def ListEvpnEvents(self, request, timeout):
        return types.SimpleNamespace(events=list(self.events), next_page_token="")


class FakeLab:
    def __init__(self, deadline):
        self.deadline = deadline
        self.args = types.SimpleNamespace(full=False)
        self.s = types.SimpleNamespace(restarting=set())


def route_and_attrs(route_type):
    if route_type == 2:
        route = Route(
            2,
            rd="65000:3",
            esi="00:00:00:00:00:00:00:00:00:00",
            ethernet_tag="3",
            mac="02:00:00:00:00:03",
            ip="192.0.2.3",
            prefix="",
            gateway="",
            label=100,
            label2=0,
            next_hop="192.0.2.7",
            as_path=[65400],
            communities=[],
            extended_communities=[0x0002FDE800000001],
            peer_address="127.83.0.7",
            stale=False,
        )
        attrs = dict(
            esi="00" * 10,
            nh="192.0.2.7",
            path=[65400],
            comm=[],
            ext=["0002fde800000001"],
            labels=[100],
        )
    else:
        route = Route(
            5,
            rd="65000:5",
            esi="00:00:00:00:00:00:00:00:00:00",
            ethernet_tag="5",
            mac="",
            ip="",
            prefix="10.5.6.0/24",
            gateway="0.0.0.0",
            label=100,
            label2=0,
            next_hop="192.0.2.7",
            as_path=[65400],
            communities=[],
            extended_communities=[0x0002FDE800000001],
            peer_address="127.83.0.7",
            stale=False,
        )
        attrs = dict(
            esi="00" * 10,
            gw="0.0.0.0",
            nh="192.0.2.7",
            path=[65400],
            comm=[],
            ext=["0002fde800000001"],
            labels=[100],
        )
    return route, attrs


class EvpnEventTests(unittest.TestCase):
    def events(self, stream, history):
        stub = FakeStub(stream, history)
        rpc = types.SimpleNamespace(EventServiceStub=lambda channel: stub)
        session = types.SimpleNamespace(channel=object())
        previous_rpc = evpn_events.rpc
        evpn_events.rpc = rpc
        self.addCleanup(setattr, evpn_events, "rpc", previous_rpc)
        return evpn_events.EvpnEvents(session)

    def reference(self, route, attrs):
        key = evpn_events.evpn_key(route)
        return None, {("evpn", key): ("127.83.0.7", 0, attrs)}

    def check_route(self, route, attrs):
        event = Event(route)
        stream = FakeStream([event])
        observed = self.events(stream, [event])
        self.assertTrue(observed.check(FakeLab(time.monotonic() + 1), [], None,
                                       self.reference(route, attrs)))
        self.assertEqual(stream.timeout, evpn_events.STREAM_LIFETIME_SECONDS)
        return observed, stream

    def test_routes_match_the_sender_esi_and_gateway(self):
        for route_type in (2, 5):
            route, attrs = route_and_attrs(route_type)
            observed, _stream = self.check_route(route, attrs)
            observed.close()

    def test_corrupted_type2_and_type5_esi_are_rejected(self):
        for route_type in (2, 5):
            route, attrs = route_and_attrs(route_type)
            route.esi = "00:00:00:00:00:00:00:00:00:01"
            with self.subTest(route_type=route_type):
                event = Event(route)
                stream = FakeStream([event])
                events = self.events(stream, [event])
                self.assertFalse(events.check(
                    FakeLab(time.monotonic() + 1), [], None, self.reference(route, attrs)))
                self.assertIn("esi", repr(events.why))
                events.close()

    def test_corrupted_type5_gateway_is_rejected(self):
        route, attrs = route_and_attrs(5)
        route.gateway = "192.0.2.99"
        event = Event(route)
        stream = FakeStream([event])
        events = self.events(stream, [event])
        self.assertFalse(events.check(
            FakeLab(time.monotonic() + 1), [], None, self.reference(route, attrs)))
        self.assertIn("gateway", repr(events.why))
        events.close()

    def test_blocked_live_read_stops_at_the_lab_deadline(self):
        route, attrs = route_and_attrs(2)
        event = Event(route)
        stream = FakeStream([], block=True)
        events = self.events(stream, [event])
        lab = FakeLab(time.monotonic() + 0.05)
        result = {}

        def run():
            try:
                result["value"] = events.check(lab, [], None, self.reference(route, attrs))
            except Exception as error:
                result["error"] = error

        worker = threading.Thread(target=run, daemon=True)
        started = time.monotonic()
        worker.start()
        worker.join(0.5)
        if worker.is_alive():
            stream.released.set()
            self.fail("EVPN live read ignored the lab deadline")
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertIsInstance(result.get("error"), TimeoutError)
        self.assertTrue(stream.cancelled)


if __name__ == "__main__":
    unittest.main()
