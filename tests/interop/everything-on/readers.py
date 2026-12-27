"""Live gNMI, event-stream and MRT readers for the everything-on lab.

gNMI and WatchEvents use the daemon's local Unix socket; no TLS or extra
listener config is needed. The runner restarts Readers after a daemon restart.
The MRT check is separate and runs on demand at the end of a history.
"""

import gzip
import json
import os
import struct
import threading
from collections import Counter
from pathlib import Path

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc

from github.com.openconfig.gnmi.proto.gnmi import gnmi_pb2, gnmi_pb2_grpc

MRT_DIR = "mrt"
_STATES = {"IDLE", "CONNECT", "ACTIVE", "OPENSENT", "OPENCONFIRM", "ESTABLISHED"}
_WATCHES = (
    ("route+session", (pb.EVENT_CATEGORY_ROUTE, pb.EVENT_CATEGORY_SESSION)),
    ("policy", (pb.EVENT_CATEGORY_POLICY,)),
    ("evpn", (pb.EVENT_CATEGORY_EVPN,)),
)


def _target(s):
    path = str(s.grpc)
    return path if path.startswith("unix:") else f"unix://{path}"


def config(s):
    """TOML snippet enabling on-demand MRT dumps (restart-required section)."""
    root = Path(s.root)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    out = root / MRT_DIR
    out.mkdir(mode=0o700, exist_ok=True)
    os.chmod(out, 0o700)
    return (f"[mrt]\noutput_dir = {json.dumps(str(out))}\ndump_interval = 86400\n"
            'compress = true\nfile_prefix = "rib"\nmax_files = 8\n')


def _session_path():
    elems = [("network-instances", {}), ("network-instance", {"name": "DEFAULT"}),
             ("protocols", {}), ("protocol", {"identifier": "BGP", "name": "BGP"}),
             ("bgp", {}), ("neighbors", {}), ("neighbor", {"neighbor-address": "*"}),
             ("state", {}), ("session-state", {})]
    return gnmi_pb2.Path(elem=[gnmi_pb2.PathElem(name=n, key=k) for n, k in elems])


def _neighbor(path):
    for elem in path.elem:
        if elem.name == "neighbor" and "neighbor-address" in elem.key:
            return elem.key["neighbor-address"]
    return None


def _leaf_value(value):
    which = value.WhichOneof("value")
    if which in ("json_val", "json_ietf_val"):
        parsed = json.loads(bytes(getattr(value, which)).decode())
    elif which == "string_val":
        return value.string_val
    else:
        return None
    return parsed if isinstance(parsed, str) else None


class Readers:
    def __init__(self, s):
        self.s = s
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._calls = set()
        self._active = {name: False for name, _ in _WATCHES}
        self._gnmi_synced = False
        self._gnmi_states = {}
        self.counts = Counter()
        self.lagged = 0
        self.error = ""
        self.channel = grpc.insecure_channel(_target(s), options=[
            ("grpc.default_authority", "localhost"),
            ("grpc.use_local_subchannel_pool", 1)])
        self._threads = [threading.Thread(target=self._gnmi_loop, daemon=True)]
        for name, categories in _WATCHES:
            self._threads.append(threading.Thread(
                target=self._watch_loop, args=(name, categories), daemon=True))
        for thread in self._threads:
            thread.start()

    def _fail(self, message):
        with self._lock:
            self.error = message

    def _gnmi_loop(self):
        try:
            stub = gnmi_pb2_grpc.gNMIStub(self.channel)
            request = gnmi_pb2.SubscribeRequest(subscribe=gnmi_pb2.SubscriptionList(
                subscription=[gnmi_pb2.Subscription(
                    path=_session_path(), mode=gnmi_pb2.SubscriptionMode.ON_CHANGE)],
                mode=gnmi_pb2.SubscriptionList.Mode.STREAM))
            call = stub.Subscribe(iter([request]))
            with self._lock:
                self._calls.add(call)
            for response in call:
                kind = response.WhichOneof("response")
                if kind == "sync_response":
                    with self._lock:
                        want = {f"127.83.0.{i}" for i in range(1, self.s.n + 1)}
                        states = self._gnmi_states
                        assert set(states) == want, f"gNMI snapshot has {len(states)} peers"
                        bad = {k: v for k, v in states.items() if v not in _STATES}
                        assert not bad, f"gNMI snapshot bad states: {bad}"
                        self._gnmi_synced = True
                elif kind == "update":
                    with self._lock:
                        for update in response.update.update:
                            key, value = _neighbor(update.path), _leaf_value(update.val)
                            if key is not None and value is not None:
                                self._gnmi_states[key] = value
                        for path in response.update.delete:
                            key = _neighbor(path)
                            if key is not None:
                                self._gnmi_states.pop(key, None)
        except grpc.RpcError as exc:
            if not self._stop.is_set():
                self._fail(f"gNMI: {exc.code().name}: {exc.details()}")
        except Exception as exc:  # noqa: BLE001 - reported through check()
            if not self._stop.is_set():
                self._fail(f"gNMI: {exc}")
        finally:
            with self._lock:
                self._gnmi_synced = False

    def _watch_loop(self, name, categories):
        try:
            stub = rpc.EventServiceStub(self.channel)
            call = stub.WatchEvents(pb.WatchEventsRequest(categories=list(categories)))
            with self._lock:
                self._calls.add(call)
            call.initial_metadata()
            with self._lock:
                self._active[name] = True
            for event in call:
                with self._lock:
                    self.counts[int(event.category), int(event.event_type)] += 1
                    if event.event_type == pb.BGP_EVENT_TYPE_STREAM_LAGGED:
                        self.lagged += 1
        except grpc.RpcError as exc:
            if not self._stop.is_set():
                self._fail(f"events {name}: {exc.code().name}: {exc.details()}")
        except Exception as exc:  # noqa: BLE001 - reported through check()
            if not self._stop.is_set():
                self._fail(f"events {name}: {exc}")
        finally:
            with self._lock:
                self._active[name] = False

    def check(self):
        """Non-blocking: gNMI is synced and every event stream is established."""
        with self._lock:
            return (self._gnmi_synced and all(self._active.values())
                    and all(thread.is_alive() for thread in self._threads))

    def why(self):
        with self._lock:
            return self.error or f"active={self._active} gnmi_synced={self._gnmi_synced}"

    def mrt(self):
        return mrt(self.s)

    def close(self):
        self._stop.set()
        with self._lock:
            calls = list(self._calls)
        for call in calls:
            call.cancel()
        self.channel.close()
        for thread in self._threads:
            thread.join(timeout=2)


def mrt(s):
    """Trigger one MRT dump and validate its framing and peer/route entries."""
    out = Path(s.root) / MRT_DIR
    with grpc.insecure_channel(_target(s),
                               options=[("grpc.default_authority", "localhost")]) as channel:
        reply = rpc.ControlServiceStub(channel).TriggerMrtDump(pb.TriggerMrtDumpRequest(), timeout=60)
    path = Path(reply.file_path)
    assert path.is_file(), f"MRT dump missing: {path}"
    assert path.resolve().parent == out.resolve(), (path, out)
    mode = path.stat().st_mode & 0o777
    assert mode == 0o600, f"MRT dump mode {oct(mode)}"
    with (gzip.open if path.name.endswith(".gz") else open)(path, "rb") as handle:
        raw = handle.read()
    assert raw, "empty MRT dump"
    records, pos = [], 0
    while pos < len(raw):
        assert len(raw) - pos >= 12, f"short MRT header at {pos}"
        _ts, kind, subtype, length = struct.unpack_from("!IHHI", raw, pos)
        assert kind == 13, f"MRT type {kind}, want TABLE_DUMP_V2"
        end = pos + 12 + length
        assert end <= len(raw), f"short MRT payload at {pos}"
        records.append((subtype, raw[pos + 12:end]))
        pos = end
    assert records and records[0][0] == 1, "MRT dump lacks PEER_INDEX_TABLE"
    peers, rib_records, routes, generic = 0, 0, 0, 0
    for subtype, body in records:
        if subtype == 1:
            peers = _peer_index(body)
            continue
        rib_records += 1
        if subtype == 6:
            generic += 1
            continue
        assert subtype in (2, 4, 8, 10), f"unknown MRT subtype {subtype}"
        routes += _rib_entries(body, subtype, peers)
    assert peers > 0, "MRT peer index is empty"
    return {"path": str(path), "bytes": len(raw), "peers": peers,
            "rib_records": rib_records, "routes": routes, "generic": generic}


def _peer_index(body):
    assert len(body) >= 8, "short PEER_INDEX_TABLE"
    pos = 6 + int.from_bytes(body[4:6], "big")
    assert pos + 2 <= len(body), "short PEER_INDEX_TABLE view name"
    peers = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    for _ in range(peers):
        assert pos + 1 <= len(body), "short PEER_INDEX_TABLE entry"
        flags = body[pos]
        pos += 1 + 4 + (16 if flags & 1 else 4) + (4 if flags & 2 else 2)
        assert pos <= len(body), "short PEER_INDEX_TABLE entry"
    assert pos == len(body), f"PEER_INDEX_TABLE trailing bytes {len(body) - pos}"
    return peers


def _rib_entries(body, subtype, peers):
    addpath = subtype in (8, 10)
    assert len(body) > 4, "short RIB record"
    mask = body[4]
    width = 4 if subtype in (2, 8) else 16
    assert mask <= width * 8, f"bad prefix length {mask}"
    pos = 5 + (mask + 7) // 8
    assert pos + 2 <= len(body), "short RIB record"
    entries = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    for _ in range(entries):
        assert pos + 6 <= len(body), "short RIB entry"
        peer_index = int.from_bytes(body[pos:pos + 2], "big")
        assert peer_index < peers, f"RIB entry peer {peer_index} >= {peers}"
        pos += 2 + 4 + (4 if addpath else 0)
        assert pos + 2 <= len(body), "short RIB entry attributes length"
        length = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2 + length
        assert pos <= len(body), "short RIB entry attributes"
    assert pos == len(body), f"RIB record trailing bytes {len(body) - pos}"
    return entries
