#!/usr/bin/env python3
"""Reloads, transactions and undo against one daemon that never stops.

One daemon runs for the whole window with clients of every kind on raw
loopback BGP sessions. The operations come in rounds from a seed. After every
round the load stops, a fresh daemon starts from the saved config file, and
every client must hold the same routes and attributes from both daemons.

The driver records events, probe results and samples. It exits nonzero on
findings. analyze-soak-hot-reload.py applies the full set of gates.
"""

import argparse
from collections import Counter
import copy
import csv
import fcntl
import json
import os
from pathlib import Path
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading
import time
import traceback
import types
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support"))
import config_histories as ch  # noqa: E402

UNICAST, VPN, FLOWSPEC, EVPN = (1, 1), (1, 128), (1, 133), (25, 70)
TAG = {UNICAST: b"u", VPN: b"v", FLOWSPEC: b"f", EVPN: b"e"}
LOCAL_ASN = 65001
ORIGINS, SLICES, VERSIONS = 40, 10, 10
PROBE_PREFIX = ch.nlri("198.18.0.0/24")
PROBE_SOURCE, PROBE_CLIENT = "127.0.0.101", "127.0.0.102"

# Each source announces the routes first to first + count - 1 of its family.
SOURCES = {
    "127.0.0.11": (UNICAST, 0, 10000),
    "127.0.0.12": (UNICAST, 10000, 10000),
    "127.0.0.13": (UNICAST, 20000, 10000),
    "127.0.0.14": (UNICAST, 5000, 10000),  # second paths, for Add-Path and best-path changes
    "127.0.0.15": (VPN, 0, 15000),
    "127.0.0.16": (FLOWSPEC, 0, 1000),  # above 1,024 rules the unicast of a FlowSpec client is not paged
    "127.0.0.17": (EVPN, 0, 15000),
}
ROWS = {UNICAST: 30000, VPN: 15000, FLOWSPEC: 1000, EVPN: 15000}
# Negotiates graceful restart, so its loss takes the stale-route path. After a change of the import policy the daemon
# keeps no routes until they came again. Only Enhanced Route Refresh marks that end; without it, that takes five minutes.
RESTARTS = {"127.0.0.12"}
CLIENTS = {
    "127.0.0.21": "shared", "127.0.0.22": "shared", "127.0.0.23": "shared",
    "127.0.0.31": "own", "127.0.0.32": "own",
    "127.0.0.41": "addpath", "127.0.0.42": "addpath",
    "127.0.0.51": "dataset", "127.0.0.52": "dataset",
    "127.0.0.61": "vpn", "127.0.0.62": "vpn",
    "127.0.0.71": "flowspec", "127.0.0.72": "flowspec",
    "127.0.0.81": "evpn", "127.0.0.82": "evpn",
    "127.0.0.91": "ownvpn", "127.0.0.92": "ownvpn",
}
SPARE = "127.0.0.24"  # a shared-table client that operations delete and add
KINDS = sorted({*CLIENTS.values()})
FAMILIES = {"vpn": (UNICAST, VPN), "ownvpn": (VPN,), "flowspec": (UNICAST, FLOWSPEC), "evpn": (EVPN,)}
CONFIG_FAMILIES = {UNICAST: "ipv4_unicast", VPN: "l3vpn_ipv4_unicast", FLOWSPEC: "ipv4_flowspec", EVPN: "l2vpn_evpn"}
# The edits beside the changes of export policies, and how often they come.
EDITS = {"label": 4, "mark": 3, "trusted": 2, "regroup": 2, "hold": 1, "spare": 2, "import": 1, "explain": 1}
TRANSACTIONS = [["mark", "trusted", "import"], ["label", "hold"], ["spare"], ["explain"]]
OPERATIONS = ["sighup", "apply", "confirm", "abort", "timeout", "rollback", "dataset", "refused"]


def families(kind):
    return FAMILIES.get(kind, (UNICAST,))


def asn_of(address):
    if address in SOURCES:
        internal = SOURCES[address][0] != UNICAST
    else:  # the clients with a family that a reflector carries
        internal = CLIENTS.get(address) in FAMILIES
    return LOCAL_ASN if internal else 65000 + int(address.rsplit(".", 1)[1])


def community(i):
    return f"65400:{100 + i % SLICES}"


# -------------------------------------------------------------------- routes


def attribute(flags, code, value):
    if len(value) > 255:
        return bytes([flags | 0x10, code]) + struct.pack("!H", len(value)) + value
    return ch.attr(flags, code, value)


def route_nlri(family, i):
    prefix = bytes([24, 20 + (i >> 16), i >> 8 & 255, i & 255])
    rd = struct.pack("!HHI", 0, 64999, i % 50)
    if family == UNICAST:
        return prefix
    if family == VPN:
        return bytes([24 + 64 + 24]) + struct.pack("!I", (100 + i % 50) << 4 | 1)[1:] + rd + prefix[1:]
    if family == FLOWSPEC:  # destination prefix and protocol 6
        return b"\x08\x01" + prefix + b"\x03\x81\x06"
    if i % 3:  # MAC/IP advertisement
        body = rd + bytes(14) + b"\x30\x02\0" + struct.pack("!I", i) + b"\x20\x0a" + prefix[1:] + b"\0\x06\x41"
        return bytes([2, len(body)]) + body
    body = rd + bytes(14) + b"\x18" + prefix[1:] + b"\0" + bytes(4) + b"\0\x06\x41"
    return bytes([5, len(body)]) + body


def route_attributes(source, i, version):
    """All attributes but the next hop. A route keeps its slice, the first community; the second one is its version."""
    family, asn = SOURCES[source][0], asn_of(source)
    path = [*([] if asn == LOCAL_ASN else [asn]), *[64700] * (i // 250 % 3), 64600 + i // 250 % ORIGINS]
    out = attribute(0x40, 1, b"\0") + attribute(0x40, 2, bytes([2, len(path)]) + b"".join(struct.pack("!I", a) for a in path))
    if asn == LOCAL_ASN:
        out += attribute(0x40, 5, struct.pack("!I", 100))
    out += attribute(0xC0, 8, struct.pack("!HHHH", *map(int, community(i).split(":")), 65400, 200 + version))
    if family in (VPN, EVPN):  # a route target
        out += attribute(0xC0, 16, struct.pack("!HHI", 0x0002, 64999, 1))
    elif family == FLOWSPEC:  # traffic-rate 0
        out += attribute(0xC0, 16, b"\x80\x06" + bytes(6))
    return out


def source_routes(source):
    family, first, count = SOURCES[source]
    return {(family, route_nlri(family, i)): route_attributes(source, i, i // 250 % VERSIONS) for i in range(first, first + count)}


def split(family, data, with_id):
    """The key and the rest of each NLRI. The rest is what does not identify the route."""
    out, tag, at = [], TAG[family], 0
    while at < len(data):
        start = at
        at += 4 if with_id else 0
        ident, size = tag + data[start:at], data[at]
        if family == UNICAST:
            end = at + 1 + (size + 7) // 8
            out.append((ident + data[at:end], b""))
        elif family == VPN:
            end = at + 1 + (size + 7) // 8
            out.append((ident + data[at : at + 1] + data[at + 4 : end], data[at + 1 : at + 4]))
        elif family == FLOWSPEC:
            end = at + 1 + size if size < 240 else at + 2 + ((size & 15) << 8 | data[at + 1])
            out.append((ident + data[at:end], b""))
        else:
            end, body = at + 2 + data[at + 1], at + 2
            # Without the segment identifier and what follows the address (gateway and label).
            tail = body + 30 + data[body + 29] // 8 if size == 2 else body + 27
            key = data[at : at + 1] + data[body : body + 8] + data[body + 18 : tail]
            out.append((ident + key, data[body + 8 : body + 18] + data[tail:end]))
        at = end
    return out


INDEX = {(family, route_nlri(family, i)): i for family, count in ROWS.items() for i in range(count)}


def expected_rows(m, known, routes):
    """How many prefixes each kind of client must hold, from the config and the announced routes alone."""
    held = {family: {INDEX[k] for k in routes if k[0] == family} for family in ROWS}
    out = {}
    for kind in KINDS:
        denied = denied_slices(m, kind)
        passed = {i for i in range(SLICES) if community(i) not in denied}
        origins = known if kind == "dataset" else range(ORIGINS)
        out[kind] = sum(i % SLICES in passed and i // 250 % ORIGINS in origins for f in families(kind) for i in held[f])
    return out


# --------------------------------------------------------------------- peers


class SoakPeer(ch.Peer):
    """A router with packed updates. It reports each session loss that it did not start."""

    INTERN = {}

    def __init__(self, address, port, routes=(), kind=None, report=None):
        source = SOURCES.get(address)
        self.kind = kind or CLIENTS.get(address)
        self.offers = (source[0],) if source else families(self.kind)
        self.report = report or (lambda *_, **__: None)
        self.add_path = self.kind == "addpath"
        self.narrow = address[-1] == "1" and not source  # small windows, so that a slow reader blocks the daemon
        self.pause = self.paused = 0
        self.came, self.gone = dict.fromkeys(self.offers, 0), dict.fromkeys(self.offers, 0)
        self.repeats, self.ended, self.table = {}, {}, threading.RLock()
        self.watched, self.seen = None, threading.Event()
        traits = {"refresh": True, "gr": "plain" if address in RESTARTS else None}
        super().__init__(address, asn_of(address), port, traits, dict(routes))

    def session(self):
        try:
            super().session()
        except Exception as e:
            if self.up and self.want and not self.stop:
                now = time.time()
                since = self.paused if self.pause > now - 5 else now  # a paused reader learns of it late
                self.report("loss", peer=self.address, since=since, notification=self.last_notification, error=repr(e)[:200])
            elif not self.up:
                time.sleep(0.5)
            if not isinstance(e, (OSError, EOFError)):
                self.report("finding", gate="driver", text=traceback.format_exc()[-900:])
            raise OSError from e

    def capabilities(self):
        if self.narrow:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        caps = super().capabilities()
        if self.traits["gr"]:
            caps += bytes([70, 0])
        return caps + bytes([69, 4, 0, 1, 1, 1]) if self.add_path else caps

    def open_view(self):
        self.view, self.repeats, self.ended = {}, dict.fromkeys(self.offers, 0), {}
        self.opened = time.monotonic()

    def read(self):
        while self.up:
            now = time.monotonic()
            if now - self.last_keepalive > 3:
                self.send(ch.msg(4))
                self.last_keepalive = now
            if not self.want or self.stop:
                raise EOFError
            if time.time() >= self.pause:
                break
            time.sleep(0.05)
        return super().read()

    def send(self, data):
        with self.lock:
            data, limit = memoryview(data), time.monotonic() + 60
            while data:
                try:
                    data = data[self.sock.send(data) :]
                except socket.timeout:
                    if self.stop or time.monotonic() > limit:
                        raise

    def announce(self, routes, end=None):
        groups, out, hop = {}, [], socket.inet_aton(f"192.0.2.{self.index}")
        with self.table:
            for (family, nlri), attrs in routes.items():
                groups.setdefault((family, attrs), []).append(nlri)
            for (family, attrs), nlris in groups.items():
                size = 3600 // max(map(len, nlris))
                for i in range(0, len(nlris), size):
                    part = b"".join(nlris[i : i + size])
                    if family == UNICAST:
                        out.append(ch.update_message(attrs + attribute(0x40, 3, hop), part))
                    else:
                        nh = {VPN: bytes(8) + hop, EVPN: hop, FLOWSPEC: b""}[family]
                        reach = struct.pack("!HBB", *family, len(nh)) + nh + b"\0" + part
                        out.append(ch.update_message(attrs + attribute(0x80, 14, reach)))
            for family in self.offers if end is None else end:
                out.append(ch.update_message(b"" if family == UNICAST else attribute(0x80, 15, struct.pack("!HB", *family))))
            self.send(b"".join(out))

    def refresh(self, family):
        with self.table:
            routes = {k: a for k, a in self.routes.items() if k[0] == family}
            if not self.traits["gr"]:
                self.announce(routes, [family])
                return
            begin, end = (ch.msg(5, struct.pack("!HBB", family[0], subtype, family[1])) for subtype in (1, 2))
            self.send(begin)
            self.announce(routes, ())
            self.send(end)

    def change(self, key, attrs):
        """Announce a new version of one route, or withdraw it."""
        with self.table:
            if attrs is None:
                self.routes.pop(key, None)
            else:
                self.routes[key] = attrs
            if not self.up:
                return
            try:
                if attrs is not None:
                    self.announce({key: attrs}, ())
                elif key[0] == UNICAST:
                    self.send(ch.msg(2, struct.pack("!H", len(key[1])) + key[1] + b"\0\0"))
                else:
                    self.send(ch.update_message(attribute(0x80, 15, struct.pack("!HB", *key[0]) + key[1])))
            except OSError:
                pass

    def update(self, body):
        wlen = struct.unpack("!H", body[:2])[0]
        alen = struct.unpack("!H", body[2 + wlen : 4 + wlen])[0]
        attrs, tail = body[4 + wlen : 4 + wlen + alen], body[4 + wlen + alen :]
        if not wlen and not alen and not tail:
            self.finish_family(UNICAST)
            return
        gone, came, parts, at = [(UNICAST, body[2 : 2 + wlen])], [(UNICAST, tail)], [], 0
        while at < alen:
            code, start = attrs[at + 1], at + (4 if attrs[at] & 0x10 else 3)
            size = int.from_bytes(attrs[at + 2 : start], "big")
            value, at = attrs[start : start + size], start + size
            if code == 15:
                family = (value[0] << 8 | value[1], value[2])
                if len(value) == 3:
                    self.finish_family(family)
                    return
                gone.append((family, value[3:]))
            elif code == 14:
                rest = 5 + value[3]
                came.append(((value[0] << 8 | value[1], value[2]), value[rest:]))
                parts.append(b"\x0e" + value[4 : rest - 1])
            else:
                parts.append(bytes([code]) + value)
        # A length before each part keeps the joined form unambiguous.
        same = b"".join(struct.pack("!H", len(p)) + p for p in sorted(parts))
        view, intern = self.view, self.INTERN
        for family, data in gone:
            for key, _ in split(family, data, self.add_path) if data else ():
                self.gone[family] += view.pop(key, None) is not None
        for family, data in came:
            for key, rest in split(family, data, self.add_path) if data else ():
                if key.endswith(PROBE_PREFIX):
                    if self.watched and self.watched in same:
                        self.seen.set()
                    continue
                if family in self.ended:
                    self.came[family] += 1
                elif key in view:
                    self.repeats[family] += 1
                view[key] = intern.setdefault(same + rest, same + rest)

    def finish_family(self, family):
        self.ended.setdefault(family, round(time.monotonic() - self.opened, 3))

    def has_tables(self):
        return self.up and self.ended.keys() >= {*self.offers}

    def rows(self):
        """What the client holds. An Add-Path identifier is local to a daemon, so there a prefix has a sorted list of paths."""
        view = dict(self.view)
        if not self.add_path:
            return view
        paths = {}
        for key, value in view.items():
            paths.setdefault(key[:1] + key[5:], []).append(value)
        return {key: sorted(values) for key, values in paths.items()}

    def unread(self):
        """Bytes that wait in the receive buffer."""
        try:
            return struct.unpack("i", fcntl.ioctl(self.sock, termios.FIONREAD, bytes(4)))[0]
        except (OSError, ValueError):
            return 0


# -------------------------------------------------------------------- config


def denied_slices(m, kind):
    """The communities that the export policy of a kind of client denies."""
    statements = m["policy"]["definitions"][f"{kind}-out"]["statements"]
    return {c for s in statements if s["action"] == "deny" for c in s["match_community"]}


def mark_of(m, kind):
    statements = m["policy"]["definitions"][f"{kind}-out"]["statements"]
    return next((s["set_community_add"] for s in statements if "set_community_add" in s), None)


def set_policy(m, kind, denied, mark):
    statements = [{"action": "deny", "match_community": sorted(denied)}] if denied else []
    if mark:
        everything = [community(i) for i in range(SLICES)]
        statements.append({"action": "permit", "match_community": everything, "set_community_add": mark})
    m["policy"]["definitions"][f"{kind}-out"] = {"default_action": "permit", "statements": statements}


def flips(old, new):
    """For each kind of client whether routes go from permit to deny, from deny to permit, or both."""
    out = {}
    for kind in KINDS:
        a, b = denied_slices(old, kind), denied_slices(new, kind)
        if a != b:
            out[kind] = [d for d, moved in (("deny", b - a), ("permit", a - b)) if moved]
    return out


def announced_loss(loss, operations):
    """A close can arrive during the next edit or when a slow reader resumes."""
    return any(
        loss["peer"] in op["announced"] and op["start"] <= loss["t"] and loss["since"] <= op["end"] + 5
        for op in operations
    )


def restarted(old, new):
    """The neighbors whose session a change may reset: the edits come with nothing else that needs it."""
    a, b = old["neighbors"], new["neighbors"]
    return {x for x in {*a, *b} if x not in a or x not in b or a[x].get("hold_time") != b[x].get("hold_time")}


def client_table(address, kind):
    n = {
        "remote_asn": asn_of(address),
        "families": [CONFIG_FAMILIES[f] for f in families(kind)],
        "import_policy_chain": ["none"],
        "export_policy_chain": [f"{kind}-out"],
    }
    if kind in ("own", "ownvpn"):  # this policy reads the peer, so the client keeps a table of its own
        n["export_policy_chain"].append("trusted-mark")
    elif kind == "dataset":
        n["export_policy_chain"].append("known-origins")
    elif kind == "shared":
        n["route_server_client"] = True
    elif kind == "addpath":
        n["add_path"] = {"send": True, "send_max": 4}
    if n["remote_asn"] == LOCAL_ASN:
        n["route_reflector_client"] = True
    return n


def base_model():
    definitions = {
        "none": {"default_action": "deny", "statements": []},
        "probe": {"default_action": "deny", "statements": [{"action": "permit", "prefix": "198.18.0.0/24"}]},
        "source-in": {"default_action": "permit", "statements": []},
        "extra": {"default_action": "permit", "statements": []},
        "trusted-mark": {
            "default_action": "permit",
            "statements": [{"action": "permit", "match_neighbor_set": "trusted", "set_community_add": ["65400:800"]}],
        },
    }
    m = {
        "config_epoch": 2,
        "global": {"cluster_id": "192.0.2.1"},
        "policy": {
            "rpol_files": ["pol/x.rpol"],
            "explain": {"enabled": False},  # written out, so that two models are equal only if they mean the same
            "datasets": {"origins": {"path": "data/origins.list"}},
            "definitions": definitions,
            "neighbor_sets": {"trusted": {"addresses": ["127.0.0.31", "127.0.0.91"], "remote_asns": [], "peer_groups": []}},
        },
        "peer_groups": {},
        "neighbors": {},
        "dynamic_neighbors": {},
    }
    for i, kind in enumerate(KINDS):
        set_policy(m, kind, {community(i), community(i + 5)}, None)
    for a, (family, _, _) in SOURCES.items():
        m["neighbors"][a] = {
            "remote_asn": asn_of(a), "families": [CONFIG_FAMILIES[family]],
            "import_policy_chain": ["source-in"], "export_policy_chain": ["none"],
        }
        if asn_of(a) == LOCAL_ASN:
            m["neighbors"][a]["route_reflector_client"] = True
    for a, kind in [*CLIENTS.items(), (SPARE, "shared")]:
        m["neighbors"][a] = client_table(a, kind)
    for a, chain_in, chain_out in ((PROBE_SOURCE, "probe", "none"), (PROBE_CLIENT, "none", "probe")):
        m["neighbors"][a] = {
            "remote_asn": asn_of(a), "families": ["ipv4_unicast"],
            "import_policy_chain": [chain_in], "export_policy_chain": [chain_out],
        }
    return m


def rpol(version):
    return f"""dataset asn-set origins

policy known-origins {{
  term known {{ if route.origin-as in origins {{ add community 65400:{700 + version % 3}; accept }} }}
  term rest {{ reject }}
}}
"""


# ------------------------------------------------------------------ the soak

PRESSURE = [Path("/proc/pressure/io"), Path("/proc/pressure/memory")]


class Daemon(ch.Daemon):
    """The memory keeps only the start of the log.

    The daemon under test writes its log to a file itself: it drops lines when
    the reader of a pipe is late, and this process can be late.
    """

    def pump(self, stream):
        for line in stream or self.follow(Path(self.output.name)):
            if len(self.log) < 500:
                self.log.append(line.decode(errors="replace").rstrip())

    def follow(self, path):
        with path.open("rb") as f:
            line = b""
            while len(self.log) < 500 and self.alive():
                line += f.readline()
                if line.endswith(b"\n"):
                    yield line
                    line = b""
                else:
                    time.sleep(0.02)


class Soak(ch.History):
    def __init__(self, args):
        self.args, self.dir = args, Path(args.run_dir)
        self.a, self.b, self.c = (Path(args.work) / x for x in "abc")
        for root in (self.a, self.b, self.c):
            for path in (root / "state", root / "pol", root / "data"):
                path.mkdir(parents=True)
        self.events, self.write_lock = (self.dir / "events.jsonl").open("a", buffering=1), threading.Lock()
        self.count, self.trace, self.findings = ch.collections.Counter(), [], []
        self.found = False
        self.losses, self.reset_windows = [], []
        self.rpol_version, self.known = 0, set(range(ORIGINS - 10))
        self.write_external()
        self.model, self.rows, self.newest = base_model(), {}, None
        self.disabled, self.enabled, self.drained = set(), set(), set()
        self.need_restart = self.reset_all = self.reset_dynamic = False
        self.daemon, self.fresh, self.probe = Daemon(self.a, args.bin), None, None
        self.peers, self.others, self.by = [], [], {}
        self.announced, self.to_deny = set(), {}
        self.busy, self.stopping = threading.Event(), threading.Event()  # busy: routes and clients may change
        self.moving = None  # the family of a table that a client gets right now
        self.returns = Counter()  # by kind of client

    # records

    def event(self, what, /, **rest):
        record = {"t": time.time(), "event": what, **rest}
        line = json.dumps(record, default=str)
        with self.write_lock:
            self.events.write(line + "\n")
            if what == "loss":
                self.losses.append(record)
            elif what == "op" and rest["announced"]:
                self.reset_windows.append({key: rest[key] for key in ("start", "end", "announced")})
            elif what == "finding":
                # Peer threads also report findings directly, without find().
                self.found = True
        if what in ("finding", "round", "quiet", "abort", "loss", "end") or self.args.verbose:
            print(line[:1500], flush=True)

    def note(self, what, *rest):
        words = [x if isinstance(x, str) else json.dumps(x, default=str) for x in rest]
        self.trace = [*self.trace[-20:], " ".join([what, *words])]

    def find(self, gate, text):
        self.event("finding", gate=gate, text=text[:3000], trace=self.trace[-6:])

    def report_findings(self, gate):
        """Pass on what the inherited checks found."""
        for text in self.findings:
            self.find(gate, text)
        self.findings = []

    def write_external(self):
        for root in (self.a, self.b, self.c):
            self.write(root / "pol/x.rpol", rpol(self.rpol_version))
            self.write(root / "data/origins.list", "".join(f"{64600 + i}\n" for i in sorted(self.known)))

    def check_no_reset(self, before, what, allowed=()):
        # The enclosing operation narrows this set to actual changes. A
        # per-command snapshot misses losses between operations and can
        # blame a delayed, planned close on the wrong command.
        self.announced.update(allowed)

    def report_losses(self):
        for loss in self.losses:
            if not announced_loss(loss, self.reset_windows):
                self.find("sessions", f"unannounced loss of {loss['peer']} at {loss['t']} ({loss['notification']})")

    def remember_row(self):
        entries = self.daemon.json("config", "history").get("entries") or []
        if entries:
            self.rows[entries[0]["sha256"]] = (self.rpol_version, {*self.known}), copy.deepcopy(self.model)
        self.rows = {x["sha256"]: self.rows[x["sha256"]] for x in entries if x["sha256"] in self.rows}

    # the daemon and its peers

    def make_peers(self, port, report=None):
        """A router for every configured neighbor; copies of the present ones for the fresh daemon."""
        out = []
        for a in [*SOURCES, *CLIENTS, SPARE]:
            if report or a in self.model["neighbors"]:
                routes = () if a not in SOURCES else dict(self.by[a].routes) if self.by else source_routes(a)
                out.append(SoakPeer(a, port, routes, "shared" if a == SPARE else None, report))
        return out

    def still_alive(self):
        if not self.daemon.alive():
            raise ch.Finding(f"daemon: it stopped by itself with {self.daemon.proc.returncode}")

    def wait_until(self, what, done, seconds):
        end = time.monotonic() + seconds
        while not done():
            self.still_alive()
            if time.monotonic() > end:
                raise ch.Finding(f"{what} took more than {seconds} s")
            time.sleep(0.05)

    def start(self):
        self.write(self.daemon.config, ch.render(self.model, self.a))
        self.daemon.output = (self.dir / "rustbgpd.log").open("ab")
        self.daemon.start()
        rows = {k: ROWS[families(k)[-1]] * [*CLIENTS.values()].count(k) // SLICES for k in KINDS}
        self.event("start", pid=self.daemon.proc.pid, seed=self.args.seed, clients=CLIENTS, operations=OPERATIONS, slice_rows=rows)
        self.peers = self.make_peers(self.daemon.port, self.event)
        self.by = {p.address: p for p in self.peers}
        self.wait_until("sessions: the first tables", lambda: all(p.has_tables() for p in self.peers), 180)
        command = [sys.executable, __file__, "--probe", self.daemon.port, "--metrics", self.daemon.metrics, "--run-dir", self.dir]
        self.probe = subprocess.Popen([*map(str, command)])
        self.remember_row()

    # the load beside the operations

    def work(self, body):
        """Run a thread for the whole window. If it ends early, the rest of the run proves nothing."""
        try:
            body()
        except Exception:
            self.find("driver", traceback.format_exc()[-2000:])

    def churn(self):
        """Route changes at a steady rate, and faster while a client gets its table."""
        r = random.Random(f"{self.args.seed}/churn")
        routes = [(a, family, i) for a, (family, first, count) in SOURCES.items() for i in range(first, first + count)]
        while not self.stopping.is_set():
            family = self.moving
            time.sleep(0.002 if family else 1 / self.args.churn)
            if not self.busy.is_set():
                continue
            a, f, i = r.choice(routes)
            while family and f != family:
                a, f, i = r.choice(routes)
            p, key = self.by[a], (f, route_nlri(f, i))
            p.change(key, None if key in p.routes and r.random() < 0.2 else route_attributes(a, i, r.randrange(VERSIONS)))

    def nap(self, r, scale=1.0):
        time.sleep(r.choice([0, 0.1, 0.5, 1, 1, 1, 1.5, 2]) * self.args.gap * scale)

    def disturb(self, r, done):
        """One round of clients that leave and return, clients that read slowly and a source that leaves."""
        plan = [(kind, what) for kind in KINDS for what in ("return", "slow")] + [("source", "return")]
        r.shuffle(plan)
        try:
            for kind, what in plan:
                self.nap(r, 0.3)
                if kind == "source":
                    # In turn, the one with graceful restart first, so that a short run has it too.
                    order = sorted(SOURCES, key=lambda a: a not in RESTARTS)
                    peers = [self.by[order[self.returns[kind] % len(order)]]]
                else:
                    peers = [p for p in self.peers if p.kind == kind and p.address in self.model["neighbors"]]
                    if what == "slow":
                        peers = [p for p in peers if p.narrow]
                    elif r.random() < 0.6:  # otherwise all of them, so that a shared table goes and comes back
                        peers = [r.choice(peers)]
                (self.slow if what == "slow" else self.leave_and_return)(kind, peers, r)
        except ch.Finding as e:
            self.find("sessions", str(e))
        except Exception:
            self.find("driver", traceback.format_exc()[-2000:])
        finally:
            done.set()

    def slow(self, kind, peers, r):
        start, seconds = time.time(), max(5.0, self.args.gap * r.choice([1, 1.5]))
        for p in peers:
            p.paused, p.pause = start, start + 120
        time.sleep(seconds)
        while max(p.unread() for p in peers) < 4096 and time.time() < start + 100:
            time.sleep(0.1)  # nothing to send to it yet
        unread = [p.unread() for p in peers]
        for p in peers:
            p.pause = time.time()
        self.event("client", kind=kind, what="slow", start=start, peers=[p.address for p in peers], unread=unread)

    def leave_and_return(self, kind, peers, r):
        start, sessions = time.time(), {p: p.sessions for p in peers}
        for p in peers:
            p.want = False
        time.sleep(r.choice([0.3, 1, 3]))
        # Changes of the routes that the client is about to get: a table that goes out in pages leaves room for them.
        # In turn, so that each family of a kind gets its share in a short run too.
        self.returns[kind] += 1
        family = self.moving = peers[0].offers[(self.returns[kind] - 1) % len(peers[0].offers)] if kind != "source" else None
        for p in peers:
            p.want = True

        def back(p):
            deleted = p.address not in self.model["neighbors"]
            return deleted or p.sessions > sessions[p] and p.has_tables()

        try:
            self.wait_until(f"the return of {[p.address for p in peers]}", lambda: all(map(back, peers)), 120)
        finally:
            self.moving = None
        tables = [{TAG[f].decode(): [seconds, p.repeats[f]] for f, seconds in p.ended.items()} for p in peers]
        self.event(
            "client", kind=kind, what="return", start=start, peers=[p.address for p in peers],
            moving=TAG[family].decode() if family else None, tables=tables,
        )

    # operations

    def edit(self, r, name):
        """A candidate that turns permits into denies for some kinds of clients and denies into permits for the others."""
        for _ in range(20):
            m, done = copy.deepcopy(self.model), []
            flip = r.random() < 0.8
            if name == "sighup":
                others = [*EDITS]
            else:  # a transaction takes edits of one family only
                others = r.choice([x for x in TRANSACTIONS if ("mark" in x) == flip])
            if flip:
                # The next time, the same operation turns every kind the other way.
                deny = self.to_deny.get(name) or {k for k in KINDS if r.random() < 0.5}
                self.to_deny[name] = {*KINDS} - deny
                for kind in KINDS:
                    denied = denied_slices(m, kind)
                    if (kind in deny or not denied) and len(denied) < 4:
                        denied.add(r.choice(sorted({community(i) for i in range(SLICES)} - denied)))
                    else:
                        denied.remove(r.choice(sorted(denied)))
                    set_policy(m, kind, denied, mark_of(m, kind))
                done.append("flip")
            for what in r.choices(others, [EDITS[x] for x in others], k=r.choice([0, 1, 2]) if flip else r.choice([1, 2])):
                self.mutate(r, m, what)
                done.append(what)
            if m != self.model and self.valid(m):
                return m, done
        raise ch.Finding("driver: no valid candidate")

    def mutate(self, r, m, what):
        neighbors, definitions, kind = m["neighbors"], m["policy"]["definitions"], r.choice(KINDS)
        client = neighbors[r.choice([*CLIENTS])]
        if what == "label":
            client["description"] = f"client {r.randrange(1000)}"
        elif what == "mark":  # every route of this kind of client changes
            marks = [None, ["65400:901"], ["65400:902"], ["65400:903"]]
            set_policy(m, kind, denied_slices(m, kind), r.choice([x for x in marks if x != mark_of(m, kind)]))
        elif what == "trusted":
            own = [a for a, k in CLIENTS.items() if k in ("own", "ownvpn")]
            m["policy"]["neighbor_sets"]["trusted"]["addresses"] = sorted(r.sample(own, r.choice([1, 2, 3])))
        elif what == "regroup":  # one shared-table client moves to another table
            client = neighbors[r.choice([a for a, k in CLIENTS.items() if k == "shared"])]
            chain = client["export_policy_chain"]
            client["export_policy_chain"] = [x for x in chain if x != "extra"] if "extra" in chain else [*chain, "extra"]
        elif what == "hold":  # the session restarts
            client["hold_time"] = 60 if client.get("hold_time") != 60 else 45
        elif what == "spare":
            if not neighbors.pop(SPARE, None):
                neighbors[SPARE] = client_table(SPARE, "shared")
        elif what == "import":
            lower = {"action": "permit", "match_community": [community(r.randrange(SLICES))], "set_local_pref": 90}
            definitions["source-in"]["statements"] = [] if definitions["source-in"]["statements"] else [lower]
        else:
            m["policy"]["explain"] = {"enabled": not m["policy"]["explain"]["enabled"]}

    def expect(self, why, path=None):
        """The saved and the running config are what the answer of the operation says."""
        if not path:
            self.expect_disk([self.model], why)
        plan = ch.file_diff(self.daemon, path)
        if plan["status"] != "noop":
            raise ch.Finding(f"running: after {why} the running config is not the saved one: {json.dumps(plan)[:900]}")

    def apply(self, m, kinds, extra=()):
        """The daemon refuses a plan if a session came or went after it. Then plan again, as its answer says."""
        for _ in range(10):
            rc = super().apply(m, kinds, extra)
            if rc != 1 or "runtime config snapshot changed" not in self.trace[-1]:
                break
            self.replans += 1
        return rc

    def commit(self, m, done, act):
        """An operation that must succeed; returns what it does to the export policies."""
        moved = flips(self.model, m)
        if not act():
            raise ch.Finding(f"operation: {done} was refused")
        self.announced &= restarted(self.model, m)
        self.adopt(m)
        self.remember_row()
        return {"done": done, "flips": moved}

    def op_sighup(self, r):
        m, done = self.edit(r, "sighup")
        if r.random() < 0.3:
            self.rpol_version += 1
            self.write_external()
            done.append("rpol")
        return self.commit(m, done, lambda: self.reload(m, done))

    def op_apply(self, r):
        m, done = self.edit(r, "apply")
        return self.commit(m, done, lambda: self.apply(m, done) == 0)

    def op_dataset(self, r):
        """A reload with the same config file and another list of origins."""
        unknown = {*range(ORIGINS)} - self.known
        more = len(self.known) <= ORIGINS - 15 or len(self.known) < ORIGINS - 5 and r.random() < 0.5
        self.known = self.known ^ {*r.sample(sorted(unknown if more else self.known), 4)}
        self.write_external()
        info = self.commit(self.model, ["dataset"], lambda: self.reload(self.model, ["dataset"]))
        return {**info, "flips": {"dataset": ["permit" if more else "deny"]}}

    def op_refused(self, r):
        m = copy.deepcopy(self.model)
        if r.random() < 0.5:
            m["neighbors"]["127.0.0.31"]["peer_group"] = "nobody"
        else:
            m["junk"] = r.choice(["this is no TOML\n", "unknown_key = 1\n"])
        door = r.choice(["apply", "sighup"])
        if (self.apply(m, ["broken"]) == 0) if door == "apply" else self.reload(m, ["broken"]):
            raise ch.Finding(f"operation: a broken candidate was accepted by {door}")
        if door == "sighup":
            self.expect("a refused reload", self.candidate_file(self.model))
            self.repair(self.model, "a broken one")
        return {"done": ["broken"], "door": door}

    def window(self, r, end):
        """A commit with a confirm window that ends in one of three ways."""
        prior = self.model
        m, done = self.edit(r, end)
        handle, seconds = f"c{r.randrange(10**6)}", r.choice([5, 10]) if end == "timeout" else 300
        if self.apply(m, done, ["--confirm-id", handle, "--confirm-timeout", seconds]):
            raise ch.Finding(f"operation: {done} was refused")
        if self.pending().get("confirm_id") != handle:
            raise ch.Finding(f"operation: no confirm window after {done}: {self.pending()}")
        if end != "timeout":
            time.sleep(r.choice([0, 0.2, 2, 5]))
            rc, out, err = self.daemon.rbgp("config", end, handle)
            if rc:
                raise ch.Finding(f"operation: {end} failed with {rc}: {(out + err)[-600:]}")
        if end == "confirm":
            return self.commit(m, done, lambda: True)
        self.wait_until(f"operation: the {end} of {done}", lambda: self.pending().get("status") != "pending", 90)
        if (status := self.pending().get("status")) != {"abort": "aborted", "timeout": "auto_reverted"}[end]:
            raise ch.Finding(f"operation: {end} of {done} ended as {status}")
        self.announced |= m["neighbors"].keys() - prior["neighbors"].keys()
        self.announced &= restarted(prior, m)
        return {"done": done, "flips": flips(m, prior)}

    def older_rows(self):
        """History rows that a rollback can take: with the external files of now, and one transaction away."""
        seen = set()
        for entry in self.daemon.json("config", "history").get("entries") or []:
            external, m = self.rows.get(entry["sha256"], (None, None))
            if entry["sha256"] in seen:
                continue  # the same config with older external files
            seen.add(entry["sha256"])
            if entry["index"] > 0 and external == (self.rpol_version, self.known) and self.plan(m)[1].get("status") == "committable":
                yield entry["index"], m

    def op_rollback(self, r):
        rows, applied = [*self.older_rows()], set()
        if not rows:
            self.op_apply(r)
            applied = {*self.announced}  # commit() below keeps only what the rollback resets
            rows = [*self.older_rows()]
        index, m = r.choice([x for x in rows if flips(self.model, x[1])] or rows)
        self.plan(m)
        self.announced |= self.allowed

        def rollback():
            rc, out, err = self.daemon.rbgp("config", "rollback", index)
            self.note(" rollback", index, rc, (out + err)[-600:])
            return rc == 0

        info = self.commit(m, ["rollback"], rollback)
        self.announced |= applied
        return info

    def rows_moved(self):
        """Rows announced and withdrawn so far for each kind of client, in the last of its families."""
        out = {kind: [0, 0] for kind in KINDS}
        for a, kind in CLIENTS.items():
            p = self.by[a]
            out[kind][0] += p.came[p.offers[-1]]
            out[kind][1] += p.gone[p.offers[-1]]
        return out

    def operate(self, r, name):
        self.announced, self.replans, start, before = set(), 0, time.time(), self.rows_moved()
        info = self.window(r, name) if name in ("confirm", "abort", "timeout") else getattr(self, "op_" + name)(r)
        end = time.time()
        self.expect(f"{name} of {info['done']}")
        self.report_findings("config")
        self.nap(r)
        moved = {k: [x - y for x, y in zip(v, before[k])] for k, v in self.rows_moved().items()}
        self.event("op", op=name, start=start, end=end, announced=sorted(self.announced), moved=moved, replans=self.replans, **info)

    # quiet points

    def quiet(self, number):
        start = time.time()
        self.fresh = Daemon(self.b, self.args.bin)
        self.write(self.fresh.config, self.daemon.config.read_text().replace(str(self.a), str(self.b)))
        try:
            self.fresh.start()
            self.others = self.make_peers(self.fresh.port)
            if self.args.plant == "route" and number == 2:
                view = self.by["127.0.0.31"].view
                key = next(iter(view))
                view[key] += b"planted"
            pairs = [(self.by[p.address], p) for p in self.others if p.kind]
            while True:
                self.still_alive()
                ready = all(p.has_tables() for p in self.others)
                wrong = [(p, q) for p, q in pairs if not (ready and p.up and p.rows() == q.rows())]
                if not wrong or time.time() > start + 180:
                    break
                time.sleep(0.2)
            expected = expected_rows(self.model, self.known, {k for a in SOURCES for k in self.by[a].routes})
            clients = {p.address: [p.kind, len(p.rows()), expected[p.kind]] for p, _ in pairs}
            seconds = round(time.time() - start, 1)
            tables = r'^bgp_rib_loc_prefixes{.*"(?:ipv4_unicast|l3vpn_ipv4_unicast|l2vpn_evpn)".*} (\d+)$'
            fewest = min(map(int, re.findall(tables, self.daemon.http("/metrics"), re.M)), default=0)
            self.event("quiet", round=number, start=start, seconds=seconds, equal=not wrong, clients=clients, fewest_prefixes=fewest)
            for p, q in wrong[:6]:
                self.find("routes", self.difference(p, q))
        finally:
            for p in self.others:
                p.stop = True
            for p in self.others:
                p.join(10)
            self.fresh.stop(signal.SIGKILL)
            self.others = []
            if len(SoakPeer.INTERN) > 500_000:
                SoakPeer.INTERN.clear()  # it only saves memory
        self.same_settings(f"round {number}")
        self.expect(f"round {number}")
        self.report_findings("config")

    def difference(self, p, q):
        a, b = p.rows(), q.rows()

        def shown(value):
            return [x.hex() for x in value] if isinstance(value, list) else value and value.hex()

        keys = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
        rows = [f"{k.hex()}: used={shown(a.get(k))} fresh={shown(b.get(k))}" for k in keys[:4]]
        return f"{p.address} ({p.kind}): {len(keys)} of {len(a.keys() | b.keys())} rows differ, up={p.up}/{q.up}\n" + "\n".join(rows)

    # samples

    def sample(self, began):
        text, names = self.daemon.http("/metrics"), {}
        for name, value in re.findall(r"^(\w+)(?:{.*})? (\S+)$", text, re.M):
            names[name] = names.get(name, 0) + float(value)
        proc = Path(f"/proc/{self.daemon.proc.pid}")
        status, stat = (proc / "status").read_text(), (proc / "stat").read_text().rsplit(")", 1)[1].split()
        (self.dir / "metrics.prom").write_text(text)  # the last one is the evidence for the counters
        size = sum(f.stat().st_size for f in self.dir.iterdir())
        if size > self.args.max_mb * 2**20:
            self.find("evidence", f"the run folder is over {self.args.max_mb} MB")
            self.stopping.set()
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "elapsed_sec": round(time.monotonic() - began, 1),
            "rss_mb": round(int(re.search(r"VmRSS:\s+(\d+)", status)[1]) / 1024, 1),
            "allocated_mb": round(names["jemalloc_allocated_bytes"] / 2**20, 2),
            "intern_size": int(names["bgp_rib_attr_intern_global_size"]),
            "established": int(names["bgp_peer_session_established"]),
            "evidence_mb": round(size / 2**20, 1),
            # For a look at a long wait of the probe: faults of the daemon that read the disk, and the
            # time that every process of the host waited for disk and memory.
            "major_faults": int(stat[9]),
            **{f"host_{x.name}_stall_ms": int(x.read_text().rsplit("=", 1)[1]) // 1000 for x in PRESSURE if x.exists()},
        }

    def sampler(self):
        began, writer = time.monotonic(), None
        with (self.dir / "samples.csv").open("w", newline="", buffering=1) as f:
            while not self.stopping.wait(self.args.sample):
                try:
                    row = self.sample(began)
                except Exception as e:
                    self.event("sample-failed", error=repr(e))
                    continue
                if not writer:
                    writer = csv.DictWriter(f, [*row])
                    writer.writeheader()
                writer.writerow(row)

    # the run

    def round(self, number, end):
        r, done, start = random.Random(f"{self.args.seed}/{number}"), threading.Event(), time.time()
        deck = [x for x in OPERATIONS + r.choices(OPERATIONS[:-1], k=4) if x != self.args.without]
        r.shuffle(deck)
        self.busy.set()
        clients = random.Random(f"{self.args.seed}/{number}/clients")
        threading.Thread(target=self.disturb, args=(clients, done), daemon=True).start()
        while (deck or not done.is_set()) and time.time() < end and not self.stopping.is_set():
            self.operate(r, deck.pop() if deck else r.choice(OPERATIONS[:-1]))
        if self.args.plant == "loss" and number == 1:
            self.by["127.0.0.52"].sock.shutdown(socket.SHUT_RDWR)
        self.wait_until("sessions: the clients of a round", done.is_set, 600)
        self.busy.clear()
        time.sleep(0.2)
        self.quiet(number)
        if not deck:
            self.event("round", round=number, start=start, seconds=round(time.time() - start, 1))

    def run(self):
        began, code = time.time(), 1
        try:
            self.start()
            for work in (self.churn, self.sampler):
                threading.Thread(target=self.work, args=(work,), daemon=True).start()
            number, end = 0, began + self.args.seconds
            while time.time() < end and not self.stopping.is_set():
                number += 1
                self.round(number, end)
                if self.probe.poll() is not None:
                    raise ch.Finding(f"driver: the probe exited with {self.probe.returncode}")
            self.probe.terminate()
            if self.probe.wait(30):
                self.find("driver", "the unrelated probe lost a session or failed")
            for p in self.peers:
                p.stop = True
            self.report_findings("config")
            exit_code = self.daemon.stop()
            self.report_losses()
            self.event("end", seconds=round(time.time() - began, 1), exit_code=exit_code)
            code = 1 if self.found else 0
        except ch.Finding as e:
            gate, _, _ = str(e).partition(":")
            gates = {"file": "config", "running": "config", "operation": "config", "sessions": "sessions", "daemon": "daemon"}
            self.find(gates.get(gate, "driver"), str(e))
            self.event("abort", why=str(e)[:300])
        except BaseException as e:
            self.find("driver", traceback.format_exc()[-2500:])
            self.event("abort", why=repr(e))
        finally:
            self.stopping.set()
            for p in self.peers + self.others:
                p.stop = True
            if self.probe and self.probe.poll() is None:
                self.probe.kill()
            for d in (self.daemon, self.fresh):
                if d and d.proc and d.proc.poll() is None:
                    d.proc.kill()
                    d.proc.wait()
        return code


# ----------------------------------------------------------------- the probe


def probe(args):
    """An unrelated source and client, and /readyz, in a process of their own."""
    out, lock, stop = (Path(args.run_dir) / "probe.jsonl").open("a", buffering=1), threading.Lock(), threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())

    failed = False

    def report(what, /, **rest):
        nonlocal failed
        with lock:
            if what in ("loss", "finding"):
                failed = True
            out.write(json.dumps({"t": round(time.time(), 3), "event": what, **rest}) + "\n")

    def readyz():
        """The time from the first question without an answer to the next good answer."""
        waiting = None
        while not stop.is_set():
            start = time.monotonic()
            waiting = waiting or (time.time(), start)
            try:
                with urllib.request.urlopen(f"http://{args.metrics}/readyz", timeout=5) as f:
                    good = f.status == 200
            except Exception:  # also an answer that is not HTTP
                good = False
            if good:
                report("readyz", start=round(waiting[0], 3), seconds=round(time.monotonic() - waiting[1], 4))
                waiting = None
            stop.wait(max(0.0, 0.2 - (time.monotonic() - start)))
        if waiting:
            report("readyz", start=round(waiting[0], 3), seconds=round(time.monotonic() - waiting[1], 4))

    SOURCES[PROBE_SOURCE] = (UNICAST, 0, 0)
    source = SoakPeer(PROBE_SOURCE, args.probe, report=report)
    client = SoakPeer(PROBE_CLIENT, args.probe, kind="probe", report=report)
    while not (source.up and client.up) and not stop.wait(0.05):
        pass
    threading.Thread(target=readyz, daemon=True).start()
    number = 10**6
    while not stop.wait(max(0.0, 1 - time.time() % 1)):
        number += 1
        client.watched = struct.pack("!II", source.asn, number)  # the origin AS tells the versions apart
        client.seen.clear()
        start, began = time.time(), time.monotonic()
        source.change((UNICAST, PROBE_PREFIX), attribute(0x40, 1, b"\0") + attribute(0x40, 2, b"\x02\x02" + client.watched))
        while not client.seen.wait(0.5) and not stop.is_set() and time.monotonic() - began < 60:
            pass
        seconds = time.monotonic() - began
        if client.seen.is_set() or not stop.is_set() or seconds > 1:  # the end of the run must not hide a long wait
            report("wait", start=round(start, 3), seconds=round(seconds, 4), seen=client.seen.is_set())
    source.stop = client.stop = True
    time.sleep(0.3)
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--bin", help="folder with rustbgpd and rbgp")
    parser.add_argument("--work", help="empty scratch folder with a short path")
    parser.add_argument("--seconds", type=int, default=86400)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--gap", type=float, default=20, help="usual seconds between operations")
    parser.add_argument("--churn", type=float, default=20, help="route changes each second")
    parser.add_argument("--sample", type=float, default=60, help="seconds between samples")
    parser.add_argument("--max-mb", type=int, default=3000, help="stop when the run folder is larger")
    parser.add_argument("--plant", choices=["route", "loss"], help="a planted fault that the analyzer must find")
    parser.add_argument("--without", choices=OPERATIONS, help="leave out an operation; the analyzer must find that too")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--probe", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--metrics", help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.bin = args.bin and Path(args.bin).resolve()
    if args.probe:
        return probe(args)
    os.umask(0o077)
    ch.ARGS = types.SimpleNamespace(bin=args.bin, fresh_bin=None, log="info", before_in_place=False, verbose=False)
    ch.SECOND = threading.BoundedSemaphore(1)
    ch.NEIGHBORS = {a: asn_of(a) for a in [*SOURCES, *CLIENTS, SPARE, PROBE_SOURCE, PROBE_CLIENT]}
    ch.DYNAMIC = {}

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    return Soak(args).run()


if __name__ == "__main__":
    sys.exit(main())
