#!/usr/bin/env python3
"""Random operator histories against a real daemon.

Each history starts one daemon with raw loopback BGP peers, applies random
operator events, lets everything settle and compares the daemon with a fresh
one that starts from the same saved config file. The steps of a history are a
function of its seed; `--ops 0,3,7` replays only those steps of it.
"""

import argparse
import collections
import concurrent.futures
import copy
import fcntl
import json
import os
from pathlib import Path
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.request

REPO = Path(__file__).resolve().parents[2]
ARGS = None
V4, V6 = (1, 1), (2, 1)

# ---------------------------------------------------------------- BGP peers


def msg(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def nlri(prefix):
    addr, bits = prefix.split("/")
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    return bytes([int(bits)]) + socket.inet_pton(family, addr)[: (int(bits) + 7) // 8]


def parse_nlri(data, afi):
    out = []
    size, family = (4, socket.AF_INET) if afi == 1 else (16, socket.AF_INET6)
    while data:
        n = (data[0] + 7) // 8
        out.append(socket.inet_ntop(family, data[1 : 1 + n] + bytes(size - n)) + f"/{data[0]}")
        data = data[1 + n :]
    return out


def attr(flags, code, value):
    return bytes([flags, code, len(value)]) + value


def update_message(attrs, tail=b""):
    return msg(2, b"\0\0" + struct.pack("!H", len(attrs)) + attrs + tail)


class Peer(threading.Thread):
    """One router. It redials for as long as `want` is set."""

    keep = gr = False
    offers = (V4, V6)

    def __init__(self, address, asn, port, traits, routes):
        super().__init__(daemon=True)
        self.address, self.asn, self.port = address, asn, port
        self.index = int(address.rsplit(".", 1)[1])
        self.traits, self.routes = traits, copy.deepcopy(routes)
        self.want, self.stop, self.up = True, False, False
        self.sessions = self.downs = 0
        self.view, self.stale, self.families = {}, set(), set()
        self.sock, self.lock = None, threading.Lock()
        self.passwords = [None, "pw1", "pw2"]
        self.last_notification = None
        self.start()

    def run(self):
        while not self.stop:
            if not self.want or not self.port:
                time.sleep(0.03)
                continue
            try:
                self.session()
            except (OSError, EOFError, ValueError):
                pass
            was_up, self.up = self.up, False
            if was_up:
                self.downs += 1
            else:
                self.passwords.append(self.passwords.pop(0))
            if self.sock:
                self.sock.close()
            time.sleep(0.1)

    def recv(self, n):
        data = b""
        while len(data) < n:
            try:
                part = self.sock.recv(n - len(data))
            except socket.timeout:
                now = time.monotonic()
                if self.stop or not self.want or (now > self.open_deadline and not self.up):
                    raise EOFError from None
                if now - self.last_keepalive > 3 and self.up:
                    self.send(msg(4))
                    self.last_keepalive = now
                continue
            if not part:
                raise EOFError
            data += part
        return data

    def read(self):
        size, kind = struct.unpack("!HB", self.recv(19)[16:])
        return kind, self.recv(size - 19)

    def send(self, data):
        with self.lock:
            self.sock.sendall(data)

    def session(self):
        s = self.sock = socket.socket()
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
        if self.passwords[0]:
            key = self.passwords[0].encode()
            addr = struct.pack("=H2s4s120x", socket.AF_INET, b"\0\0", socket.inet_aton("127.0.0.1"))
            s.setsockopt(socket.IPPROTO_TCP, 14, addr + struct.pack("=BBHI80s", 0, 0, len(key), 0, key))
        s.settimeout(0.4)
        s.bind((self.address, 0))
        s.connect(("127.0.0.1", self.port))
        s.settimeout(0.1)
        self.last_keepalive, self.open_deadline = time.monotonic(), time.monotonic() + 5
        caps = self.capabilities()
        body = struct.pack("!BHH4sB", 4, self.asn, 90, socket.inet_aton(f"192.0.2.{self.index}"), len(caps) + 2)
        self.send(msg(1, body + bytes([2, len(caps)]) + caps))
        kind, body = self.read()
        if kind != 1:
            self.last_notification = body[:2].hex()
            raise EOFError
        self.negotiate(body)
        self.send(msg(4))
        while True:
            kind, body = self.read()
            if kind == 3:
                self.last_notification = body[:2].hex()
                raise EOFError
            if kind == 4:
                break
        self.open_view()
        self.sessions += 1
        self.up = True
        self.announce(self.routes)
        while True:
            self.keep = bool(self.traits["gr"]) and self.gr and self.want
            kind, body = self.read()
            if kind == 2:
                self.update(body)
            elif kind == 5:
                self.refresh((body[1], body[3]))
            elif kind == 3:
                self.last_notification = body[:2].hex()
                self.keep = self.keep and self.traits["gr"] == "notification" and self.gr == "n" and body[:2] != b"\x06\x09"
                raise EOFError

    def capabilities(self):
        caps = b"".join(bytes([1, 4]) + struct.pack("!HBB", a, 0, b) for a, b in self.offers)
        caps += bytes([65, 4]) + struct.pack("!I", self.asn)
        if self.traits["refresh"]:
            caps += bytes([2, 0])
        if self.traits["gr"]:
            flags = 0x4000 if self.traits["gr"] == "notification" else 0
            value = struct.pack("!H", flags | 6) + b"".join(struct.pack("!HBB", a, b, 0x80) for a, b in self.offers)
            caps += bytes([64, len(value)]) + value
        return caps

    def open_view(self):
        if not self.keep:
            self.view = {}
        # RFC 4724: routes of a family that the new session does not have go at once.
        self.view = {p: r for p, r in self.view.items() if (V6 if ":" in p else V4) in self.families}
        self.stale = set(self.view)

    def refresh(self, family):
        self.announce({p: r for p, r in self.routes.items() if (":" in p) == (family == V6)}, [family])

    def negotiate(self, body):
        self.families, self.gr = set(), False
        opt = body[10:]
        while opt:
            size, caps = opt[1], opt[2 : 2 + opt[1]]
            opt = opt[2 + size :]
            while caps:
                code, value = caps[0], caps[2 : 2 + caps[1]]
                caps = caps[2 + caps[1] :]
                if code == 1:
                    self.families.add((value[1], value[3]))
                elif code == 64 and len(value) > 2:
                    self.gr = "n" if value[0] & 0x40 else "p"
        self.families = self.families or {V4}

    def announce(self, routes, end=(V4, V6)):
        out = b""
        for prefix, r in routes.items():
            family = V6 if ":" in prefix else V4
            if family not in self.families:
                continue
            path = ([] if self.asn == 65001 else [self.asn]) + r.get("path", [])
            attrs = attr(0x40, 1, b"\0")
            attrs += attr(0x40, 2, bytes([2, len(path)]) + b"".join(struct.pack("!I", a) for a in path) if path else b"")
            if family == V4:
                attrs += attr(0x40, 3, socket.inet_aton(f"192.0.2.{self.index}"))
            if "med" in r:
                attrs += attr(0x80, 4, struct.pack("!I", r["med"]))
            if self.asn == 65001:
                attrs += attr(0x40, 5, struct.pack("!I", 100))
            if r.get("comm"):
                attrs += attr(0xC0, 8, b"".join(struct.pack("!HH", *c) for c in r["comm"]))
            if family == V6:
                nh = socket.inet_pton(socket.AF_INET6, f"2001:db8:ff::{self.index}")
                attrs += attr(0x80, 14, struct.pack("!HBB", 2, 1, 16) + nh + b"\0" + nlri(prefix))
                out += update_message(attrs)
            else:
                out += update_message(attrs, nlri(prefix))
        for family in end:
            if family in self.families:
                out += update_message(attr(0x80, 15, struct.pack("!HB", 2, 1)) if family == V6 else b"")
        self.send(out)

    def change(self, prefix, route):
        """Announce a new version of one route, or withdraw it."""
        if route is None:
            self.routes.pop(prefix, None)
        else:
            self.routes[prefix] = route
        if not self.up:
            return
        try:
            if route is not None:
                self.announce({prefix: route}, ())
            elif ":" not in prefix:
                self.send(msg(2, struct.pack("!H", len(nlri(prefix))) + nlri(prefix) + b"\0\0"))
            elif V6 in self.families:
                self.send(update_message(attr(0x80, 15, struct.pack("!HB", 2, 1) + nlri(prefix))))
        except OSError:
            pass

    def update(self, body):
        wlen = struct.unpack("!H", body[:2])[0]
        gone = parse_nlri(body[2 : 2 + wlen], 1)
        alen = struct.unpack("!H", body[2 + wlen : 4 + wlen])[0]
        attrs, tail = body[4 + wlen : 4 + wlen + alen], body[4 + wlen + alen :]
        if not wlen and not alen and not tail:
            self.end_of_rib(1)
            return
        came, keep = parse_nlri(tail, 1), []
        while attrs:
            flags, code = attrs[0], attrs[1]
            if flags & 0x10:
                size, start = struct.unpack("!H", attrs[2:4])[0], 4
            else:
                size, start = attrs[2], 3
            value, attrs = attrs[start : start + size], attrs[start + size :]
            if code == 15:
                if len(value) == 3:
                    self.end_of_rib(struct.unpack("!H", value[:2])[0])
                    return
                gone += parse_nlri(value[3:], 2)
            elif code == 14:
                came += parse_nlri(value[5 + value[3] :], 2)
                keep.append(f"nh:{value[4 : 4 + value[3]].hex()}")
            else:
                keep.append(f"{code}:{value.hex()}")
        for prefix in gone:
            self.view.pop(prefix, None)
            self.stale.discard(prefix)
        for prefix in came:
            self.view[prefix] = sorted(keep)
            self.stale.discard(prefix)

    def end_of_rib(self, afi):
        for prefix in [p for p in self.stale if (":" in p) == (afi == 2)]:
            self.stale.discard(prefix)
            self.view.pop(prefix, None)


def peer_routes(n):
    return {
        f"10.{n}.1.0/24": {"comm": [(65001, n)]},
        f"10.{n}.2.0/24": {"med": 10 * n},
        f"10.{n}.3.0/24": {"path": [64512, 64999]},
        f"10.{n}.4.0/24": {"comm": [(65535, 0), (65001, 40)]},
        "10.99.0.0/24": {"comm": [(65001, 99)], "path": [64999] * (n % 3)},
        f"2001:db8:{n}::/48": {"comm": [(65001, n)]},
    }


# ---------------------------------------------------------------- the config

NEIGHBORS = {"127.0.0.2": 65002, "127.0.0.3": 65003, "127.0.0.4": 65004, "127.0.0.5": 65001}
DYNAMIC = {"127.0.1.6": 65006, "127.0.1.7": 65007}
GROUPS = ["edge", "members", "core"]
POLICIES = ["pass", "tag", "pref", "drop"]

GRPC_METHODS = {
    m["path"] for m in json.loads((REPO / "docs/reference/grpc-method-inventory.json").read_text())["methods"]
}
PROTO_GROUP_FIELDS = (
    "hold_time max_prefixes max_prefix_restart_seconds md5_password ttl_security ttl_security_hops"
    " families graceful_restart gr_restart_time gr_peer_restart_time_max gr_stale_routes_time"
    " llgr_stale_time local_ipv6_nexthop route_reflector_client route_server_client remove_private_as"
    " add_path_receive add_path_send add_path_send_max import_policy export_policy"
    " import_policy_chain export_policy_chain orr_vantage send_hold_time per_client_best"
    " paths_limit_receive_max required_families min_hold_time discard_path_attributes"
).split()
OPERATOR_HEADER = "# An operator's own file."
CANONICAL_HEADER = "# This file is maintained by rustbgpd."


def bgp_gnmi_path(*tail):
    return [
        {"name": "network-instances"},
        {"name": "network-instance", "key": {"name": "DEFAULT"}},
        {"name": "protocols"},
        {"name": "protocol", "key": {"identifier": "BGP", "name": "BGP"}},
        {"name": "bgp"},
        *[{"name": x} if isinstance(x, str) else x for x in tail],
    ]


def gnmi_key(name, key, value):
    return {"name": name, "key": {key: value}}


def gnmi_neighbor_path(address, *tail):
    return bgp_gnmi_path("neighbors", gnmi_key("neighbor", "neighbor-address", address), "config", *tail)


def gnmi_group_path(name, *tail):
    return bgp_gnmi_path("peer-groups", gnmi_key("peer-group", "peer-group-name", name), "config", *tail)


def gnmi_dynamic_path(prefix, *tail):
    return bgp_gnmi_path(
        "global", "dynamic-neighbor-prefixes", gnmi_key("dynamic-neighbor-prefix", "prefix", prefix), "config", *tail
    )

FIELDS = {
    "description": [None, "left", "right", 'Ümlaut "quoted"'],
    "hold_time": [None, 30, 60],
    "min_hold_time": [None, 10],
    "send_hold_time": [None, 500],
    "max_prefixes": [None, None, 3, 100],
    "max_prefixes_ipv4_unicast": [None, None, 2, 50],
    "max_prefixes_received_ipv4_unicast": [None, None, 3, 60],
    "max_prefixes_out_ipv4_unicast": [None, None, 40, 80],
    "max_prefix_action": [None, "warning", "shutdown", "block"],
    "max_prefix_warning_percent": [None, 80],
    "max_prefix_restart_seconds": [None, 300],
    "remove_private_as": [None, "remove", "all", "replace"],
    "local_ipv6_nexthop": [None, "2001:db8:fe::1", "2001:db8:fe::2"],
    "families": [None, ["ipv4_unicast"], ["ipv4_unicast", "ipv6_unicast"]],
    "required_families": [None, ["ipv4_unicast"]],
    "graceful_restart": [None, True, False],
    "gr_restart_time": [4, 6],
    "gr_peer_restart_time_max": [None, 5],
    "gr_stale_routes_time": [None, 5, 9],
    "gr_eor_grace_time": [None, 1],
    "llgr_stale_time": [None, 3],
    "admin_down": [None, True, False],
    "admin_down_reason": [None, "maintenance", "abuse"],
    "log_level": [None, "debug", "warn"],
    "retain_pre_policy": [None, True, False],
    "fast_external_failover": [None, True, False],
    "route_server_client": [None, True, False],
    "per_client_best": [None, True],
    "route_reflector_client": [None, True, False],
    "send_non_transitive_extended_communities": [None, True],
    "interpret_rfc1997": [None, True, False],
    "rs_control_communities": [None, True, False],
    "accept_origin_validation_state": [None, True],
    "role": [None, "provider", "customer", "peer"],
    "prefix_orf_receive": [None, True],
    "add_path": [None, {"receive": True}, {"send": True, "send_max": 2}],
    "discard_path_attributes": [None, [4], [16]],
    "slow_peer_duration": [None, 20],
    "ttl_security": [None, True, False],
    "md5_password": [None, "pw1", "pw2"],
}
KEEPS_SESSION = sorted(
    "description admin_down_reason log_level gr_eor_grace_time gr_peer_restart_time_max"
    " gr_stale_routes_time local_ipv6_nexthop remove_private_as".split()
)
# Group fields that SetPeerGroup carries. It keeps the others as they are.
GROUP_RPC = (
    "hold_time min_hold_time send_hold_time max_prefixes max_prefix_restart_seconds families required_families"
    " graceful_restart gr_restart_time gr_peer_restart_time_max gr_stale_routes_time llgr_stale_time"
    " local_ipv6_nexthop route_reflector_client route_server_client remove_private_as per_client_best"
    " discard_path_attributes import_policy_chain export_policy_chain"
).split()

MUTATIONS = (
    "neighbor-field " * 8 + "group-field " * 4 + "neighbor-label " * 3 + "neighbor-add " * 2 + "neighbor-delete "
    + "neighbor-group " * 2 + "neighbor-chain " * 2 + "neighbor-inline group-chain group-add group-delete "
    + "policy-edit " * 4 + "policy-add policy-delete " + "global-chain " * 2 + "neighbor-set " * 2 + "dynamic " * 2
    + "conditional " * 2 + "honor " * 2 + "group-label dynamic-limit explain reject-retention epoch-style epoch-style"
).split()


def base_model(r):
    m = {
        "config_epoch": r.choice([1 if ARGS.before_in_place else None, 2]),
        "global": {"ebgp_requires_policy": True},
        "policy": {
            "import_chain": ["pass"],
            "export_chain": ["pass"],
            "definitions": {
                "pass": {"default_action": "permit", "statements": []},
                "tag": {"default_action": "permit", "statements": [{"action": "permit", "prefix": "0.0.0.0/0", "le": 32, "set_community_add": ["65001:500"]}]},
                "pref": {
                    "default_action": "permit",
                    "statements": [{"action": "permit", "match_community": ["65001:99"], "set_local_pref": 200}],
                },
            },
            "neighbor_sets": {"trusted": {"addresses": ["127.0.0.2"], "remote_asns": [], "peer_groups": []}},
        },
        "peer_groups": {
            "edge": {"families": ["ipv4_unicast", "ipv6_unicast"], "gr_restart_time": 5},
            "members": {"gr_restart_time": 4, "hold_time": 60},
        },
        "neighbors": {
            "127.0.0.2": {"remote_asn": 65002, "peer_group": "edge"},
            "127.0.0.3": {"remote_asn": 65003, "gr_restart_time": 5},
        },
        "dynamic_neighbors": {"127.0.1.0/24": {"peer_group": "members", "remote_asn": 0}} if r.random() < 0.7 else {},
    }
    if r.random() < 0.6:
        m["policy"]["rpol_files"] = ["pol/x.rpol"]
        m["policy"]["datasets"] = {"customers": {"path": "data/customers.list"}}
        m["policy"]["import_chain"] = ["pass", "rp-in"]
    if r.random() < 0.4:
        m["neighbors"]["127.0.0.5"] = {"remote_asn": 65001, "gr_restart_time": 5}
    return m


def put(table, key, value):
    if value is None:
        table.pop(key, None)
    else:
        table[key] = copy.deepcopy(value)


def statement(r):
    s = {"action": r.choice(["permit", "permit", "permit", "deny"])}
    matches = {
        "match_community": [r.choice(["65001:99", "65001:2", "65001:3", "65001:40"])],
        "prefix": r.choice(["10.99.0.0/16", "10.2.0.0/16", "10.3.0.0/16"]),
        "match_neighbor_set": "trusted",
        "match_as_path_length_ge": 2,
    }
    sets = {
        "set_local_pref": r.choice([50, 150, 250]),
        "set_med": r.choice([5, 77]),
        "set_community_add": [r.choice(["65001:501", "65001:502", "LC:65001:1:7"])],
        "set_community_remove": ["65001:99"],
        "set_as_path_prepend": {"asn": 65001, "count": 2},
    }
    deny = s["action"] == "deny"
    for key in r.sample(sorted(matches), r.choice([1, 2]) if deny else r.choice([0, 1, 1])) or ["prefix"]:
        s[key] = matches[key] if len(s) > 1 or deny or r.random() < 0.7 else "0.0.0.0/0" if key == "prefix" else matches[key]
    if "prefix" in s:
        s["le"] = 32
    for key in [] if deny else r.sample(sorted(sets), r.choice([1, 2])):
        s[key] = sets[key]
    return s


def pick_chain(r, m):
    names = list(m["policy"]["definitions"]) + (["rp-in", "rp-mark"] if m["policy"].get("rpol_files") else [])
    return r.sample(names, min(len(names), r.choice([1, 1, 2]))) or None


def mutate(r, m, kind=None):
    """Change one thing in the model; return its kind."""
    kind = kind or r.choice(MUTATIONS)
    pol = m["policy"]
    n = r.choice(list(m["neighbors"].values()) or [{}])
    g = r.choice(list(m["peer_groups"].values()) or [{}])
    way = r.choice(["import", "export"])
    if kind == "neighbor-field":
        for key in r.sample(sorted(FIELDS), r.choice([1, 1, 1, 2, 3])):
            put(n, key, r.choice(FIELDS[key]))
            kind += ":" + key
    elif kind == "neighbor-label":
        key = r.choice(KEEPS_SESSION)
        put(n, key, r.choice([v for v in FIELDS[key] if v != n.get(key)]))
        kind += ":" + key
    elif kind == "group-field":
        key = r.choice(sorted(set(FIELDS) - {"description"}))
        put(g, key, r.choice(FIELDS[key]))
        kind += ":" + key
    elif kind == "group-label":
        key = r.choice([k for k in KEEPS_SESSION if k != "description"])
        put(g, key, r.choice(FIELDS[key]))
        kind += ":" + key
    elif kind == "neighbor-add":
        a = r.choice(list(NEIGHBORS))
        if a not in m["neighbors"]:
            m["neighbors"][a] = {"remote_asn": NEIGHBORS[a], "gr_restart_time": 5}
            put(m["neighbors"][a], "peer_group", r.choice([None, *m["peer_groups"]]))
    elif kind == "neighbor-delete":
        m["neighbors"].pop(r.choice(list(NEIGHBORS)), None)
    elif kind == "neighbor-group":
        put(n, "peer_group", r.choice([None, *m["peer_groups"]]))
    elif kind == "neighbor-chain":
        n.pop(way + "_policy", None)
        put(n, way + "_policy_chain", r.choice([None, pick_chain(r, m)]))
    elif kind == "neighbor-inline":
        n.pop(way + "_policy_chain", None)
        put(n, way + "_policy", r.choice([None, [statement(r)]]))
    elif kind == "group-chain":
        put(g, way + "_policy_chain", r.choice([None, pick_chain(r, m)]))
    elif kind == "group-add":
        m["peer_groups"].setdefault(r.choice(GROUPS), {"gr_restart_time": 5})
    elif kind == "group-delete":
        name = r.choice(GROUPS)
        text = json.dumps([m["neighbors"], m["dynamic_neighbors"], pol["neighbor_sets"]])
        if f'"{name}"' not in text:
            m["peer_groups"].pop(name, None)
    elif kind == "policy-edit":
        name = r.choice(list(pol["definitions"]) or ["pass"])
        action = r.choice(["permit", "permit", "permit", "deny"])
        pol["definitions"][name] = {"default_action": action, "statements": [statement(r) for _ in range(r.choice([0, 1, 1, 2]))]}
    elif kind == "policy-add":
        pol["definitions"][r.choice(POLICIES)] = {"default_action": "permit", "statements": [statement(r)]}
    elif kind == "policy-delete":
        name = r.choice(POLICIES)
        text = json.dumps([m["neighbors"], m["peer_groups"], {k: v for k, v in pol.items() if k != "definitions"}])
        if f'"{name}"' not in text:
            pol["definitions"].pop(name, None)
    elif kind == "global-chain":
        put(pol, way + "_chain", r.choice([None, pick_chain(r, m), pick_chain(r, m)]))
    elif kind == "neighbor-set":
        trusted = {
            "addresses": r.sample(["127.0.0.2", "127.0.0.3", "127.0.1.6"], r.choice([0, 1, 2])),
            "remote_asns": r.sample([65003, 65006], r.choice([0, 1])),
            "peer_groups": r.sample(list(m["peer_groups"]), min(len(m["peer_groups"]), r.choice([0, 1]))),
        }
        pol["neighbor_sets"]["trusted"] = trusted if any(trusted.values()) else {**trusted, "remote_asns": [65002]}
    elif kind == "dynamic":
        d = m["dynamic_neighbors"]
        prefix = r.choice(["127.0.1.0/24", "127.0.1.6/32"])
        if prefix in d and r.random() < 0.6:
            d.pop(prefix)
        elif m["peer_groups"]:
            d[prefix] = {"peer_group": r.choice(list(m["peer_groups"])), "remote_asn": r.choice([0, 0, 65006])}
    elif kind == "conditional":
        if "conditional_advertisements" in pol and r.random() < 0.4:
            for x in [*m["neighbors"].values(), *m["peer_groups"].values()]:
                x.pop("conditional_advertisements", None)
            pol.pop("conditional_advertisements")
        else:
            pol["conditional_advertisements"] = {
                "backup": {
                    "advertise_policy": r.choice(list(pol["definitions"]) or ["pass"]),
                    "advertise_if": r.choice(["absent", "present"]),
                    "condition_prefixes": [r.choice(["10.2.1.0/24", "10.3.1.0/24"])],
                    "settle_time": r.choice([0, 1]),
                }
            }
            r.choice([n, g])["conditional_advertisements"] = ["backup"]
    elif kind == "honor":
        put(m["global"], r.choice(["honor_graceful_shutdown", "honor_blackhole"]), r.choice([None, True, False]))
    elif kind == "dynamic-limit":
        put(m["global"], "dynamic_neighbor_limit", r.choice([None, 2, 50]))
    elif kind == "explain":
        put(pol, "explain", r.choice([None, {"enabled": False}, {"enabled": True}]))
    elif kind == "reject-retention":
        put(pol, "reject_retention", r.choice([None, {"enabled": False}, {"enabled": True}]))
    elif kind == "epoch-style":  # the same meaning, written in another way
        if m["config_epoch"] == 2:
            put(m["global"], "ebgp_requires_policy", True if ARGS.before_in_place else r.choice([None, True]))
        else:
            m["config_epoch"] = 1 if ARGS.before_in_place else r.choice([None, 1])
    elif kind == "restart-required":
        what = r.choice(["router_id", "epoch", "requires_policy", "flowspec"])
        if what == "router_id":
            m["global"]["router_id"] = r.choice(["192.0.2.101", "192.0.2.102"])
        elif what == "epoch":
            m["config_epoch"] = 2 if m["config_epoch"] != 2 else 1
            m["global"]["ebgp_requires_policy"] = True
        elif what == "requires_policy":
            m["global"]["ebgp_requires_policy"] = False
        else:
            m["flowspec"] = {"validation": "rfc8955" if "flowspec" not in m else "off"}
        kind += ":" + what
    return kind


def toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{k} = {toml_value(x)}" for k, x in v.items()) + " }"
    return json.dumps(v, ensure_ascii=False)


def toml_table(name, table):
    return f"[{name}]\n" + "".join(f"{k} = {toml_value(v)}\n" for k, v in table.items())


def render(m, root):
    out = "# An operator's own file.\n"
    if m["config_epoch"]:
        out += f"config_epoch = {m['config_epoch']}\n"
    out += m.get("junk", "")
    fixed = {"asn": 65001, "router_id": "192.0.2.1", "listen_port": 0, "listen_addresses": ["127.0.0.1"], "runtime_state_dir": f"{root}/state"}
    out += toml_table("global", {**fixed, **m["global"]})
    out += toml_table("global.telemetry", {"prometheus_addr": "127.0.0.1:0", "log_format": "json"})
    out += toml_table("global.telemetry.grpc_uds", {"path": f"{root}/state/grpc.sock"})
    if "flowspec" in m:
        out += toml_table("flowspec", m["flowspec"])
    pol = m["policy"]
    out += toml_table("policy", {k: v for k, v in pol.items() if not isinstance(v, dict)})
    for key in ("explain", "reject_retention"):
        if key in pol:
            out += toml_table(f"policy.{key}", pol[key])
    for key in ("definitions", "neighbor_sets", "datasets", "conditional_advertisements"):
        for name, table in pol.get(key, {}).items():
            out += toml_table(f"policy.{key}.{name}", table)
    for name, table in m["peer_groups"].items():
        out += toml_table(f"peer_groups.{name}", table)
    for address, table in m["neighbors"].items():
        out += toml_table("[neighbors]", {"address": address, **table})
    for prefix, table in m["dynamic_neighbors"].items():
        out += toml_table("[dynamic_neighbors]", {"prefix": prefix, **table})
    return out


def rpol(version):
    return f"""dataset asn-set customers

policy rp-in {{
  term known {{ if route.origin-as in customers {{ add community 65001:{700 + version}; accept }} }}
  term rest {{ accept }}
}}

policy rp-mark {{
  term mark {{ if route.communities has 65001:{2 + version % 2} {{ set med {900 + version}; accept }} }}
  term rest {{ accept }}
}}
"""


# ---------------------------------------------------------------- the daemon


class Finding(Exception):
    pass


class Daemon:
    output = subprocess.PIPE

    def __init__(self, root, binary):
        self.root, self.binary = root, Path(binary)
        self.config = root / "c.toml"
        self.log, self.proc = [], None

    def start(self):
        self.mark = len(self.log)
        # SIGXFSZ stays ignored, so a file size limit acts like a full disk.
        self.proc = subprocess.Popen(
            [str(self.binary / "rustbgpd"), str(self.config)],
            stdout=self.output,
            stderr=subprocess.STDOUT,
            restore_signals=False,
            env={**os.environ, "RUST_LOG": ARGS.log},
            cwd=self.root,
        )
        threading.Thread(target=self.pump, args=(self.proc.stdout,), daemon=True).start()
        deadline = time.monotonic() + 40
        while not self.since("rustbgpd ready:"):
            if self.proc.poll() is not None:
                time.sleep(0.1)
                raise Finding(f"start: the daemon exits with {self.proc.returncode}: " + self.tail())
            if time.monotonic() > deadline:
                raise Finding("start: the daemon did not become ready: " + self.tail())
            time.sleep(0.02)
        self.port = int(self.wait_field("BGP listener bound", "addr").rsplit(":", 1)[1])
        self.metrics = self.wait_field("metrics server listening", "addr")

    def pump(self, stream):
        for line in stream:
            self.log.append(line.decode(errors="replace").rstrip())

    def since(self, text, mark=None):
        return next((x for x in self.log[self.mark if mark is None else mark :] if text in x), None)

    def wait_field(self, text, key):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            line = self.since(text)
            if line:
                return json.loads(line)["fields"][key]
            time.sleep(0.02)
        raise Finding(f"start: no log line {text!r}")

    def tail(self, n=5):
        return " | ".join(x[:300] for x in self.log[-n:] if x)

    def alive(self):
        return self.proc.poll() is None

    def cmd(self, *args):
        return [str(self.binary / "rbgp"), "-s", f"unix://{self.root}/state/grpc.sock", "-j", *map(str, args)]

    def rbgp(self, *args, timeout=60):
        p = subprocess.run(self.cmd(*args), capture_output=True, text=True, timeout=timeout, cwd=self.root, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr

    def json(self, *args):
        rc, out, err = self.rbgp(*args)
        try:
            return json.loads(out)
        except ValueError:
            return {"rc": rc, "error": err.strip()[:300]}

    def grpc(self, method, payload=None, timeout=60, proto="rustbgpd.proto"):
        method = "/" + method.lstrip("/")
        if method not in GRPC_METHODS:
            raise Finding(f"gRPC method {method} is not in the method inventory")
        command = ["grpcurl", "-plaintext", "-import-path", str(REPO / "proto"), "-proto", proto]
        if payload is not None:
            command += ["-d", json.dumps(payload)]
        command += [f"unix://{self.root}/state/grpc.sock", method.lstrip("/")]
        p = subprocess.run(command, capture_output=True, text=True, timeout=timeout, cwd=self.root, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr

    def gnmi(self, payload, timeout=60):
        if "/gnmi.gNMI/Set" not in GRPC_METHODS:
            raise Finding("gNMI Set is not in the method inventory")
        command = [
            "grpcurl", "-plaintext", "-import-path", str(REPO / "proto"),
            "-proto", "github.com/openconfig/gnmi/proto/gnmi/gnmi.proto",
            "-d", json.dumps(payload), f"unix://{self.root}/state/grpc.sock", "gnmi.gNMI/Set",
        ]
        p = subprocess.run(command, capture_output=True, text=True, timeout=timeout, cwd=self.root, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr

    def http(self, path):
        try:
            with urllib.request.urlopen(f"http://{self.metrics}{path}", timeout=5) as f:
                return f.read().decode()
        except OSError as e:
            return f"error {e}"

    def stop(self, sig=signal.SIGTERM, timeout=60):
        if self.alive():
            self.proc.send_signal(sig)
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise Finding(f"stop: no exit within {timeout} s after signal {sig}: " + self.tail()) from None


VOLATILE = re.compile(
    r"uptime|_unix_|^last_|^messages_|^updates_|^notifications_|flap_count|age_|_age$|^age$|timestamp|generation"
    r"|session_id|routes_evaluated|_permitted$|_denied$|_blocked$|selection_deferral|hits|eval_errors|received_at|local_port|remote_port|_since|_for_ms$|_millis$"
)
SKIP_GAUGES = re.compile(
    r"^process_|_blocked|export_attr_sets|update_group|_milliseconds|_seconds|_microseconds|watermark|history_depth|selection_deferral|_bytes|generation|grpc|channel|queue|uptime|timestamp|capacity|_memory|allocat|intern"
    r"|slots$|epoch|runtime_config|tokio|session_id|info$"
)


def scrub(x):
    if isinstance(x, dict):
        return {k: scrub(v) for k, v in x.items() if not VOLATILE.search(k)}
    if isinstance(x, list):
        return [scrub(v) for v in x]
    return x


def by(rows, *keys):
    if isinstance(rows, list) and all(isinstance(x, dict) for x in rows):
        return sorted(rows, key=lambda x: [str(x.get(k)) for k in keys])
    return rows


def file_diff(d, path=None):
    """What the daemon itself sees between a file and its running config."""
    plan = d.json("config", "plan", path or d.config)
    return {k: plan.get(k) for k in ("status", "restart_required_sections", "supported_sections", "unsupported_sections", "error")}


def snapshot(d, peers, doctor=True):
    s = {}
    rows = d.json("neighbor")
    s["neighbors"] = by(scrub(rows), "address")
    for a in [x["address"] for x in rows] if isinstance(rows, list) else []:
        s[f"neighbor {a}"] = scrub(d.json("neighbor", a))
        for view in (["received", a], ["received", a, "--rejected"], ["advertised", a]):
            s["rib " + " ".join(view)] = by(scrub(d.json("rib", *view)), "prefix", "path_id")
        s[f"chain {a}"] = d.json("policy", "chain", "show", "--neighbor", a)
    s["best"] = by(scrub(d.json("rib")), "prefix", "path_id")
    s["effective"] = effective(d)
    s["global chain"] = d.json("policy", "chain", "show", "--global")
    for what in ("policy", "neighbor-set", "peer-group"):
        rows = d.json(what, "list")
        s[what] = by(rows, "name")
        for row in rows if isinstance(rows, list) else []:
            s[f"{what} {row['name']}"] = d.json(what, "get", row["name"])
    s["dynamic"] = by(scrub(d.json("dynamic-neighbor", "list")), "prefix")
    s["conditional"] = scrub(d.json("policy", "conditional-advertisements"))
    stats = scrub(d.json("policy", "stats", "--direction", "both"))
    s["stats"] = {k: by(v, "peer_address", "direction", "name") for k, v in stats.items()}
    s["global"] = scrub(d.json("global"))
    s["pending confirm"] = d.json("config", "status").get("confirmation", {}).get("status") == "pending"
    s["readyz"] = d.http("/readyz").strip()
    s["file"] = file_diff(d)
    gauges, text = {}, d.http("/metrics")
    kinds = dict(re.findall(r"^# TYPE (\S+) (\S+)", text, re.M))
    for line in text.splitlines():
        name = re.split(r"[{ ]", line, maxsplit=1)[0]
        if kinds.get(name) == "gauge" and not SKIP_GAUGES.search(name):
            key, value = line.rsplit(" ", 1)
            if value != "0":  # a series at zero can also be absent
                gauges[key] = value
    s["gauges"] = gauges
    s["peers in metrics"] = sorted(set(re.findall(r'^bgp_peer_\w+{.*?peer="([^"]*)"', text, re.M)))
    s["wire"] = {p.address: dict(p.view) if p.up else None for p in peers}
    s["stale"] = {p.address: sorted(p.stale) for p in peers if p.up}
    s["up"] = {p.address: sorted(p.families) if p.up else None for p in peers}
    if doctor:
        report = d.json("doctor", "--output", d.root / "doctor.tgz")
        s["doctor"] = {re.sub(r"\.\d{4,}$", "", c["name"]): c["status"] for c in report.get("checks", [])} or report
    # Group numbers follow the order of events; what counts is who shares one.
    groups = collections.defaultdict(list)
    for key, value in s.items():
        if key.startswith("neighbor ") and str(value.get("update_group")).startswith("group:"):
            groups[value["update_group"]].append(value)
    for members in groups.values():
        name = "with " + " ".join(sorted(x["address"] for x in members))
        for x in members:
            x["update_group"] = name
    return json.loads(json.dumps(s, sort_keys=True).replace(str(d.root), "ROOT"))


def effective(d):
    config = d.json("config", "effective")
    for key, name in (("neighbors", "address"), ("dynamic_neighbors", "prefix")):
        config[key] = by(config.get(key), name)  # their order has no meaning
    return config


RUNTIME = re.compile(  # what a neighbor's detail says about its session instead of its settings
    r"admin_state|graceful_shutdown|_dirty|^state$|negotiat|^prefixes|update_group|_mode$|resync|^rib_status|_pending|_available$|^local_|^peer_|remote_router|^tcp_|^gr_|stale|route_refresh|path_mtu|^slow|_status$|capabilit|^extended|families$|orf|^paths_limits"
)


def settings(d):
    """The settings in use, as far as they show without a session."""
    s = {}
    for a in [x["address"] for x in d.json("neighbor") if not x["is_dynamic"]]:
        row = s[f"neighbor {a}"] = {k: v for k, v in scrub(d.json("neighbor", a)).items() if not RUNTIME.search(k)}
        limits = row.pop("inbound_prefix_limits", None) or []
        row["limits"] = [{k: x.get(k) for k in ("family", "scope", "stage", "limit")} for x in limits]
        row.pop("outbound_prefix_limits", None)  # only listed while a session runs
        s[f"chain {a}"] = d.json("policy", "chain", "show", "--neighbor", a)
    s["effective"] = effective(d)
    s["global chain"] = d.json("policy", "chain", "show", "--global")
    s["dynamic"] = by(scrub(d.json("dynamic-neighbor", "list")), "prefix")
    for what in ("policy", "neighbor-set", "peer-group"):
        rows = d.json(what, "list")
        s[what] = by(rows, "name")
        for row in rows if isinstance(rows, list) else []:
            s[f"{what} {row['name']}"] = d.json(what, "get", row["name"])
    s["global"] = scrub(d.json("global"))
    s["file"] = file_diff(d)
    return json.loads(json.dumps(s, sort_keys=True).replace(str(d.root), "ROOT"))


def compare(a, b):
    out = []

    def walk(path, x, y):
        if x == y:
            return
        if isinstance(x, dict) and isinstance(y, dict):
            for k in sorted(set(x) | set(y)):
                walk(f"{path}/{k}", x.get(k, "<absent>"), y.get(k, "<absent>"))
        elif isinstance(x, list) and isinstance(y, list) and len(x) == len(y):
            for i, (p, q) in enumerate(zip(x, y)):
                walk(f"{path}[{i}]", p, q)
        else:
            out.append(f"{path}: used={json.dumps(x)[:300]} fresh={json.dumps(y)[:300]}")

    walk("", a, b)
    return out


# ---------------------------------------------------------------- one history

STEPS = (
    "sighup " * 7 + "apply " * 5 + "confirm " * 6 + "rollback " * 3 + "refused " * 2 + "rpc " * 7 + "toggle " * 4
    + "peer " * 3 + "kill " * 4 + "restart " * 2 + "prepared-restart fault fault fault external external race race"
    " restart-required next-session " + "in-place " * 6
).split()
# Opt-in steps for edits through gRPC/gNMI and concurrent writers.  Keeping them
# out of STEPS by default preserves the step choices of existing seeds.
OTHER_DOOR_STEPS = ("grpc " * 8 + "gnmi " * 6 + "concurrent " * 4).split()


def admin_down(m, address):
    n = m["neighbors"].get(address, {})
    return n.get("admin_down", m["peer_groups"].get(n.get("peer_group"), {}).get("admin_down", False))


class History:
    marker_lost = reload_refused = auto_reverted = behind = kept_ipv6 = False

    def __init__(self, seed, only=None):
        self.seed = seed
        self.count = collections.Counter()
        self.trace, self.findings = [], []
        self.root = Path(ARGS.work) / f"{seed}"
        shutil.rmtree(self.root, ignore_errors=True)
        self.a, self.b, self.c = (self.root / x for x in "abc")
        for root in (self.a, self.b, self.c):
            for path in (root / "state", root / "pol", root / "data"):
                path.mkdir(parents=True)
            root.chmod(0o700)
            (root / "state").chmod(0o700)
        r = random.Random(f"{seed}/base")
        self.external = [0, 0]
        self.write_external()
        base = base_model(r)
        for _ in range(50):
            self.model = copy.deepcopy(base)
            kinds = [mutate(r, self.model) for _ in range(r.choice([0, 2, 4]))]
            if self.valid(self.model):
                break
        self.note("base", kinds)
        self.traits = {
            a: {"refresh": r.random() < 0.85, "gr": r.choice([None, "plain", "plain", "notification"])}
            for a in [*NEIGHBORS, *DYNAMIC]
        }
        pool = STEPS + OTHER_DOOR_STEPS if ARGS.grpc_edits else STEPS
        kinds = ARGS.steps.split(",") if ARGS.steps else [r.choice(pool) for _ in range(r.randint(3, 8))]
        if ARGS.also:
            kinds = [x for kind in kinds for x in (kind, ARGS.also)]
        self.steps = [(i, kind) for i, kind in enumerate(kinds) if only is None or i in only]
        if not self.steps:
            raise ValueError(f"seed {seed}: no operations selected")
        # What the operator has set at runtime.
        self.disabled, self.enabled, self.drained = set(), set(), set()
        self.need_restart = self.reset_all = self.reset_dynamic = self.fault = False
        self.rows, self.newest = {}, None
        self.daemon, self.fresh = Daemon(self.a, ARGS.bin), None
        self.peers, self.others = [], []

    def note(self, what, *rest):
        words = [x if isinstance(x, str) else json.dumps(x, ensure_ascii=False, default=str) for x in rest]
        self.trace.append(" ".join([what, *words]))
        if ARGS.verbose:
            print(f"[{self.seed}] {self.trace[-1]}", flush=True)

    def check_operator_file(self, why):
        text = self.daemon.config.read_text()
        if OPERATOR_HEADER not in text:
            self.findings.append(f"comments: operator file header is gone after {why}: {text[:180]!r}")
        elif CANONICAL_HEADER in text:
            self.findings.append(f"comments: operator file became canonical after {why}")
        self.count[f"comments {why}: operator file preserved"] += 1

    def check_canonical(self, why):
        text = self.daemon.config.read_text()
        if not text.startswith(CANONICAL_HEADER) or OPERATOR_HEADER in text:
            self.findings.append(f"comments: runtime mutation after {why} did not write the canonical file: {text[:220]!r}")
        self.count["comments: canonical rewrite checked"] += 1

    # files

    def write(self, path, text):
        tmp = path.with_name(path.name + ".edit")
        tmp.write_text(text)
        tmp.chmod(0o600)
        tmp.rename(path)

    def write_external(self):
        lists = ["65002\n65003\n", "65003\n64999\n", "65002\n65006\n"]
        for root in (self.a, self.b, self.c):
            self.write(root / "pol/x.rpol", rpol(self.external[0]))
            self.write(root / "data/customers.list", lists[self.external[1] % 3])

    def candidate_file(self, m, name="cand.toml"):
        self.kept_ipv6 |= name == "cand.toml" and "local_ipv6_nexthop" in str(m) + str(self.model)
        self.write(self.a / name, render(m, self.a))
        return self.a / name

    def valid(self, m):
        path = self.candidate_file(m, "check.toml")
        return subprocess.run([f"{ARGS.bin}/rustbgpd", "--check", str(path)], capture_output=True).returncode == 0

    def candidate(self, r, kinds=None):
        for _ in range(12):
            m = copy.deepcopy(self.model)
            done = [mutate(r, m, r.choice(kinds) if kinds else None) for _ in range(r.choice([1, 1, 1, 2, 3]))]
            if m != self.model and self.valid(m):
                return m, done
        return copy.deepcopy(self.model), ["none"]

    def on_disk(self, m):
        """Differences between the saved file and a model, as the offline diff sees them."""
        path = self.candidate_file(m, "model.toml")
        command = [f"{ARGS.bin}/rustbgpd", "--diff", str(path), str(self.daemon.config), "--json"]
        p = subprocess.run(command, capture_output=True, text=True)
        try:
            j = json.loads(p.stdout)
        except ValueError:
            raise Finding(f"file: the saved config does not load: {p.stderr[:600]}") from None
        return j if j.get("has_any_changes") else None

    def expect_disk(self, models, why):
        for m in models:
            if self.on_disk(m) is None:
                if m is not self.model:
                    self.adopt(m)
                return
        j = self.on_disk(models[0])
        changes = {k: v for k, v in {**j.get("reload_applied", {}), **j}.items() if v and k not in ("reload_applied", "summary")}
        raise Finding(f"file: after {why} the saved config is not the expected one: {json.dumps(changes)[:900]}")

    def adopt(self, m):
        self.touch(m)
        self.model = m
        self.forget_deleted()

    def touch(self, m):
        """Remember the settings that a running session takes only at its next start."""
        old = self.model
        if old["peer_groups"] != m["peer_groups"] or old["dynamic_neighbors"] != m["dynamic_neighbors"]:
            self.reset_dynamic = True
        if any(old["policy"].get(k) != m["policy"].get(k) for k in ("explain", "reject_retention")):
            self.reset_all = True
        if str(old).count("'retain_pre_policy': True") != str(m).count("'retain_pre_policy': True"):
            self.reset_all = True  # a session without enhanced route refresh keeps the routes from its next start

    def forget_deleted(self, *models):
        for toggles in (self.disabled, self.enabled, self.drained):
            toggles -= {a for a in toggles for m in models or [self.model] if a in NEIGHBORS and a not in m["neighbors"]}

    def remember_row(self):
        rows = [] if self.need_restart else self.daemon.json("config", "history").get("entries")
        if rows and rows[0]["sha256"] != self.newest:  # history is best effort: a full disk can lose a row
            self.newest = rows[0]["sha256"]
            self.rows[self.newest] = copy.deepcopy(self.model)

    # daemon and peers

    def start_daemon(self):
        self.daemon.start()
        for p in self.peers:
            p.port = self.daemon.port
        self.disabled, self.enabled, self.drained = set(), set(), set()
        self.need_restart = self.reset_all = self.reset_dynamic = self.marker_lost = False
        self.reload_refused = self.auto_reverted = self.kept_ipv6 = self.behind = False

    def make_peers(self, port, like=()):
        routes = {p.address: p.routes for p in like}
        return [
            Peer(a, asn, port, self.traits[a], routes.get(a) or peer_routes(int(a.rsplit(".", 1)[1])))
            for a, asn in {**NEIGHBORS, **DYNAMIC}.items()
        ]

    def settle(self, timeout=6):
        """Wait until the sessions and their routes stay the same for a moment."""
        end, last, since = time.monotonic() + timeout, None, time.monotonic()
        while time.monotonic() < end:
            now = [(p.up, p.sessions, len(p.view)) for p in self.peers]
            if now != last:
                last, since = now, time.monotonic()
            elif time.monotonic() - since > 0.5:
                break
            time.sleep(0.05)

    def after(self, fault=False):
        """Notice a daemon that stopped by itself, and restart it as a supervisor does."""
        end = time.monotonic() + 20
        while self.daemon.alive():
            ready = self.daemon.http("/readyz").strip()
            if ready == "ready":
                return False
            if time.monotonic() > end:
                raise Finding(f"ready: /readyz stays {ready!r}: {self.daemon.tail()}")
            time.sleep(0.1)
        time.sleep(0.1)
        code = self.daemon.proc.returncode
        why = next((x for x in reversed(self.daemon.log) if re.search("fail-stop|fenc|panick", x)), "")[:700]
        self.note(" the daemon stopped by itself", code, why)
        self.count[f"self-stop {code}"] += 1
        if code != 70 or not fault:
            self.findings.append(f"exit: the daemon stopped by itself with {code} and no fault was injected: {why}")
        self.unblock()
        self.start_daemon()
        return True

    def may_reset(self, changes, m):
        """The neighbors whose session a plan or a reload may reset."""
        applied, dynamic = changes.get("reload_applied", {}), set(DYNAMIC)
        out = {a for a in NEIGHBORS if a not in m["neighbors"] or admin_down(m, a) != admin_down(self.model, a)}
        for n in applied.get("neighbors", {}).get("changed", []):
            if any(c["impact"] == "session_reset" for c in n["changes"]):
                out.add(n["address"])
        for e in applied.get("effective_neighbor_impact", []):
            if e["kind"] != "policy_chain":
                out |= dynamic if "/" in e["address"] else {e["address"]}
        return out | dynamic if applied.get("dynamic_neighbors_changed") else out

    def watch(self):
        return {p: p.downs for p in self.peers if p.up}

    def check_no_reset(self, before, what, allowed=()):
        time.sleep(0.25)
        metrics = self.daemon.http("/metrics")
        for p, downs in before.items():
            if p.address not in allowed and p.downs != downs and f'bgp_max_prefix_latched{{interface="",peer="{p.address}"}} 1' not in metrics:
                self.findings.append(f"reset: {what} announced no reset, but {p.address} went down ({p.last_notification})")

    # one history

    def run(self):
        started = time.monotonic()
        try:
            self.write(self.daemon.config, render(self.model, self.a))
            self.start_daemon()
            self.check_operator_file("startup")
            self.peers = self.make_peers(self.daemon.port)
            self.settle()
            self.remember_row()
            for i, kind in self.steps:
                self.note(f"step {i} {kind}")
                self.count[f"step {kind}"] += 1
                r = random.Random(f"{self.seed}/{i}")
                pause = r.random() < 0.5
                getattr(self, "do_" + kind.replace("-", "_"))(r)
                if not self.daemon.alive():
                    self.after()
                self.expect_disk([self.model], kind)
                if kind in ("sighup", "external"):
                    self.check_operator_file(kind)
                if kind in ("confirm", "in-place", "rollback", "fault", "kill", "restart", "prepared-restart", "race", "grpc", "gnmi", "concurrent"):
                    self.same_settings(kind)
                if pause:
                    self.settle()
            self.finish()
        except Finding as e:
            self.findings.append(str(e))
        except Exception:
            self.findings.append("driver: " + traceback.format_exc())
        finally:
            self.unblock()
            for p in self.peers + self.others:
                p.stop = True
            for d in (self.daemon, self.fresh):
                if d and d.proc:
                    d.proc.kill()
                    d.proc.wait()
            if self.fresh:
                SECOND.release()
        self.findings += ["panic: " + x[:400] for x in self.daemon.log if "panicked at" in x]
        if self.findings or ARGS.keep:
            (self.root / "used.log").write_text("\n".join(self.daemon.log))
            (self.root / "trace.txt").write_text("\n".join(self.trace + self.findings))
            if self.fresh:
                (self.root / "fresh.log").write_text("\n".join(self.fresh.log))
        else:
            shutil.rmtree(self.root, ignore_errors=True)
        self.seconds = time.monotonic() - started
        return self

    # the file and SIGHUP

    def reload(self, m, kinds):
        """Put a file in place and SIGHUP; true if the reload is complete."""
        diff = self.daemon.json("config", "diff", self.candidate_file(m))
        resets = diff.get("summary", {}).get("sessions_will_reset")
        before = self.watch()
        self.write(self.daemon.config, render(m, self.a))
        rc, out, err = self.daemon.rbgp("reload", timeout=120)
        record = (json.loads(out).get("record") or {}) if out.startswith("{") else {}
        keys = ("outcome", "route", "reason_code", "failure_bucket", "failure_target", "error", "message", "detail", "unapplied", "pending_restart_required_fields")
        self.note(" reload", kinds, rc, {k: record[k] for k in keys if record.get(k)}, err[-300:], f"resets={resets}")
        self.count[f"reload {record.get('outcome')} {record.get('route')}"] += 1
        self.reload_refused = rc in (2, 3)
        self.behind &= rc != 0
        self.touch(m)
        if rc == 2:  # the knob is adopted; a peer without Route Refresh stays behind until it reconnects
            self.behind = True
            left = {x.get("bucket", "") for x in record.get("unapplied", [])}
            if left - {"honor_blackhole.apply", "honor_graceful_shutdown.apply"}:
                self.findings.append(f"partial: a reload of {kinds} left {left}")
        allowed = self.may_reset(diff, m)
        if resets == 0:  # only what the file removes or shuts down
            allowed = self.may_reset({}, m) | (set(DYNAMIC) if m["dynamic_neighbors"] != self.model["dynamic_neighbors"] else set())
        self.check_no_reset(before, f"a reload of {kinds} with exit {rc}", allowed if rc in (0, 2) else ())
        return rc in (0, 2)

    def repair(self, m, why):
        if not self.reload(m, ["repair"]):
            self.findings.append(f"repair: the file before {why} is refused too: {self.trace[-1]}")

    def do_sighup(self, r, kinds=None, external=False):
        m, done = self.candidate(r, kinds)
        saved = list(self.external)
        if external and m["policy"].get("rpol_files"):
            self.external[r.randrange(2)] += 1
            self.write_external()
            done = [*done, f"external:{self.external}"]
        if self.reload(m, done):
            self.adopt(m)
            self.count.update("reloaded " + k.split(":")[0] for k in done)
            self.remember_row()
            return
        self.after()
        if r.random() < 0.4:
            args, _, name = self.rpc(r)
            rc, _, err = self.daemon.rbgp(*args)
            self.note(" command over an edit that is not adopted", name, rc, err[-200:])
            if rc == 0:
                self.findings.append(f"unadopted: {name} succeeded while the file held an edit that the daemon had refused")
        self.external = saved
        self.write_external()
        self.repair(self.model, f"a refused reload of {done}")

    def do_external(self, r):
        self.do_sighup(r, ["policy-edit", "epoch-style", "neighbor-label"], True)

    def do_next_session(self, r):
        kinds = ["explain", "reject-retention"]
        self.do_sighup(r, kinds) if r.random() < 0.4 else self.do_apply(r, kinds)

    def do_read_back(self, r):
        """Send the effective configuration back unchanged, then the operator's own file again. Ask for it with --also."""
        if self.need_restart or self.behind:
            return
        self.settle()
        way = r.choice(["apply", "reload"])
        command = [x for x in self.daemon.cmd("config", "effective") if x != "-j"]
        text = subprocess.run(command, capture_output=True, text=True, check=True).stdout
        for what, content in (("effective config", text), ("own file", render(self.model, self.a))):
            path = self.a / "effective.toml"
            path.write_text(content)
            plan = self.daemon.json("config", "plan" if way == "apply" else "diff", path)
            diff = plan.get("diff", {}).get("diff_json", {}) if way == "apply" else plan
            before = self.watch()
            if way == "apply":
                token = plan.get("runtime_snapshot_token") or "none"
                rc, _, err = self.daemon.rbgp("config", "apply", path, "--expected-runtime-snapshot-token", token)
            else:
                self.write(self.daemon.config, content)
                rc, _, err = self.daemon.rbgp("reload", timeout=120)
            time.sleep(0.5)
            reset = [p.address for p, downs in before.items() if p.downs != downs]
            said = diff.get("summary", {}).get("sessions_will_reset", 0)
            self.note(f" {what} by {way}", rc, f"reset {reset}, announced {said}", err[-300:])
            self.count[f"{what} by {way}: exit {rc}, {'some' if reset else 'no'} session reset, {'some' if said else 'none'} announced"] += 1
            if reset and not said:
                self.findings.append(f"read back: {what} by {way} announced no reset, but {reset} went down")
            if rc:  # a secret is redacted in the effective config
                if "redacted" not in json.dumps(plan) + err:
                    self.findings.append(f"read back: {what} by {way} was refused: {err[-300:]} {json.dumps(plan)[-300:]}")
                self.write(self.daemon.config, render(self.model, self.a))
                self.do_restart(r)
                return
            self.same_settings(f"{what} by {way}")

    def do_restart_required(self, r):
        m, done = self.candidate(r, ["restart-required"])
        if r.random() < 0.5:
            if self.apply(m, done) == 0:
                self.adopt(m)
        elif self.reload(m, done):
            self.adopt(m)
            self.need_restart = True
        else:
            self.repair(self.model, f"a refused reload of {done}")

    def do_refused(self, r):
        """A candidate that can't load, through one of the two doors."""
        m = copy.deepcopy(self.model)
        if r.random() < 0.3:
            m["neighbors"]["127.0.0.3"] = {"remote_asn": 65003, "peer_group": "nobody"}
        else:
            m["junk"] = r.choice(["this is no TOML\n", "unknown_key = 1\n"])
        if r.random() < 0.5:
            if self.apply(m, ["broken"]) == 0:
                self.findings.append("refused: a broken candidate was applied")
            return
        if self.reload(m, ["broken"]):
            self.findings.append("refused: a broken file was accepted by a reload")
        self.repair(self.model, "a broken one")

    # config apply

    def plan(self, m):
        """Plan a candidate and note the neighbors that it may reset."""
        path = self.candidate_file(m)
        plan = self.daemon.json("config", "plan", path)
        diff = plan.get("diff", {}).get("diff_json", {})
        self.allowed = self.may_reset(diff, m)
        # The rows of a plan describe a reload; its count of resets describes the transaction.
        announced = diff.get("summary", {}).get("sessions_will_reset", 0)
        for a, n in m["neighbors"].items() if announced else ():
            old = self.model["neighbors"].get(a, {})
            if n != old and ARGS.before_in_place or {k for k in {**n, **old} if n.get(k) != old.get(k)} - {*KEEPS_SESSION}:
                self.allowed.add(a)
        return path, plan

    def apply(self, m, kinds, extra=()):
        """`config apply`; returns its exit code and leaves the model alone."""
        path, plan = self.plan(m)
        before = self.watch()
        token = plan.get("runtime_snapshot_token") or "none"
        rc, out, err = self.daemon.rbgp("config", "apply", path, "--expected-runtime-snapshot-token", token, *extra)
        self.last_apply_status = plan.get("status")
        keys = ("status", "supported_sections", "unsupported_sections", "restart_required_sections", "error")
        self.note(" apply", kinds, list(extra), rc, {k: plan[k] for k in keys if plan.get(k)}, err[-300:])
        self.count[f"apply {plan.get('status')} rc={rc}"] += 1
        self.touch(m)
        self.check_no_reset(before, f"an apply of {kinds} with exit {rc}", self.allowed if rc == 0 else ())
        return rc

    def do_apply(self, r, kinds=None):
        old = self.model
        m, done = self.candidate(r, kinds)
        if self.apply(m, done) == 0:
            self.adopt(m)
            if m != old and "NOOP" not in str(self.last_apply_status).upper():
                self.check_canonical(f"apply of {done}")
            self.count.update("applied " + k.split(":")[0] for k in done)
            self.remember_row()

    def do_in_place(self, r):
        """Edits that a transaction applies without a session reset."""
        kinds = ["neighbor-label", "neighbor-label", "explain", "reject-retention", "epoch-style"]
        self.do_apply(r, kinds) if r.random() < 0.3 else self.do_confirm(r, kinds)

    def do_confirm(self, r, kinds=None):
        m, done = self.candidate(r, kinds)
        end = r.choice(["confirm", "abort", "abort", "timeout", "timeout", "kill", "stop"])
        handle = f"c{r.randrange(10**6)}"
        if self.apply(m, done, ["--confirm-id", handle, "--confirm-timeout", "2" if end == "timeout" else "300"]) == 0:
            self.window(r, m, done, handle, end)

    def pending(self):
        return self.daemon.json("config", "status").get("confirmation", {})

    def window(self, r, m, done, handle, end):
        if self.pending().get("confirm_id") != handle:
            self.note(" no window: nothing changed")
            return
        prior, allowed = self.model, self.allowed
        self.count[f"window {end}"] += 1
        if r.random() < 0.5:
            self.settle(2)
        gone = {a for a in NEIGHBORS if a in prior["neighbors"] and a not in m["neighbors"]}
        held = self.disabled & gone, self.enabled & gone, self.drained & gone
        self.model = m
        self.forget_deleted()
        self.drain_all = None
        for _ in range(r.choice([0, 0, 1, 2])):
            self.inside(r)
        if self.drain_all is not None:  # `gshut --all` also reaches a neighbor that an undo would bring back
            held = *held[:2], gone if self.drain_all else set()
        before = self.watch()
        if end == "confirm":
            self.model = prior
            rc, _, err = self.daemon.rbgp("config", "confirm", handle)
            self.note(" confirm", rc, err[-300:])
            if rc:
                self.findings.append(f"confirm: refused after a commit of {done}: {err[-300:]}")
            self.adopt(m)
            self.remember_row()
            return
        self.model = prior
        allowed |= m["neighbors"].keys() - prior["neighbors"].keys()
        if end in ("kill", "stop"):
            code = self.daemon.stop(signal.SIGKILL if end == "kill" else signal.SIGTERM)
            if end == "stop" and code:
                self.findings.append(f"stop: SIGTERM in a confirm window exits with {code}")
            self.start_daemon()
            self.expect_disk([prior], f"{end} in the confirm window of {done}")
            if not list(self.a.glob("*.unconfirmed-*")):
                self.findings.append("revert: no .unconfirmed copy after a boot revert")
            return
        if end == "abort":
            rc, out, err = self.daemon.rbgp("config", "abort", handle)
            self.note(" abort", rc, (out + err)[-300:])
            if rc:
                self.findings.append(f"abort: failed after a commit of {done}: {err[-300:]}")
        limit = time.monotonic() + 60
        while (status := self.pending().get("status")) == "pending":
            if time.monotonic() > limit:
                raise Finding(f"timeout: the window of {done} did not end")
            time.sleep(0.1)
        self.note(" window ended", str(status))
        self.auto_reverted |= status == "auto_reverted"
        if status not in ("aborted", "auto_reverted"):
            self.findings.append(f"revert: {end} of {done} ended as {status}")
        self.check_no_reset({p: n for p, n in before.items() if p.traits["refresh"]}, f"{end} of a plan of {done}", allowed)
        self.reset_dynamic = True
        self.forget_deleted()
        for toggles, before_it in zip((self.disabled, self.enabled, self.drained), held):
            toggles |= before_it
        self.expect_disk([prior], f"{end} of {done}")

    def inside(self, r):
        what = r.choice(["toggle", "toggle", "peer", "command", "reload"])
        self.count[f"in window: {what}"] += 1
        if what == "toggle":
            self.do_toggle(r)
        elif what == "peer":
            self.do_peer(r)
        else:
            args, _, name = self.rpc(r) if what == "command" else (["reload"], None, "reload")
            rc, _, err = self.daemon.rbgp(*args)
            self.note(" must be refused:", name, rc, err[-200:])
            self.reload_refused |= name == "reload"
            if rc == 0:
                self.findings.append(f"window: {name} succeeded inside a confirm window")

    def do_rollback(self, r):
        old = self.model
        rows = self.daemon.json("config", "history").get("entries") or []
        known = [x["index"] for x in rows if x["index"] > 0 and x["sha256"] in self.rows]
        if not known:
            self.do_apply(r)
            return
        index = r.choice(known)
        m = copy.deepcopy(self.rows[rows[index]["sha256"]])
        end = r.choice([None, None, "confirm", "abort", "timeout", "kill"])
        handle = f"r{r.randrange(10**6)}"
        extra = ["--confirm-id", handle, "--confirm-timeout", "2" if end == "timeout" else "300"] if end else []
        rc, _, err = self.daemon.rbgp("config", "rollback", index, *extra)
        self.note(" rollback", index, extra, rc, err[-300:])
        self.count[f"rollback rc={rc}"] += 1
        self.allowed = {*NEIGHBORS, *DYNAMIC}
        self.kept_ipv6 |= "local_ipv6_nexthop" in str(m) + str(self.model)
        if rc == 0 and end:
            self.window(r, m, [f"rollback {index}"], handle, end)
        elif rc == 0:
            self.adopt(m)
            self.expect_disk([m], f"rollback to row {index}")
            if m != old:
                self.check_canonical(f"rollback to row {index}")
            self.remember_row()

    # runtime commands

    def rpc(self, r):
        """A persisted runtime command: its arguments, the model after it and its name."""
        kinds = (
            "add add delete policy-set policy-set policy-delete chain chain group-set group-set attach detach"
            " group-delete set dyn-add dyn-delete"
        ).split()
        while True:
            m = copy.deepcopy(self.model)
            pol, groups, kind = m["policy"], m["peer_groups"], r.choice(kinds)
            free = [a for a in NEIGHBORS if a not in m["neighbors"]]
            a, g = r.choice(list(m["neighbors"]) or [None]), r.choice(list(groups) or [None])
            prefix, policy = r.choice(["127.0.1.0/24", "127.0.1.6/32"]), r.choice(POLICIES)
            if kind == "add" and free:
                a = r.choice(free)
                n = m["neighbors"][a] = {"remote_asn": NEIGHBORS[a]}
                args = ["neighbor", a, "add", "--remote-asn", NEIGHBORS[a]]
                for key, value in {"description": "added", "hold_time": 30, "max_prefixes": r.choice([3, 100]), "peer_group": g}.items():
                    if value is not None and r.random() < 0.5:
                        n[key] = value
                        args += ["--" + key.replace("_", "-"), value]
            elif kind == "delete" and a:
                m["neighbors"].pop(a)
                args = ["neighbor", a, "delete"]
            elif kind == "policy-set":
                body = {"default_action": "permit", "statements": [statement(r) for _ in range(r.choice([0, 1, 2]))]}
                pol["definitions"][policy] = body
                args = ["policy", "set", policy, "--from-file", self.body(body)]
            elif kind == "policy-delete":
                pol["definitions"].pop(policy, None)
                args = ["policy", "delete", policy]
            elif kind == "chain":
                way, chain = r.choice(["import", "export"]), r.choice([None, pick_chain(r, m), pick_chain(r, m)])
                target = r.choice([None, *m["neighbors"]])
                if target and way + "_policy" in m["neighbors"][target]:
                    continue
                put(m["neighbors"][target] if target else pol, way + ("_policy_chain" if target else "_chain"), chain)
                args = ["policy", "chain", ("set-" if chain else "clear-") + way, *(["--neighbor", target] if target else ["--global"])]
                args += chain or []
            elif kind == "group-set":
                g = r.choice(GROUPS)
                group = groups.setdefault(g, {})
                key = r.choice(GROUP_RPC)
                put(group, key, pick_chain(r, m) if "chain" in key else r.choice(FIELDS[key]))
                if "add_path" in group:
                    continue
                sent = [*GROUP_RPC, "import_policy", "export_policy", "ttl_security", "md5_password"]
                args = ["peer-group", "set", g, "--from-file", self.body({k: v for k, v in group.items() if k in sent})]
                kind += ":" + key
            elif kind == "attach" and a and g:
                m["neighbors"][a]["peer_group"] = g
                args = ["peer-group", "attach", a, "--group", g]
            elif kind == "detach" and a:
                m["neighbors"][a].pop("peer_group", None)
                args = ["peer-group", "detach", a]
            elif kind == "group-delete":
                g = r.choice(GROUPS)
                groups.pop(g, None)
                args = ["peer-group", "delete", g]
            elif kind == "set":
                mutate(r, m, "neighbor-set")
                args = ["neighbor-set", "set", "trusted", "--from-file", self.body(pol["neighbor_sets"]["trusted"])]
            elif kind == "dyn-add" and g:
                asn = r.choice([0, 65006])
                m["dynamic_neighbors"][prefix] = {"peer_group": g, "remote_asn": asn}
                args = ["dynamic-neighbor", "add", prefix, "--peer-group", g, "--remote-asn", asn]
            elif kind == "dyn-delete":
                m["dynamic_neighbors"].pop(prefix, None)
                args = ["dynamic-neighbor", "delete", prefix]
            else:
                continue
            return args, m, kind

    def body(self, value):
        path = self.a / f"body{time.monotonic_ns()}.json"
        path.write_text(json.dumps(value))
        return path

    def do_rpc(self, r):
        for _ in range(r.choice([1, 1, 2, 3])):
            args, m, name = self.rpc(r)
            before = self.watch()
            rc, _, err = self.daemon.rbgp(*args)
            self.note(" command", args, rc, err[-250:])
            self.count[f"command {name.split(':')[0]} {'ok' if rc == 0 else 'refused'}"] += 1
            if self.after():
                self.expect_disk([self.model, m], f"command {name} and an exit")
                return
            if rc == 0:
                self.adopt(m)
                self.expect_disk([m], f"command {name}")
                self.check_canonical(f"command {name}")
                self.remember_row()
            else:
                self.check_no_reset(before, f"the refused command {name}")

    def do_toggle(self, r):
        for _ in range(r.choice([1, 2, 2])):
            what = r.choice(["disable", "disable", "enable", "reset", "drain", "undrain", "drain-all", "undrain-all"])
            live = [p.address for p in self.peers if p.up and p.address in DYNAMIC]
            a = r.choice([*self.model["neighbors"], *live] or ["127.0.0.2"])
            if what in ("disable", "enable", "reset"):
                args = ["neighbor", a, what]
            else:
                args = ["gshut", *(["--all"] if "all" in what else ["--neighbor", a]), *(["--clear"] if "undrain" in what else [])]
            if args[0] == "neighbor" and shutil.which("grpcurl") and r.random() < 0.4:
                method = f"rustbgpd.v1.NeighborService/{what.capitalize()}Neighbor"
                command = ["grpcurl", "-plaintext", "-import-path", str(REPO / "proto"), "-proto", "rustbgpd.proto"]
                command += ["-d", json.dumps({"address": a}), f"unix://{self.a}/state/grpc.sock", method]
                p = subprocess.run(command, capture_output=True, text=True, timeout=60)
                rc, err, how = p.returncode, p.stderr, "api "
            else:
                (rc, _, err), how = self.daemon.rbgp(*args), ""
            self.note(" toggle", how + what, a, rc, err[-200:])
            self.count[f"toggle {how}{what} {'ok' if rc == 0 else 'refused'}"] += 1
            if rc:
                continue
            if what == "disable":
                self.disabled.add(a)
                self.enabled.discard(a)
            elif what == "enable":
                self.disabled.discard(a)
                self.enabled.add(a)
            elif what == "drain":
                self.drained.add(a)
            elif what == "undrain":
                self.drained.discard(a)
            elif what == "drain-all":
                self.drained |= set(self.model["neighbors"])
                self.drain_all = True
            elif what == "undrain-all":
                self.drained.clear()
                self.drain_all = False

    # gRPC and gNMI config edits

    def diff_allowed(self, m):
        diff = self.daemon.json("config", "diff", self.candidate_file(m))
        if not isinstance(diff, dict) or "reload_applied" not in diff:
            return set()
        return self.may_reset(diff, m)

    def grpc_result(self, method, payload, m, before, allowed, canonical=True):
        rc, out, err = self.daemon.grpc(method, payload)
        self.note(" gRPC", method, rc, err[-300:])
        self.count[f"gRPC {method.rsplit('/', 1)[-1]} {'ok' if rc == 0 else 'refused'}"] += 1
        if rc:
            text = out + err
            preflight = (("policy_preflight_rejected", "FailedPrecondition"),
                         ("policy_preflight_busy", "Unavailable"))
            if any(token in text and code in text for token, code in preflight):
                self.count[f"gRPC {method.rsplit('/', 1)[-1]} refused policy preflight"] += 1
                self.expect_disk([self.model], f"refused gRPC {method.rsplit('/', 1)[-1]}")
                self.check_no_reset(before, f"refused gRPC {method.rsplit('/', 1)[-1]}", ())
                return False
            self.findings.append(f"gRPC {method} refused: {text[-400:]}")
            return False
        self.adopt(m)
        self.expect_disk([m], f"gRPC {method}")
        if canonical:
            self.check_canonical(f"gRPC {method.rsplit('/', 1)[-1]}")
        self.remember_row()
        self.check_no_reset(before, f"gRPC {method.rsplit('/', 1)[-1]}", allowed)
        return True

    def grpc_change_neighbor(self, r, before):
        for _ in range(8):
            m = copy.deepcopy(self.model)
            mutate(r, m, "neighbor-label")
            if m == self.model or not self.valid(m):
                continue
            text = render(m, self.a)
            rc, out, err = self.daemon.grpc(
                "/rustbgpd.v1.ConfigService/PlanConfigTransaction", {"candidate_toml": text}
            )
            self.count[f"gRPC PlanConfigTransaction {'ok' if rc == 0 else 'refused'}"] += 1
            self.note(" gRPC PlanConfigTransaction", rc, err[-250:])
            if rc:
                self.findings.append(f"gRPC PlanConfigTransaction refused: {err[-400:]}")
                return True
            try:
                plan = json.loads(out)
            except ValueError:
                self.findings.append(f"gRPC PlanConfigTransaction returned non-JSON: {out[:300]}")
                return True
            status = str(plan.get("status", ""))
            if "COMMITTABLE" not in status and status not in ("2", "CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE"):
                continue
            token = plan.get("runtime_snapshot_token") or plan.get("runtimeSnapshotToken") or ""
            if not token:
                self.findings.append("gRPC PlanConfigTransaction committable plan has no runtime_snapshot_token")
                return True
            allowed = self.diff_allowed(m)
            rc, out, err = self.daemon.grpc(
                "/rustbgpd.v1.ConfigService/ApplyConfigTransaction",
                {"candidate_toml": text, "expected_runtime_snapshot_token": token},
            )
            self.note(" gRPC ApplyConfigTransaction", rc, err[-300:])
            self.count[f"gRPC ApplyConfigTransaction {'ok' if rc == 0 else 'refused'}"] += 1
            if rc:
                self.findings.append(f"gRPC ApplyConfigTransaction refused: {err[-400:]}")
                return True
            self.adopt(m)
            self.expect_disk([m], "gRPC ApplyConfigTransaction")
            self.check_canonical("gRPC ApplyConfigTransaction")
            self.remember_row()
            self.check_no_reset(before, "gRPC ApplyConfigTransaction", allowed)
            return True
        return False

    def grpc_one(self, r, before):
        actions = (
            ["neighbor-add"] * 3 + ["neighbor-delete"] * 2 + ["neighbor-change"] * 2
            + ["dynamic-add"] * 2 + ["dynamic-delete"] * 2 + ["group-set"] * 2 + ["group-delete"]
            + ["policy-set"] * 2 + ["policy-delete"] * 2 + ["neighbor-set"] * 2 + ["neighbor-set-delete"]
            + ["chain"] * 3 + ["neighbor-group"] * 2 + ["toggle"] * 3
        )
        action = r.choice(actions)
        if action == "neighbor-add":
            m = copy.deepcopy(self.model)
            free = [a for a in NEIGHBORS if a not in m["neighbors"]]
            if not free:
                return False
            a = r.choice(free)
            asn = NEIGHBORS[a]
            cfg = {"address": a, "remote_asn": asn}
            n = {"remote_asn": asn}
            if r.random() < 0.6:
                desc = r.choice(["grpc peer", "added-rpc", "peer ü"])
                cfg["description"] = desc
                n["description"] = desc
            if r.random() < 0.4:
                hold = r.choice([30, 60])
                cfg["hold_time"] = hold
                n["hold_time"] = hold
            if r.random() < 0.4 and m["peer_groups"]:
                g = r.choice(list(m["peer_groups"]))
                cfg["peer_group"] = g
                n["peer_group"] = g
            m["neighbors"][a] = n
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            payload = {"intent": {"config": cfg, "overrideMask": {"paths": []}}}
            return self.grpc_result(
                "/rustbgpd.v1.NeighborService/AddNeighbor", payload, m, before, allowed
            )
        if action == "neighbor-delete":
            m = copy.deepcopy(self.model)
            candidates = list(m["neighbors"])
            if not candidates:
                return False
            a = r.choice(candidates)
            m["neighbors"].pop(a)
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m) | {a}
            return self.grpc_result(
                "/rustbgpd.v1.NeighborService/DeleteNeighbor", {"address": a}, m, before, allowed
            )
        if action == "neighbor-change":
            return self.grpc_change_neighbor(r, before)
        if action in ("dynamic-add", "dynamic-delete"):
            m = copy.deepcopy(self.model)
            prefixes = ["127.0.2.0/24", "127.0.2.6/32"]
            if action == "dynamic-add":
                free = [p for p in prefixes if p not in m["dynamic_neighbors"]]
                if not free or not m["peer_groups"]:
                    return False
                p = r.choice(free)
                g = r.choice(list(m["peer_groups"]))
                asn = r.choice([0, 65006])
                m["dynamic_neighbors"][p] = {"peer_group": g, "remote_asn": asn}
                if not self.valid(m):
                    return False
                allowed = self.diff_allowed(m)
                payload = {"range": {"prefix": p, "peer_group": g, "remote_asn": asn}}
                return self.grpc_result(
                    "/rustbgpd.v1.NeighborService/AddDynamicNeighbor", payload, m, before, allowed
                )
            existing = list(m["dynamic_neighbors"])
            if not existing:
                return False
            p = r.choice(existing)
            m["dynamic_neighbors"].pop(p)
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            return self.grpc_result(
                "/rustbgpd.v1.NeighborService/DeleteDynamicNeighbor", {"prefix": p}, m, before, allowed
            )
        if action == "group-set":
            m = copy.deepcopy(self.model)
            name = r.choice(["core", "grpc-group"])
            old = m["peer_groups"].get(name, {})
            defn = {k: copy.deepcopy(old[k]) for k in PROTO_GROUP_FIELDS if k in old}
            options = {
                "hold_time": [60, 90], "gr_restart_time": [4, 5, 6],
                "families": [["ipv4_unicast"], ["ipv4_unicast", "ipv6_unicast"]],
                "route_server_client": [True, False], "route_reflector_client": [True, False],
                "remove_private_as": ["remove", "all", "replace"], "max_prefixes": [None, 100],
                "max_prefix_restart_seconds": [None, 300], "local_ipv6_nexthop": [None, "2001:db8:fe::1"],
                "ttl_security": [None, True], "graceful_restart": [True, False],
                "gr_stale_routes_time": [None, 5, 9], "per_client_best": [True],
                "discard_path_attributes": [[4], [16]],
            }
            key = r.choice(list(options))
            value = r.choice(options[key])
            if value is None:
                defn.pop(key, None)
            else:
                defn[key] = copy.deepcopy(value)
            # The call replaces what it carries. File-only settings stay.
            carried = [*PROTO_GROUP_FIELDS, "add_path"]
            m["peer_groups"][name] = {k: v for k, v in old.items() if k not in carried} | defn
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            payload = {"name": name, "definition": defn}
            return self.grpc_result(
                "/rustbgpd.v1.PeerGroupService/SetPeerGroup", payload, m, before, allowed
            )
        if action == "group-delete":
            m = copy.deepcopy(self.model)
            pol = m["policy"]
            refs = json.dumps([m["neighbors"], m["dynamic_neighbors"], pol["neighbor_sets"]])
            candidates = [g for g in m["peer_groups"] if f'"{g}"' not in refs]
            if not candidates:
                return False
            g = r.choice(candidates)
            m["peer_groups"].pop(g)
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            return self.grpc_result(
                "/rustbgpd.v1.PeerGroupService/DeletePeerGroup", {"name": g}, m, before, allowed
            )
        if action == "policy-set":
            m = copy.deepcopy(self.model)
            name = r.choice(POLICIES)
            body = {
                "default_action": r.choice(["permit", "permit", "deny"]),
                "statements": [statement(r) for _ in range(r.choice([0, 1, 1, 2]))],
            }
            m["policy"]["definitions"][name] = body
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            return self.grpc_result(
                "/rustbgpd.v1.PolicyService/SetPolicy", {"name": name, "definition": body}, m, before, allowed
            )
        if action == "policy-delete":
            m = copy.deepcopy(self.model)
            pol = m["policy"]
            refs = json.dumps([m["neighbors"], m["peer_groups"], {k: v for k, v in pol.items() if k != "definitions"}])
            candidates = [name for name in pol["definitions"] if f'"{name}"' not in refs]
            if not candidates:
                return False
            name = r.choice(candidates)
            pol["definitions"].pop(name)
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            return self.grpc_result(
                "/rustbgpd.v1.PolicyService/DeletePolicy", {"name": name}, m, before, allowed
            )
        if action == "neighbor-set":
            m = copy.deepcopy(self.model)
            mutate(r, m, "neighbor-set")
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            name = "trusted"
            return self.grpc_result(
                "/rustbgpd.v1.PolicyService/SetNeighborSet",
                {"name": name, "definition": m["policy"]["neighbor_sets"][name]}, m, before, allowed,
            )
        if action == "neighbor-set-delete":
            m = copy.deepcopy(self.model)
            pol = m["policy"]
            refs = json.dumps({k: v for k, v in pol.items() if k != "neighbor_sets"})
            candidates = [name for name in pol.get("neighbor_sets", {}) if f'"{name}"' not in refs]
            if not candidates:
                return False
            name = r.choice(candidates)
            pol["neighbor_sets"].pop(name)
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            return self.grpc_result(
                "/rustbgpd.v1.PolicyService/DeleteNeighborSet", {"name": name}, m, before, allowed
            )
        if action == "chain":
            m = copy.deepcopy(self.model)
            way = r.choice(["import", "export"])
            clear = r.random() < 0.35
            global_ = r.random() < 0.4
            if global_:
                key = way + "_chain"
                if clear:
                    m["policy"].pop(key, None)
                    suffix = "Import" if way == "import" else "Export"
                    method = f"/rustbgpd.v1.PolicyService/ClearGlobal{suffix}Chain"
                    payload = {}
                else:
                    chain = pick_chain(r, m) or ["pass"]
                    m["policy"][key] = chain
                    suffix = "Import" if way == "import" else "Export"
                    method = f"/rustbgpd.v1.PolicyService/SetGlobal{suffix}Chain"
                    payload = {"policy_names": chain}
            else:
                addresses = list(m["neighbors"])
                if not addresses:
                    return False
                a = r.choice(addresses)
                key = way + "_policy_chain"
                inline = way + "_policy"
                if clear:
                    m["neighbors"][a].pop(key, None)
                    suffix = "Import" if way == "import" else "Export"
                    method = f"/rustbgpd.v1.PolicyService/ClearNeighbor{suffix}Chain"
                    payload = {"address": a}
                else:
                    chain = pick_chain(r, m) or ["pass"]
                    m["neighbors"][a].pop(inline, None)
                    m["neighbors"][a][key] = chain
                    suffix = "Import" if way == "import" else "Export"
                    method = f"/rustbgpd.v1.PolicyService/SetNeighbor{suffix}Chain"
                    payload = {"address": a, "policy_names": chain}
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            return self.grpc_result(method, payload, m, before, allowed)
        if action == "neighbor-group":
            m = copy.deepcopy(self.model)
            addresses = list(m["neighbors"])
            if not addresses:
                return False
            a = r.choice(addresses)
            if r.random() < 0.45:
                m["neighbors"][a].pop("peer_group", None)
                method = "/rustbgpd.v1.PeerGroupService/ClearNeighborPeerGroup"
                payload = {"address": a}
            else:
                if not m["peer_groups"]:
                    return False
                g = r.choice(list(m["peer_groups"]))
                m["neighbors"][a]["peer_group"] = g
                method = "/rustbgpd.v1.PeerGroupService/SetNeighborPeerGroup"
                payload = {"address": a, "peer_group": g}
            if not self.valid(m):
                return False
            allowed = self.diff_allowed(m)
            return self.grpc_result(method, payload, m, before, allowed)
        if action == "toggle":
            what = r.choice(["disable", "disable", "enable", "gshut", "gshut", "gshut-all"])
            if what in ("disable", "enable"):
                addresses = list(self.model["neighbors"])
                if not addresses:
                    return False
                a = r.choice(addresses)
                method = "/rustbgpd.v1.NeighborService/" + ("DisableNeighbor" if what == "disable" else "EnableNeighbor")
                payload = {"address": a} | ({"reason": "history"} if what == "disable" else {})
                rc, out, err = self.daemon.grpc(method, payload)
                self.note(" gRPC", method, rc, err[-300:])
                self.count[f"gRPC {method.rsplit('/', 1)[-1]} {'ok' if rc == 0 else 'refused'}"] += 1
                if rc:
                    self.findings.append(f"gRPC {method} refused: {err[-400:]}")
                    return True
                if what == "disable":
                    self.disabled.add(a)
                    self.enabled.discard(a)
                else:
                    self.disabled.discard(a)
                    self.enabled.add(a)
                self.check_no_reset(before, f"gRPC {method.rsplit('/', 1)[-1]}", {a} if what == "disable" else ())
                return True
            all_ = what == "gshut-all"
            if not all_ and not self.model["neighbors"]:
                return False
            address = "" if all_ else r.choice(list(self.model["neighbors"]))
            enabled = r.choice([True, False])
            method = "/rustbgpd.v1.NeighborService/SetGracefulShutdown"
            payload = {"address": address, "enabled": enabled}
            rc, out, err = self.daemon.grpc(method, payload)
            self.note(" gRPC", method, payload, rc, err[-300:])
            self.count[f"gRPC SetGracefulShutdown {'ok' if rc == 0 else 'refused'}"] += 1
            if rc:
                self.findings.append(f"gRPC {method} refused: {err[-400:]}")
                return True
            if all_:
                if enabled:
                    self.drained |= set(self.model["neighbors"])
                    self.drain_all = True
                else:
                    self.drained.clear()
                    self.drain_all = False
            elif enabled:
                self.drained.add(address)
            else:
                self.drained.discard(address)
            self.check_no_reset(before, "gRPC SetGracefulShutdown", ())
            return True
        return False

    def do_grpc(self, r):
        for _ in range(r.choice([1, 1, 2, 3])):
            if not self.grpc_one(r, self.watch()):
                break

    # gNMI Set config edits

    def gnmi_result(self, payload, m, before, allowed, action=None):
        rc, out, err = self.daemon.gnmi(payload)
        text = out + err
        self.note(" gNMI Set", action, rc, text[-300:])
        self.count[f"gnmi Set {'ok' if rc == 0 else 'refused'}"] += 1
        if rc:
            if action == "dynamic-update" and "not committable" in text and "FailedPrecondition" in text:
                self.count["gnmi dynamic-update refused by transaction planner"] += 1
                self.expect_disk([self.model], "gNMI dynamic-update refusal")
                self.check_no_reset(before, "refused gNMI dynamic-update", ())
                return False
            self.findings.append(f"gNMI Set refused: {text[-400:]}")
            return False
        self.adopt(m)
        self.expect_disk([m], "gNMI Set")
        self.check_canonical("gNMI Set")
        self.remember_row()
        self.check_no_reset(before, "gNMI Set", allowed)
        return True

    def gnmi_commit(self, r):
        addresses = list(self.model["neighbors"])
        if not addresses:
            return
        a = r.choice(addresses)
        old = self.model["neighbors"][a].get("description")
        desc = next(x for x in ("gnmi commit 1", "gnmi commit 2", "gnmi commit 3") if x != old)
        m = copy.deepcopy(self.model)
        m["neighbors"][a]["description"] = desc
        if not self.valid(m):
            return
        allowed = self.diff_allowed(m)
        prior = copy.deepcopy(self.model)
        before = self.watch()
        handle = f"gc{r.randrange(10**6)}"
        payload = {
            "update": [{"path": {"elem": gnmi_neighbor_path(a, "description")}, "val": {"string_val": desc}}],
            "extension": [{"commit": {"id": handle, "commit": {"rollback_duration": "2s"}}}],
        }
        rc, out, err = self.daemon.gnmi(payload)
        self.note(" gNMI commit-confirmed Set", rc, err[-300:])
        self.count[f"gnmi commit-confirmed Set {'ok' if rc == 0 else 'refused'}"] += 1
        if rc:
            self.findings.append(f"gNMI commit-confirmed Set refused: {err[-400:]}")
            return
        if self.pending().get("confirm_id") != handle:
            self.findings.append("gNMI commit-confirmed Set did not open a pending transaction")
            return
        self.adopt(m)
        self.expect_disk([m], "gNMI commit-confirmed Set")
        self.check_canonical("gNMI commit-confirmed Set")
        self.remember_row()
        action = r.choice(["confirm", "cancel"])
        if action == "confirm":
            ext = [{"commit": {"id": handle, "confirm": {}}}]
        else:
            ext = [{"commit": {"id": handle, "cancel": {}}}]
        rc, out, err = self.daemon.gnmi({"extension": ext})
        self.note(" gNMI commit", action, rc, err[-300:])
        self.count[f"gnmi commit {action} {'ok' if rc == 0 else 'refused'}"] += 1
        if rc:
            self.findings.append(f"gNMI commit {action} refused: {err[-400:]}")
            return
        if action == "confirm":
            self.expect_disk([m], "gNMI commit confirm")
            self.check_canonical("gNMI commit confirm")
            self.remember_row()
        else:
            self.adopt(prior)
            self.expect_disk([prior], "gNMI commit cancel")
            self.check_canonical("gNMI commit cancel")
            self.remember_row()
        self.check_no_reset(before, f"gNMI commit {action}", allowed)

    def do_gnmi(self, r):
        external = bool(self.model["policy"].get("rpol_files") or self.model["policy"].get("datasets"))
        addresses = list(self.model["neighbors"])
        if external:
            if not addresses:
                return
            a = r.choice(addresses)
            old = self.model["neighbors"][a].get("description")
            desc = next(x for x in ("gnmi fence 1", "gnmi fence 2", "gnmi fence 3") if x != old)
            payload = {"update": [{"path": {"elem": gnmi_neighbor_path(a, "description")}, "val": {"string_val": desc}}]}
            before_text = self.daemon.config.read_bytes()
            before = self.watch()
            rc, out, err = self.daemon.gnmi(payload)
            text = out + err
            self.note(" gNMI Set external-policy fence", rc, text[-300:])
            self.count[f"gnmi Set external-policy fence {'refused' if rc else 'accepted'}"] += 1
            if rc == 0:
                self.findings.append("gNMI Set accepted a config edit while external policy inputs are configured")
            elif "FAILED_PRECONDITION" not in text and "FailedPrecondition" not in text:
                self.findings.append(f"gNMI Set external-policy refusal was not FAILED_PRECONDITION: {text[-300:]}")
            else:
                if self.daemon.config.read_bytes() != before_text:
                    self.findings.append("gNMI Set external-policy refusal changed the config file")
                self.expect_disk([self.model], "gNMI Set external-policy refusal")
                self.check_no_reset(before, "gNMI Set external-policy refusal", ())
            return
        if r.random() < 0.2:
            self.gnmi_commit(r)
            return
        actions = (
            ["neighbor-add"] * 3 + ["neighbor-update"] * 3 + ["neighbor-delete"] * 2
            + ["group-create"] + ["group-update"] * 2 + ["group-delete"]
            + ["dynamic-add"] * 2 + ["dynamic-update"] * 2 + ["dynamic-delete"]
        )
        action = r.choice(actions)
        self.count[f"gnmi action {action}"] += 1
        m = copy.deepcopy(self.model)
        if action == "neighbor-add":
            free = [a for a in NEIGHBORS if a not in m["neighbors"]]
            if not free:
                return
            a = r.choice(free)
            asn = NEIGHBORS[a]
            n = {"remote_asn": asn}
            updates = [{"path": {"elem": gnmi_neighbor_path(a, "peer-as")}, "val": {"uint_val": str(asn)}}]
            if r.random() < 0.6:
                desc = r.choice(["gnmi peer", "added by gnmi"])
                n["description"] = desc
                updates.append({"path": {"elem": gnmi_neighbor_path(a, "description")}, "val": {"string_val": desc}})
            if r.random() < 0.4 and m["peer_groups"]:
                g = r.choice(list(m["peer_groups"]))
                n["peer_group"] = g
                updates.append({"path": {"elem": gnmi_neighbor_path(a, "peer-group")}, "val": {"string_val": g}})
            m["neighbors"][a] = n
            if not self.valid(m):
                return
            payload = {"update": updates}
        elif action == "neighbor-update":
            if not addresses:
                return
            a = r.choice(addresses)
            n = m["neighbors"][a]
            what = r.choice(["description", "peer-group", "graceful-restart"])
            if what == "description":
                old = n.get("description")
                desc = next(x for x in ("gnmi updated 1", "gnmi updated 2", "gnmi updated 3") if x != old)
                n["description"] = desc
                updates = [{"path": {"elem": gnmi_neighbor_path(a, "description")}, "val": {"string_val": desc}}]
            elif what == "peer-group":
                if not m["peer_groups"]:
                    return
                g = r.choice(list(m["peer_groups"]))
                n["peer_group"] = g
                updates = [{"path": {"elem": gnmi_neighbor_path(a, "peer-group")}, "val": {"string_val": g}}]
            else:
                enabled = r.choice([True, False])
                n["graceful_restart"] = enabled
                base = bgp_gnmi_path("neighbors", gnmi_key("neighbor", "neighbor-address", a), "graceful-restart", "config")
                updates = [{"path": {"elem": [*base, {"name": "enabled"}]}, "val": {"bool_val": enabled}}]
                if r.random() < 0.5:
                    rt = r.choice([4, 6, 8])
                    n["gr_restart_time"] = rt
                    updates.append({"path": {"elem": [*base, {"name": "restart-time"}]}, "val": {"uint_val": str(rt)}})
            if not self.valid(m):
                return
            payload = {"update": updates}
        elif action == "neighbor-delete":
            if not addresses:
                return
            a = r.choice(addresses)
            m["neighbors"].pop(a)
            if not self.valid(m):
                return
            payload = {"delete": [{"elem": bgp_gnmi_path("neighbors", gnmi_key("neighbor", "neighbor-address", a))}]}
        elif action == "group-create":
            free = [g for g in ("grpc-grp", "core") if g not in m["peer_groups"]]
            if not free:
                return
            name = r.choice(free)
            m["peer_groups"][name] = {}
            updates = [{"path": {"elem": gnmi_group_path(name, "peer-group-name")}, "val": {"string_val": name}}]
            if not self.valid(m):
                return
            payload = {"update": updates}
        elif action == "group-update":
            if not m["peer_groups"]:
                return
            name = r.choice(list(m["peer_groups"]))
            group = m["peer_groups"][name]
            what = r.choice(["hold-time", "remove-private-as"])
            if what == "hold-time":
                val = r.choice([60, 90])
                group["hold_time"] = val
                path = bgp_gnmi_path(
                    "peer-groups", gnmi_key("peer-group", "peer-group-name", name),
                    "timers", "config", "hold-time",
                )
                updates = [{"path": {"elem": path}, "val": {"uint_val": str(val)}}]
            else:
                val = r.choice(["remove", "all", "replace"])
                group["remove_private_as"] = val
                updates = [{
                    "path": {"elem": gnmi_group_path(name, "remove-private-as")},
                    "val": {"string_val": val},
                }]
            if not self.valid(m):
                return
            payload = {"update": updates}
        elif action == "group-delete":
            pol = m["policy"]
            refs = json.dumps([m["neighbors"], m["dynamic_neighbors"], pol["neighbor_sets"]])
            candidates = [g for g in m["peer_groups"] if f'"{g}"' not in refs]
            if not candidates:
                return
            name = r.choice(candidates)
            m["peer_groups"].pop(name)
            if not self.valid(m):
                return
            payload = {"delete": [{"elem": bgp_gnmi_path("peer-groups", gnmi_key("peer-group", "peer-group-name", name))}]}
        elif action in ("dynamic-add", "dynamic-update", "dynamic-delete"):
            prefixes = ["127.0.2.0/24", "127.0.2.6/32"]
            if action == "dynamic-add":
                free = [p for p in prefixes if p not in m["dynamic_neighbors"]]
                if not free or not m["peer_groups"]:
                    return
                p = r.choice(free)
                g = r.choice(list(m["peer_groups"]))
                m["dynamic_neighbors"][p] = {"peer_group": g, "remote_asn": 0}
                if not self.valid(m):
                    return
                payload = {"update": [{
                    "path": {"elem": gnmi_dynamic_path(p, "peer-group")},
                    "val": {"string_val": g},
                }]}
            elif action == "dynamic-update":
                existing = list(m["dynamic_neighbors"])
                if not existing or not m["peer_groups"]:
                    return
                p = r.choice(existing)
                g = r.choice(list(m["peer_groups"]))
                m["dynamic_neighbors"][p]["peer_group"] = g
                if not self.valid(m):
                    return
                payload = {"update": [{
                    "path": {"elem": gnmi_dynamic_path(p, "peer-group")},
                    "val": {"string_val": g},
                }]}
            else:
                existing = list(m["dynamic_neighbors"])
                if not existing:
                    return
                p = r.choice(existing)
                m["dynamic_neighbors"].pop(p)
                if not self.valid(m):
                    return
                payload = {"delete": [{
                    "elem": bgp_gnmi_path("global", "dynamic-neighbor-prefixes", gnmi_key("dynamic-neighbor-prefix", "prefix", p)),
                }]}
        else:
            return
        if m == self.model:
            return
        allowed = self.diff_allowed(m)
        if action in ("neighbor-delete",):
            a = next(a for a in self.model["neighbors"] if a not in m["neighbors"])
            allowed |= {a}
        before = self.watch()
        self.gnmi_result(payload, m, before, allowed, action)

    # two writers at the same time

    def open_confirmed(self, r):
        for _ in range(4):
            m, done = self.candidate(r, ["neighbor-label"])
            if m == self.model:
                continue
            handle = f"g{r.randrange(10**6)}"
            if self.apply(m, done, ["--confirm-id", handle, "--confirm-timeout", "300"]) == 0:
                if self.pending().get("confirm_id") == handle:
                    return m, done, handle
        return None

    def do_concurrent(self, r):
        way = r.choice(["reload", "window", "window", "abort", "abort"])
        self.count[f"concurrent {way}"] += 1
        if way == "reload":
            m_reload, done = self.candidate(r, ["neighbor-label"])
            if m_reload == self.model:
                return
            allowed = self.diff_allowed(m_reload)
            before = self.watch()
            self.write(self.daemon.config, render(m_reload, self.a))
            proc = self.spawn(["reload"])
            time.sleep(r.random() * 0.01)
            if proc.poll() is None:
                self.count["concurrent reload still running when gRPC starts"] += 1
            body = {"default_action": "permit", "statements": [statement(r)]}
            rc_g, out_g, err_g = self.daemon.grpc(
                "/rustbgpd.v1.PolicyService/SetPolicy", {"name": "drop", "definition": body}
            )
            self.note(" concurrent gRPC during reload", rc_g, err_g[-250:])
            self.count[f"race gRPC during reload {'ok' if rc_g == 0 else 'refused'}"] += 1
            err = proc.communicate()[1]
            code = proc.returncode
            self.note(" concurrent reload", code, err[-250:])
            self.count[f"concurrent reload rc={code}"] += 1
            if code != 0:
                self.findings.append(f"concurrent reload failed: {err[-300:]}")
            if rc_g == 0:
                m_after = copy.deepcopy(m_reload)
                m_after["policy"]["definitions"]["drop"] = body
                self.adopt(m_after)
                self.expect_disk([m_after], "gRPC during reload")
                self.check_canonical("gRPC during reload")
                self.remember_row()
            else:
                self.adopt(m_reload)
                self.expect_disk([m_reload], "reload with refused gRPC")
                self.check_operator_file("reload with refused gRPC")
                self.remember_row()
            self.check_no_reset(before, "gRPC during reload", allowed)
            return

        opened = self.open_confirmed(r)
        if opened is None:
            self.count["concurrent: no confirm window"] += 1
            return
        m_confirm, done, handle = opened
        prior = copy.deepcopy(self.model)
        if way == "window":
            self.adopt(m_confirm)
            before_text = self.daemon.config.read_bytes()
            before = self.watch()
            body = {"default_action": "permit", "statements": [statement(r)]}
            rc, out, err = self.daemon.grpc(
                "/rustbgpd.v1.PolicyService/SetPolicy", {"name": "drop", "definition": body}
            )
            text = out + err
            self.note(" gRPC persisted edit in confirm window", rc, text[-300:])
            self.count[f"race in window {'ok' if rc == 0 else 'refused'}"] += 1
            if rc == 0:
                self.findings.append("gRPC persisted edit succeeded inside an open confirm window")
            elif "FAILED_PRECONDITION" not in text and "FailedPrecondition" not in text:
                self.findings.append(f"gRPC edit in confirm window was not FAILED_PRECONDITION: {text[-300:]}")
            else:
                if self.daemon.config.read_bytes() != before_text:
                    self.findings.append("refused gRPC edit in confirm window changed the config file")
                self.expect_disk([m_confirm], "refused gRPC edit in confirm window")
            rc, out, err = self.daemon.rbgp("config", "abort", handle)
            self.note(" concurrent window abort", rc, err[-250:])
            self.count[f"concurrent window abort rc={rc}"] += 1
            if rc:
                self.findings.append(f"abort after gRPC edit in window failed: {err[-300:]}")
            limit = time.monotonic() + 60
            while (status := self.pending().get("status")) == "pending":
                if time.monotonic() > limit:
                    raise Finding("timeout: concurrent window abort did not end")
                time.sleep(0.1)
            if status not in ("aborted", "auto_reverted"):
                self.findings.append(f"concurrent window abort ended as {status}")
            self.adopt(prior)
            self.expect_disk([prior], "gRPC edit in confirm window then abort")
            self.check_canonical("gRPC edit in confirm window then abort")
            self.check_no_reset(before, "gRPC edit in confirm window", self.allowed)
            self.remember_row()
            return

        # abort racing with a persisted gRPC edit
        proc = self.spawn(["config", "abort", handle])
        time.sleep(r.random() * 0.01)
        if proc.poll() is None:
            self.count["concurrent abort still running when gRPC starts"] += 1
        body = {"default_action": "permit", "statements": [statement(r)]}
        before = self.watch()
        rc_g, out_g, err_g = self.daemon.grpc(
            "/rustbgpd.v1.PolicyService/SetPolicy", {"name": "drop", "definition": body}
        )
        self.note(" concurrent gRPC during abort", rc_g, err_g[-250:])
        self.count[f"race gRPC during abort {'ok' if rc_g == 0 else 'refused'}"] += 1
        err = proc.communicate()[1]
        code = proc.returncode
        self.note(" concurrent abort", code, err[-250:])
        self.count[f"concurrent abort rc={code}"] += 1
        if code:
            self.findings.append(f"concurrent abort failed: {err[-300:]}")
        if rc_g == 0:
            expected = copy.deepcopy(prior)
            expected["policy"]["definitions"]["drop"] = body
            self.adopt(expected)
            self.expect_disk([expected], "gRPC edit during abort")
            self.check_canonical("gRPC edit during abort")
            self.remember_row()
        else:
            if "FAILED_PRECONDITION" not in err_g and "FailedPrecondition" not in err_g:
                self.findings.append(f"gRPC edit during abort was refused for a reason other than the pending transaction: {err_g[-300:]}")
            self.adopt(prior)
            self.expect_disk([prior], "gRPC edit refused during abort")
            self.check_canonical("gRPC edit refused during abort")
            self.remember_row()
        self.check_no_reset(before, "gRPC edit during abort", self.allowed)

    def do_peer(self, r):
        p = r.choice(self.peers)
        what = r.choice(["drop", "drop", "drop-wait", "withdraw", "change", "change"])
        self.note(" peer", p.address, what)
        self.count[f"peer {what}"] += 1
        if what.startswith("drop"):
            p.want = False
            time.sleep(0.2 if what == "drop" else 1.5)
            p.want = True
        elif what == "withdraw":
            p.change(r.choice([f"10.{p.index}.1.0/24", "10.99.0.0/24"]), None)
        else:
            p.change(f"10.{p.index}.1.0/24", {"comm": [(65001, r.choice([2, 3, 40, 99]))], "med": r.randrange(100)})

    # stops, kills, faults and races

    def do_restart(self, r):
        code = self.daemon.stop()
        if code:
            self.findings.append(f"stop: SIGTERM exits with {code}: {self.daemon.tail()}")
        time.sleep(r.choice([0, 0.3]))
        self.start_daemon()

    def do_prepared_restart(self, r):
        self.settle()
        rc, out, err = self.daemon.rbgp("prepare-restart")
        self.note(" prepare-restart", rc, (out + err)[-300:])
        self.count[f"prepare-restart rc={rc}"] += 1
        self.do_restart(r)

    def operation(self, r, confirm=True):
        """Some mutation as a command line: its arguments, the models that the file may hold after it and its name."""
        old = self.model
        what = r.choice(["apply", "apply", *["confirm"] * 2 * confirm, "reload", "rpc", "rpc"])
        if what == "rpc":
            args, m, name = self.rpc(r)
            return args, [old, m], name
        m, done = self.candidate(r)
        path = self.candidate_file(m, f"cand{time.monotonic_ns()}.toml")
        if what == "reload":
            return ["reload"], [m], f"reload {done}"
        token = self.daemon.json("config", "plan", path).get("runtime_snapshot_token") or "none"
        args = ["config", "apply", path, "--expected-runtime-snapshot-token", token]
        if what == "confirm":
            return [*args, "--confirm-id", "k1", "--confirm-timeout", "300"], [old], f"confirmed apply {done}"
        return args, [old, m], f"apply {done}"

    def spawn(self, args):
        return subprocess.Popen(
            self.daemon.cmd(*args), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, cwd=self.a
        )

    def do_kill(self, r):
        if r.random() < 0.15:
            self.daemon.stop(signal.SIGKILL)
            self.count["kill while idle"] += 1
            self.start_daemon()
            return
        args, models, name = self.operation(r)
        if args == ["reload"]:
            self.write(self.daemon.config, render(models[0], self.a))
        by_file, delay = r.random() < 0.6, r.random() ** 2 * 0.25
        folders = [self.a, self.a / "state", self.a / "state/config-history"]
        files = {f: set(os.listdir(f)) for f in folders if f.exists()}
        skip = r.choice([0, 0, 1, 2, 3])
        p = self.spawn(args)
        end, seen = time.monotonic() + (3 if by_file else delay), []
        while time.monotonic() < end and p.poll() is None:
            for folder in files if by_file else ():
                seen += [x for x in set(os.listdir(folder)) - files[folder] if x not in seen]
            if len(seen) > skip:
                break
        done = p.poll() is not None
        self.daemon.stop(signal.SIGKILL)
        p.communicate()
        what = name.split(" [")[0].split(":")[0]
        self.note(" kill inside", name, f"after {delay:.3f} s" if not by_file else f"at files {seen}", f"finished={done}")
        self.count[f"kill inside {what}, {'too late' if done else 'at a file' if by_file else 'at a time'}"] += 1
        self.start_daemon()
        self.expect_disk(models, f"a kill inside {name}")
        self.remember_row()

    def unblock(self):
        for path in (self.a, self.a / "state", self.a / "state/config-history"):
            if path.exists():
                path.chmod(0o700)
        if self.fault == "full" and self.daemon.proc and self.daemon.alive():
            subprocess.run(["prlimit", "--pid", str(self.daemon.proc.pid), "--fsize=unlimited"], check=True)
        self.fault = False

    def block(self, fault, size):
        self.fault, self.marker_lost = fault, True
        if fault == "full":
            subprocess.run(["prlimit", "--pid", str(self.daemon.proc.pid), f"--fsize={size}:unlimited"], check=True)
            return
        for path in (self.a / "state/config-history", self.a / "state", *([self.a] if fault == "read-only" else [])):
            path.chmod(0o500)

    def do_fault(self, r):
        fault, size = r.choice(["read-only", "read-only state", "full", "full"]), r.choice([0, 0, 300, 3000])
        for _ in range(r.choice([1, 2, 3])):
            args, models, name = self.operation(r)
            what = name.split(" [")[0].split(":")[0]
            if args == ["reload"]:
                self.write(self.daemon.config, render(models[0], self.a))
            self.block(fault, size)
            rc, _, err = self.daemon.rbgp(*args)
            self.note(f" {fault} {size}:", name, rc, err[-300:])
            self.count[f"fault {fault}: {what} {'ok' if rc == 0 else 'refused'}"] += 1
            stopped = self.after(True)
            if not stopped and self.pending().get("status") not in (None, "none", "aborted", "confirmed", "auto_reverted"):
                rc, _, err = self.daemon.rbgp("config", "abort", "k1")
                self.note(" abort under the fault", rc, err[-300:])
                self.count[f"fault {fault}: abort {'ok' if rc == 0 else 'refused'}"] += 1
                stopped = self.after(True)
                self.unblock()
                if rc and not stopped:
                    rc, _, err = self.daemon.rbgp("config", "abort", "k1")
                    self.note(" abort again", rc, err[-300:])
                    if rc and not self.after(True):
                        self.do_restart(r)
                self.reset_dynamic = True
                rc = 1
            self.unblock()
            if args == ["reload"]:
                old = self.model
                self.expect_disk(models, f"{name} under {fault}")  # a reload never writes the file
                if rc == 3 and not stopped:
                    self.model = old
                    self.repair(old, f"a refused reload under {fault}")
                self.behind |= rc == 2 and not stopped
            else:
                self.expect_disk(models if stopped else models[-1:] if rc == 0 else models[:1], f"{name} under {fault} (exit {rc})")
            if rc == 0:
                self.remember_row()
            if stopped:
                return

    def do_race(self, r):
        """Two things at the same time."""
        old, way = self.model, r.choice(["edit", "reloads", "commands", "commands"])
        if way == "reloads":
            first, second = self.candidate(r)[0], self.candidate(r)[0]
            self.write(self.daemon.config, render(first, self.a))
            self.daemon.proc.send_signal(signal.SIGHUP)
            time.sleep(r.random() * 0.05)
            self.count["race: two reloads"] += 1
            if self.reload(second, ["second of two"]):
                self.adopt(second)
            else:
                self.repair(old, "two reloads")
            self.reset_dynamic = self.reset_all = True
            return
        jobs = [self.operation(r, confirm=False) for _ in range(2)]
        while ["reload"] in [x[0] for x in jobs]:
            jobs = [self.operation(r, confirm=False) for _ in range(2)]
        args, models, name = jobs[0]
        if way == "edit":
            edit, done = self.candidate(r)
            text = render(edit, self.a)
            p = self.spawn(args)
            time.sleep(r.random() * 0.12)
            self.write(self.daemon.config, text)
            err = p.communicate()[1]
            stopped = self.after(True)
            if p.returncode == 0:
                self.forget_deleted(models[-1])
            self.note(" an edit of", done, "lands during", name, p.returncode, err[-200:], f"stopped={stopped}")
            self.count[f"race: edit and command, {'exit 70' if stopped else 'refused' if p.returncode else 'ok'}"] += 1
            self.expect_disk([edit, *models], f"an edit during {name}")  # the documented brief interval
            if not self.reload(self.model, ["the edit"]):
                self.model = models[1] if p.returncode == 0 else old
                self.repair(self.model, f"a race of {done} and {name}")
            self.reset_dynamic = self.reset_all = True
            return
        ps = [self.spawn(x[0]) for x in jobs]
        errs = [p.communicate()[1][-200:] for p in ps]
        codes = [p.returncode for p in ps]
        self.note(" together", name, jobs[1][2], codes, errs)
        self.count[f"race: two commands {sorted(codes)}"] += 1
        self.after()
        won = [x[1][-1] for x, code in zip(jobs, codes) if code == 0]
        self.forget_deleted(*won)
        if len(won) < 2 or any(self.on_disk(m) is None for m in won):
            self.expect_disk(won or [old], "two commands")
        else:  # both edits are in the file: put the earlier config back
            self.reload(old, ["back"]) or self.do_restart(r)
        self.reset_dynamic = self.reset_all = True

    # the end

    def finish(self):
        self.note("finish")
        if self.need_restart:
            self.do_restart(random.Random(0))
        self.settle()
        rows, metrics = self.daemon.json("neighbor"), self.daemon.http("/metrics")
        for row in rows if isinstance(rows, list) else []:
            a, down = row["address"], row["admin_state"] != "enabled"
            latched = f'bgp_max_prefix_latched{{interface="",peer="{a}"}} 1' in metrics
            configured = admin_down(self.model, a)
            if a in NEIGHBORS:
                if down and not (latched or configured or a in self.disabled):
                    self.findings.append(f"down: {a} is disabled without a reason: {json.dumps(row)[:500]}")
                if not down and (a in self.disabled or configured and a not in self.enabled):
                    self.findings.append(f"up: {a} is enabled, but it was disabled (configured={configured})")
                intent = self.daemon.json("neighbor", a).get("graceful_shutdown_advertise_intent")
                if intent != (a in self.drained):
                    self.findings.append(f"drain: {a} has intent {intent}, expected {a in self.drained}")
            if configured != down:
                self.daemon.rbgp("neighbor", a, "disable" if configured else "enable")
                self.count["toggled back at the end"] += 1
        self.daemon.rbgp("gshut", "--all", "--clear")
        for row in rows if isinstance(rows, list) else []:
            if self.reset_all or self.reset_dynamic and row["is_dynamic"]:
                self.daemon.rbgp("neighbor", row["address"], "reset")
        # The aggregate max_prefixes bound is documented to apply on the next
        # received UPDATE, not at reload. A reload that lowered it below the
        # peer's current count therefore leaves the running peer over bound
        # while a fresh daemon from the same file latches on the initial
        # table. Reset such a peer so both sides reach the documented state
        # before comparing them.
        metrics_now = self.daemon.http("/metrics")
        lagged = []
        for row in rows if isinstance(rows, list) else []:
            a = row["address"]
            usage = re.search(rf'^bgp_max_prefix_usage\{{family="aggregate",peer="{re.escape(a)}",stage="accepted"\}} (\d+)$', metrics_now, re.M)
            limit = re.search(rf'^bgp_max_prefix_limit\{{family="aggregate",peer="{re.escape(a)}",stage="accepted"\}} (\d+)$', metrics_now, re.M)
            latched = f'bgp_max_prefix_latched{{interface="",peer="{a}"}} 1' in metrics_now
            if usage and limit and int(usage.group(1)) > int(limit.group(1)) and not latched:
                lagged.append(a)
        for a in lagged:
            self.daemon.rbgp("neighbor", a, "reset")
            self.count["documented aggregate max-prefix lag reset at end"] += 1
        if lagged:
            time.sleep(0.4)
            self.settle()
        if self.behind:  # an honor change skips a peer without Route Refresh until a later reload finds it down
            for row in rows if isinstance(rows, list) else []:
                self.daemon.rbgp("neighbor", row["address"], "disable")
            time.sleep(1)
            if not self.reload(self.model, ["again"]) or self.behind:
                self.findings.append(f"partial: still left behind while every peer is down: {self.trace[-1]}")
            for row in rows if isinstance(rows, list) else []:
                if not admin_down(self.model, row["address"]):
                    self.daemon.rbgp("neighbor", row["address"], "enable")
        text = self.daemon.config.read_text()
        SECOND.acquire()
        self.fresh = Daemon(self.b, ARGS.fresh_bin or ARGS.bin)
        self.write(self.fresh.config, text.replace(str(self.a), str(self.b)))
        self.fresh.start()
        self.others = self.make_peers(self.fresh.port, self.peers)
        self.same("at the end")
        self.count["peers up at the end"] += sum(p.up for p in self.peers)
        rows = [x["sha256"] for x in self.daemon.json("config", "history").get("entries") or []]
        code = self.daemon.stop()
        if code:
            self.findings.append(f"stop: the last SIGTERM exits with {code}: {self.daemon.tail()}")
        if self.daemon.config.read_text() != text:
            self.findings.append("file: the config file changed at the end")
        self.marker_lost_before = self.marker_lost
        self.start_daemon()
        self.same("after one more restart")
        again = [x["sha256"] for x in self.daemon.json("config", "history").get("entries") or []]
        if rows != again and not self.marker_lost_before:
            self.count["the last start added a history row"] += 1
            self.findings.append(f"history: the newest row was not the saved config: {[x[:6] for x in rows]} -> {[x[:6] for x in again]}")

    def explained(self, line):
        """Why a difference is expected; None for a finding."""
        if "/doctor/daemon.config_freshness" in line and self.marker_lost:
            return "the marker of the last write is best effort"
        if re.search(r"/doctor/peer\.[0-9.]+\.flaps", line):
            return "doctor counts the resets of this history"
        if "/doctor/daemon.last_sighup_reload" in line and self.reload_refused:
            return "doctor warns about a refused last reload"
        if line == '/doctor/config.transaction: used="warn" fresh="<absent>"' and self.auto_reverted:
            return "doctor warns about an automatic rollback in the last hour"
        if re.fullmatch(r'/doctor/daemon\.grpc\.rpc\.\w+: used="ok" fresh="<absent>"', line):
            return "doctor counts the failed RPCs of this history"
        if line == '/doctor/config_history.current: used="ok" fresh="<absent>"':
            return "doctor notes that a load of an identical config reused a history row"
        if "/update_group" in line and self.kept_ipv6:
            return "a session keeps IPv6 after local_ipv6_nexthop is removed"
        return None

    def same_settings(self, why):
        """Compare the settings in use with those of a daemon without peers that reads the same file."""
        if self.need_restart or self.behind:
            return
        SECOND.acquire()
        plain = Daemon(self.c, ARGS.fresh_bin or ARGS.bin)
        self.write(plain.config, self.daemon.config.read_text().replace(str(self.a), str(self.c)))
        try:
            plain.start()
            diff = compare(settings(self.daemon), settings(plain))
        finally:
            plain.stop(signal.SIGKILL)
            SECOND.release()
        if diff:
            self.findings.append(f"settings after {why}: " + "\n      ".join(diff[:14]))
        self.count[f"settings after {why}: {'different' if diff else 'equal'}"] += 1

    def same(self, when):
        end = time.monotonic() + ARGS.patience
        while True:
            diff = compare(snapshot(self.daemon, self.peers), snapshot(self.fresh, self.others))
            why = {x: self.explained(x) for x in diff}
            diff = [x for x in diff if not why[x]]
            if not diff:
                self.count["equal " + when] += 1
                self.count.update("  but: " + x for x in {*why.values()})
                return
            if time.monotonic() > end:
                self.findings.append(f"state {when}: " + "\n      ".join(diff[:14]))
                return
            time.sleep(0.5)


def main():
    global ARGS, SECOND
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", required=True, help="folder with rustbgpd and rbgp")
    parser.add_argument("--fresh-bin", help="another build for the fresh daemon")
    parser.add_argument("--work", default="/dev/shm/cfh", help="scratch folder with a short path")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=4, choices=range(1, 6), help="histories at once; they share six daemons")
    parser.add_argument("--ops", help="run only these steps, for example 0,3")
    parser.add_argument("--steps", help="run these kinds of steps instead of random ones")
    parser.add_argument("--also", help="run this kind of step after every other one, for example read-back")
    parser.add_argument("--patience", type=float, default=20, help="seconds to become equal")
    parser.add_argument("--log", default="info")
    parser.add_argument("--grpc-edits", action="store_true", help="mix gRPC/gNMI edits and concurrent writers into random histories")
    parser.add_argument("--before-in-place", action="store_true", help="for a build in which every transaction resets the neighbors it edits and an omitted config_epoch or ebgp_requires_policy differs from its default")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    ARGS = parser.parse_args()
    if ARGS.count < 1:
        parser.error("--count must be positive")
    os.umask(0o077)
    Path(ARGS.work).mkdir(mode=0o700, parents=True, exist_ok=True)
    Path(ARGS.work).chmod(0o700)  # the daemon refuses a socket below a folder that others can write
    lock = open(Path(ARGS.work) / "lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # two runs in one folder would share files
    SECOND = threading.BoundedSemaphore(6 - ARGS.jobs)
    only = [int(x) for x in ARGS.ops.split(",") if x] if ARGS.ops is not None else None
    total, bad, seconds = collections.Counter(), 0, 0.0
    with concurrent.futures.ThreadPoolExecutor(ARGS.jobs) as pool:
        jobs = [pool.submit(lambda s: History(s, only).run(), s) for s in range(ARGS.seed, ARGS.seed + ARGS.count)]
        for job in concurrent.futures.as_completed(jobs):
            h = job.result()
            total += h.count
            seconds += h.seconds
            if h.findings:
                bad += 1
                print(f"=== seed {h.seed} ({h.seconds:.1f} s)")
                for finding in h.findings:
                    print("  * " + finding, flush=True)
    for key, value in sorted(total.items()):
        print(f"{value:6} {key}")
    print(f"{ARGS.count} histories, {bad} with findings, {seconds / ARGS.count:.1f} s each")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
