"""FlowSpec controller reference model built from the v1 contract, API docs and RFC 8955/8956."""

import time
from collections import Counter, defaultdict

import rustbgpd_pb2 as pb
import model as fm
from peer import (IPV4_UNICAST, IPV6_UNICAST, IPV4_FLOWSPEC, IPV6_FLOWSPEC,
                  PAIRS)

LOCAL = "0.0.0.0"
FLOW_FAMILIES = (IPV4_FLOWSPEC, IPV6_FLOWSPEC)
FAMILY_LABEL = {
    IPV4_UNICAST: "ipv4_unicast",
    IPV6_UNICAST: "ipv6_unicast",
    IPV4_FLOWSPEC: "ipv4_flowspec",
    IPV6_FLOWSPEC: "ipv6_flowspec",
}
PAIR_FAMILY = {PAIRS[f]: f for f in FAMILY_LABEL}

# gRPC status name -> audit result label and metric result.
AUDIT_RESULT = {
    "OK": "handler_ok",
    "INVALID_ARGUMENT": "handler_invalid_argument",
    "FAILED_PRECONDITION": "handler_failed_precondition",
    "NOT_FOUND": "handler_not_found",
    "RESOURCE_EXHAUSTED": "handler_resource_exhausted",
    "ABORTED": "handler_aborted",
    "UNIMPLEMENTED": "handler_unimplemented",
    "PERMISSION_DENIED": "handler_permission_denied",
    "UNAVAILABLE": "handler_unavailable",
    "DEADLINE_EXCEEDED": "handler_cancelled",
    "CANCELLED": "handler_cancelled",
    "INTERNAL": "handler_internal",
    "ALREADY_EXISTS": "handler_already_exists",
    "OUT_OF_RANGE": "handler_out_of_range",
}


def deep_copy(msg):
    out = type(msg)()
    out.CopyFrom(msg)
    return out


def flow_key(req_or_row):
    return fm.key(req_or_row)


def canonical_prefix(req):
    prefix = req.prefix
    length = req.prefix_length
    net = fm.ip_network(f"{prefix}/{length}", strict=False)
    out = deep_copy(req)
    out.prefix = str(net.network_address)
    out.prefix_length = length
    return out


def path_key(req_or_key):
    if isinstance(req_or_key, pb.LeasedPathKey):
        length = req_or_key.prefix_length
        prefix = req_or_key.prefix
        pid = req_or_key.path_id
    else:
        length = req_or_key.prefix_length
        prefix = req_or_key.prefix
        pid = req_or_key.path_id
    net = fm.ip_network(f"{prefix}/{length}", strict=False)
    return (net.version, str(net.network_address), int(length), int(pid))


def path_key_proto(k):
    version, addr, length, pid = k
    return pb.LeasedPathKey(prefix=addr, prefix_length=length, path_id=pid)


def path_wire_key(k):
    version, addr, length, pid = k
    bits = int(fm.ip_address(addr))
    size = (length + 7) // 8
    return bytes([length]) + bits.to_bytes(4 if version == 4 else 16, "big")[:size]


def flow_wire_key(rule):
    return flow_key(rule)[1]


class RuleRecord:
    def __init__(self, req, kind, owner, revision=None, generation=None):
        self.req = deep_copy(req)
        self.kind = kind          # plain | leased | guarded
        self.owner = owner        # display: "" plain, owner, guarded:owner
        self.revision = revision
        self.generation = generation

    def payload_key(self):
        return parameters(self.req)

    def copy(self):
        return RuleRecord(self.req, self.kind, self.owner, self.revision, self.generation)


def parameters(req):
    """Payload fields compared by add outcomes and revision mismatches."""
    return req.SerializeToString()


class PathRecord:
    def __init__(self, req, kind, owner, generation=None):
        self.req = canonical_prefix(req)
        self.kind = kind
        self.owner = owner
        self.generation = generation

    def payload_key(self):
        r = self.req
        return (r.next_hop, tuple(r.as_path), r.origin,
                None if not r.HasField("local_pref") else r.local_pref,
                None if not r.HasField("med") else r.med,
                tuple(r.communities), tuple(r.extended_communities),
                tuple(r.large_communities))

    def copy(self):
        return PathRecord(self.req, self.kind, self.owner, self.generation)


class LeaseRecord:
    def __init__(self, display, bare, guarded, generation, lease_seconds, deadline):
        self.display = display
        self.bare = bare
        self.guarded = guarded
        self.generation = generation
        self.lease_seconds = lease_seconds
        self.deadline = deadline        # client monotonic estimate

    def remaining(self):
        return max(0.0, self.deadline - time.monotonic())

    def live(self):
        return time.monotonic() < self.deadline


class WindowRecord:
    def __init__(self, owner, window, seconds, expiry):
        self.owner = owner
        self.window = window
        self.seconds = seconds
        self.expiry = expiry


class ReceivedUnicast:
    def __init__(self, family, prefix, attrs, stale=False):
        self.family = family
        self.prefix = prefix
        self.attrs = attrs
        self.stale = stale


class World:
    def __init__(self, spec):
        self.spec = spec
        self.rules = {}            # flow key -> RuleRecord
        self.paths = {}            # path key -> PathRecord
        self.leases = {}           # display -> LeaseRecord
        self.windows = defaultdict(list)
        self.process = 0
        self.process_incarnation = None
        self.previous_incarnations = set()
        self.expiries = Counter()
        self.sighup_reloads = 0
        self.config_reload_heads = 0
        self.policy_on = spec["initial_policy"]
        self.limit = spec["limit"]
        # Unicast announcements advertised by each receiver, and retained stale rows.
        self.received = defaultdict(dict)   # peer -> {(family, prefix): ReceivedUnicast}
        self.peers_connected = {p.address: True for p in spec["peers"]}
        # Per-peer admitted unicast prefixes for a configured outbound limit.
        self.admitted = defaultdict(set)    # address -> set((family,prefix))
        self.lease_generation_log = []

    # ------------------------------------------------------------- helpers
    def peer_spec(self, address):
        return next(p for p in self.spec["peers"] if p.address == address)

    def peer_connected(self, address):
        return self.peers_connected[address]

    def owner_display(self, owner, guarded):
        return f"guarded:{owner}" if guarded else owner

    def lease(self, display):
        return self.leases.get(display)

    def new_process_state(self):
        # Process-local injection, lease and window state do not survive a restart.
        self.previous_incarnations.update(
            {l.generation.incarnation for l in self.leases.values()}
        )
        if self.process_incarnation is not None:
            self.previous_incarnations.add(self.process_incarnation)
        self.rules.clear()
        self.paths.clear()
        self.leases.clear()
        self.windows.clear()
        self.admitted.clear()
        self.expiries.clear()
        self.sighup_reloads = 0
        self.process += 1
        self.process_incarnation = None

    def note_generation(self, generation):
        if self.process_incarnation is None:
            assert generation.incarnation not in self.previous_incarnations, (
                "new process reused an old incarnation", generation.incarnation)
            self.process_incarnation = generation.incarnation
        else:
            assert generation.incarnation == self.process_incarnation, (
                "incarnation changed inside one daemon process", generation)

    def owner_keys(self, display):
        """Keys in ListLeasedKeys order for an owner display."""
        paths = sorted(
            (k for k, v in self.paths.items() if v.owner == display),
            key=lambda k: (k[0], k[1], k[2], k[3]),
        )
        rules = sorted(
            (v.req for v in self.rules.values() if v.owner == display),
            key=lambda r: (r.afi_safi, fm.admin(r.rd, "rd"), flow_wire_key(r)),
        )
        return paths, rules

    def live_windows(self, owner):
        now = time.monotonic()
        return [w for w in self.windows[owner] if now < w.expiry]

    def find_window(self, owner, window):
        for w in self.windows.get(owner, []):
            if w.window == window:
                return w
        return None

    def expire_if_due(self, display):
        """Apply one completed expiry pass for an owner in the model."""
        lease = self.leases.get(display)
        if lease is None:
            return False
        if time.monotonic() + 0.02 < lease.deadline:
            return False
        self.expiries[display] += 1
        del self.leases[display]
        for key in [k for k, v in self.rules.items() if v.owner == display]:
            del self.rules[key]
        for key in [k for k, v in self.paths.items() if v.owner == display]:
            del self.paths[key]
        return True

    # ---------------------------------------------------------- validation
    def validate_owner(self, owner):
        if not owner or len(owner) > 64:
            return False
        if owner.startswith("guarded:"):
            return False
        return all(c.isascii() and (c.isalnum() or c in "._-") for c in owner)

    def validate_flow_rule(self, req):
        if req is None:
            return False
        if req.afi_safi not in FLOW_FAMILIES:
            return False
        if req.rd or req.route_targets:
            return False
        if not req.components:
            return False
        last = 0
        for c in req.components:
            if c.type <= last or c.type > 13:
                return False
            last = c.type
            if c.type in (1, 2):
                if "/" not in c.prefix:
                    return False
                try:
                    net = fm.ip_network(c.prefix, strict=False)
                except ValueError:
                    return False
                if req.afi_safi == IPV4_FLOWSPEC:
                    if net.version != 4 or net.prefixlen > 32 or c.offset != 0:
                        return False
                else:
                    if net.version != 6 or net.prefixlen > 128:
                        return False
                    if net.prefixlen == 0:
                        if c.offset != 0:
                            return False
                    elif not (c.offset < net.prefixlen):
                        return False
            elif c.type == 13 and req.afi_safi != IPV6_FLOWSPEC:
                return False
            else:
                if not self._validate_numeric(c, req.afi_safi):
                    return False
        try:
            if len(flow_wire_key(req)) > 4095:
                return False
        except Exception:
            return False
        seen_single = set()
        seen_actions = set()
        for a in req.actions:
            kind = a.WhichOneof("action")
            if kind is None:
                return False
            if kind in ("traffic_rate", "traffic_rate_packets"):
                v = getattr(a, kind).rate
                if v < 0 or v != v:
                    return False
                if kind in seen_single:
                    return False
                seen_single.add(kind)
            elif kind in ("traffic_action", "traffic_marking"):
                if kind in seen_single:
                    return False
                seen_single.add(kind)
                if kind == "traffic_marking" and a.traffic_marking.dscp > 63:
                    return False
            elif kind in ("redirect", "redirect_ip"):
                enc = fm.community(a)
                if enc in seen_actions:
                    return False
                seen_actions.add(enc)
                if kind == "redirect_ip":
                    try:
                        ip = fm.ip_address(a.redirect_ip.address)
                    except ValueError:
                        return False
                    if ip.is_unspecified or ip.is_multicast or ip == fm.ip_address("255.255.255.255"):
                        return False
            else:
                return False
        for raw in req.extended_communities:
            hi = (raw >> 48) & 0xFFFF
            if hi in (0x8006, 0x800C):
                bits = raw & 0xFFFFFFFF
                if bits & 0x80000000:
                    return False
                if (bits & 0x7F800000) == 0x7F800000 and (bits & 0x7FFFFF):
                    return False
        for raw in req.ipv6_extended_communities:
            if len(raw) != 20:
                return False
        try:
            std, ext, ipv6 = fm.attrs(req)
            if 4 * len(std) + len(ext) + len(ipv6) + len(flow_wire_key(req)) + 256 > 65535:
                return False
        except Exception:
            return False
        return True

    @staticmethod
    def _validate_numeric(c, afi):
        text = c.value
        if not text:
            return False
        if c.type in (9, 12):
            for term in text.split(" & "):
                neg = term.startswith("!")
                if neg:
                    term = term[1:]
                if term.endswith("/match"):
                    term = term[:-6]
                elif term.endswith("/any"):
                    term = term[:-4]
                if "/" in term:
                    return False
                try:
                    value = int(term, 16) if term.startswith("0x") else int(term, 0)
                except ValueError:
                    return False
                if c.type == 9:
                    if not (0 <= value <= 0xFFFF):
                        return False
                else:
                    if not (0 <= value <= 0xF):
                        return False
                    if afi == IPV6_FLOWSPEC and value & 1:
                        return False
            return True
        for term in text.split(" & "):
            if term.startswith("?"):
                return False
            for op in ("==", ">=", "<="):
                if term.startswith(op):
                    raw = term[len(op):]
                    break
            else:
                raw = term
            if raw.startswith("?") or not raw:
                return False
            try:
                value = int(raw, 0)
            except ValueError:
                return False
            limit = {3: 255, 4: 65535, 5: 65535, 6: 65535, 7: 255, 8: 255,
                     10: 65535, 11: 63, 13: 1048575}.get(c.type)
            if limit is None or not (0 <= value <= limit):
                return False
        return True

    # ------------------------------------------------------------ mutations
    def add_plain(self, req):
        if not self.validate_flow_rule(req):
            return "INVALID_ARGUMENT", ""
        key = flow_key(req)
        if self.limit is not None:
            pass
        old = self.rules.get(key)
        if old is not None and old.owner:
            return "FAILED_PRECONDITION", "OWNER_MISMATCH"
        if old is None:
            self.rules[key] = RuleRecord(req, "plain", "")
            return "OK", pb.FLOW_SPEC_INJECT_OUTCOME_CREATED
        if old.req == req:
            return "OK", pb.FLOW_SPEC_INJECT_OUTCOME_UNCHANGED
        self.rules[key] = RuleRecord(req, "plain", "")
        return "OK", pb.FLOW_SPEC_INJECT_OUTCOME_REPLACED

    def delete_plain(self, req, allow_missing=False, owner="", override=False):
        if not self.validate_flow_rule(req):
            return "INVALID_ARGUMENT", "", ""
        if owner and not self.validate_owner(owner):
            return "INVALID_ARGUMENT", "", ""
        key = flow_key(req)
        old = self.rules.get(key)
        if old is None:
            if allow_missing:
                return "OK", pb.FLOW_SPEC_DELETE_OUTCOME_NOT_PRESENT, ""
            return "NOT_FOUND", "", ""
        if not override:
            if owner == "":
                if old.owner:
                    return "FAILED_PRECONDITION", "OWNER_MISMATCH", ""
            elif old.owner != owner:
                if old.owner:
                    return "FAILED_PRECONDITION", "OWNER_MISMATCH", ""
                return "FAILED_PRECONDITION", "KEY_UNOWNED", ""
        removed_owner = old.owner
        del self.rules[key]
        return "OK", pb.FLOW_SPEC_DELETE_OUTCOME_DELETED, removed_owner

    def _check_lease_add(self, owner, lease_seconds, guarded=False):
        if not self.validate_owner(owner):
            return "INVALID_ARGUMENT", ""
        if not (5 <= lease_seconds <= 3600):
            return "INVALID_ARGUMENT", ""
        display = self.owner_display(owner, guarded)
        lease = self.leases.get(display)
        if lease is not None and lease.live():
            return None, ""
        if lease is not None and not lease.live():
            # pending expiry still holds the owner until the pass removes it
            return None, ""
        live_owners = sum(1 for l in self.leases.values() if l.live())
        if live_owners >= 64:
            return "RESOURCE_EXHAUSTED", "LEASE_OWNER_LIMIT"
        return None, ""

    def _ensure_lease(self, owner, lease_seconds, guarded, generation_resp, deadline):
        display = self.owner_display(owner, guarded)
        lease = self.leases.get(display)
        if lease is not None and lease.generation != generation_resp:
            # new generation: old keys should belong to old generation; model
            # keeps only current owner's keys through RuleRecord generations.
            lease.generation = generation_resp
            self.note_generation(generation_resp)
        if lease is None:
            lease = LeaseRecord(display, owner, guarded, generation_resp,
                                lease_seconds, deadline)
            self.leases[display] = lease
            self.note_generation(generation_resp)
        else:
            lease.generation = generation_resp
            if deadline > lease.deadline:
                lease.deadline = deadline
                lease.lease_seconds = lease_seconds
        lease.deadline = max(lease.deadline, deadline)
        return lease

    def add_leased(self, req, owner, lease_seconds, generation_resp):
        err, reason = self._check_lease_add(owner, lease_seconds, guarded=False)
        if err:
            return err, reason
        if not self.validate_flow_rule(req):
            return "INVALID_ARGUMENT", ""
        key = flow_key(req)
        display = owner
        old = self.rules.get(key)
        if old is not None and old.owner != display:
            return "FAILED_PRECONDITION", "OWNER_MISMATCH" if old.owner else "KEY_UNOWNED"
        new_key = old is None
        if new_key:
            held = len(self.owner_keys(display)[0]) + len(self.owner_keys(display)[1])
            if held >= 16384:
                return "RESOURCE_EXHAUSTED", "LEASE_KEY_LIMIT"
        lease = self.leases.get(display)
        live = lease is not None and lease.live()
        if not live:
            # response generation is a new one
            if lease is None:
                self.note_generation(generation_resp)
            else:
                assert lease.generation != generation_resp
                self.note_generation(generation_resp)
        else:
            assert lease.generation == generation_resp, (
                "live leased add returned another generation", lease.generation, generation_resp)
        now = time.monotonic()
        deadline = now + lease_seconds
        if lease is not None and lease.live():
            deadline = max(lease.deadline, deadline)
            if deadline > lease.deadline:
                lease.lease_seconds = lease_seconds
            lease.deadline = deadline
        else:
            self.leases[display] = LeaseRecord(display, owner, False, generation_resp,
                                               lease_seconds, deadline)
        if old is None:
            self.rules[key] = RuleRecord(req, "leased", display, None, generation_resp)
            return "OK", pb.FLOW_SPEC_INJECT_OUTCOME_CREATED
        if old.req == req:
            old.generation = generation_resp
            return "OK", pb.FLOW_SPEC_INJECT_OUTCOME_UNCHANGED
        self.rules[key] = RuleRecord(req, "leased", display, None, generation_resp)
        return "OK", pb.FLOW_SPEC_INJECT_OUTCOME_REPLACED

    def renew_lease(self, owner, generation, lease_seconds, response_remaining_ms):
        if not self.validate_owner(owner) or not (5 <= lease_seconds <= 3600):
            return "INVALID_ARGUMENT", ""
        if generation is None:
            return "INVALID_ARGUMENT", ""
        lease = self.leases.get(owner)
        if lease is None or not lease.live() or lease.generation != generation:
            return "FAILED_PRECONDITION", "GENERATION_NOT_LIVE"
        lease.deadline = time.monotonic() + lease_seconds
        lease.lease_seconds = lease_seconds
        assert abs(response_remaining_ms - lease_seconds * 1000) < 600, response_remaining_ms
        return "OK", ""

    def issue_window(self, owner, seconds, window_resp, remaining_ms):
        if not self.validate_owner(owner) or not (1 <= seconds <= 120):
            return "INVALID_ARGUMENT", ""
        live_total = sum(len(self.live_windows(o)) for o in self.windows)
        if live_total >= 4096:
            return "RESOURCE_EXHAUSTED", "GLOBAL_WINDOW_LIMIT"
        if len(self.live_windows(owner)) >= 64:
            return "RESOURCE_EXHAUSTED", "OWNER_WINDOW_LIMIT"
        assert remaining_ms == seconds * 1000, remaining_ms
        if self.process_incarnation is None:
            assert window_resp.incarnation not in self.previous_incarnations, window_resp
            self.process_incarnation = window_resp.incarnation
        else:
            assert window_resp.incarnation == self.process_incarnation, window_resp
        w = WindowRecord(owner, deep_copy(window_resp), seconds,
                         time.monotonic() + seconds)
        self.windows[owner].append(w)
        return "OK", w

    def _window_live(self, owner, window):
        if window is None:
            return False
        rec = self.find_window(owner, window)
        if rec is None:
            return False
        return time.monotonic() < rec.expiry

    def add_guarded(self, req, owner, lease_seconds, window, revision, generation_resp):
        if (not self.validate_owner(owner) or not (5 <= lease_seconds <= 3600)
                or not revision):
            return "INVALID_ARGUMENT", ""
        if not self.validate_flow_rule(req):
            return "INVALID_ARGUMENT", ""
        if window is None:
            return "INVALID_ARGUMENT", ""
        if not self._window_live(owner, window):
            return "FAILED_PRECONDITION", "WINDOW_NOT_LIVE"
        display = f"guarded:{owner}"
        key = flow_key(req)
        old = self.rules.get(key)
        if old is not None:
            if old.owner != display:
                return "FAILED_PRECONDITION", "OWNER_MISMATCH" if old.owner else "KEY_UNOWNED"
            if old.revision != revision or old.req != req:
                return "FAILED_PRECONDITION", "REVISION_MISMATCH"
            # identical add: still window-checked and deadline-capped
            outcome = pb.FLOW_SPEC_INJECT_OUTCOME_UNCHANGED
        else:
            err, reason = self._check_lease_add(owner, lease_seconds, guarded=True)
            if err:
                return err, reason
            outcome = pb.FLOW_SPEC_INJECT_OUTCOME_CREATED
        lease = self.leases.get(display)
        if lease is None:
            live_owners = sum(1 for l in self.leases.values() if l.live())
            if live_owners >= 64:
                return "RESOURCE_EXHAUSTED", "LEASE_OWNER_LIMIT"
        if old is None:
            paths, rules = self.owner_keys(display)
            if len(paths) + len(rules) >= 16384:
                return "RESOURCE_EXHAUSTED", "LEASE_KEY_LIMIT"
        rec = self.find_window(owner, window)
        now = time.monotonic()
        capped = min(now + lease_seconds, rec.expiry)
        if lease is None or not lease.live():
            if lease is not None:
                assert lease.generation != generation_resp
            self.note_generation(generation_resp)
            lease = LeaseRecord(display, owner, True, generation_resp, lease_seconds, capped)
            self.leases[display] = lease
        else:
            assert lease.generation == generation_resp
            if capped > lease.deadline:
                lease.deadline = capped
                lease.lease_seconds = lease_seconds
        if old is None:
            self.rules[key] = RuleRecord(req, "guarded", display, revision, generation_resp)
        else:
            old.generation = generation_resp
        return "OK", outcome

    def delete_guarded(self, req, owner, revision):
        if not self.validate_owner(owner) or not revision:
            return "INVALID_ARGUMENT", ""
        if not self.validate_flow_rule(req):
            return "INVALID_ARGUMENT", ""
        key = flow_key(req)
        old = self.rules.get(key)
        if old is None:
            return "OK", pb.FLOW_SPEC_DELETE_OUTCOME_NOT_PRESENT
        display = f"guarded:{owner}"
        if old.owner != display:
            return "FAILED_PRECONDITION", "OWNER_MISMATCH" if old.owner else "KEY_UNOWNED"
        if old.revision != revision:
            return "FAILED_PRECONDITION", "REVISION_MISMATCH"
        del self.rules[key]
        return "OK", pb.FLOW_SPEC_DELETE_OUTCOME_DELETED

    def renew_guarded(self, owner, generation, lease_seconds, window, response_remaining_ms):
        if (not self.validate_owner(owner) or not (5 <= lease_seconds <= 3600)
                or generation is None or window is None):
            return "INVALID_ARGUMENT", ""
        if not self._window_live(owner, window):
            return "FAILED_PRECONDITION", "WINDOW_NOT_LIVE"
        display = f"guarded:{owner}"
        lease = self.leases.get(display)
        if lease is None or not lease.live() or lease.generation != generation:
            return "FAILED_PRECONDITION", "GENERATION_NOT_LIVE"
        rec = self.find_window(owner, window)
        lease.deadline = min(time.monotonic() + lease_seconds, rec.expiry)
        lease.lease_seconds = lease_seconds
        assert response_remaining_ms <= lease_seconds * 1000 + 600, response_remaining_ms
        return "OK", ""

    # ---------------------------------------------------------- unicast paths
    def validate_path(self, req):
        if req is None:
            return False
        try:
            net = fm.ip_network(f"{req.prefix}/{req.prefix_length}", strict=False)
        except ValueError:
            return False
        if req.prefix_length > net.max_prefixlen:
            return False
        if req.next_hop:
            try:
                nh = fm.ip_address(req.next_hop)
            except ValueError:
                return False
            if nh.version != net.version or nh.is_multicast or nh.is_unspecified:
                # Next-hop unspecified is next-hop self and valid.
                if not nh.is_unspecified:
                    return False
        if req.origin > 2:
            return False
        if any(a == 0 for a in req.as_path):
            return False
        for ec in req.extended_communities:
            if ec.bit_length() > 64:
                return False
        for lc in req.large_communities:
            parts = lc.split(":")
            if len(parts) != 3:
                return False
            try:
                if any(int(p) > 0xFFFFFFFF or str(int(p)) != p for p in parts):
                    return False
            except ValueError:
                return False
        return True

    def add_path(self, req, owner=None, lease_seconds=None, generation_resp=None):
        if not self.validate_path(req):
            return "INVALID_ARGUMENT", "", None
        key = path_key(req)
        if owner is not None:
            err, reason = self._check_lease_add(owner, lease_seconds, guarded=False)
            if err:
                return err, reason, None
            display = owner
            old = self.paths.get(key)
            if old is not None and old.owner != display:
                return ("FAILED_PRECONDITION",
                        "OWNER_MISMATCH" if old.owner else "KEY_UNOWNED", None)
            if old is None:
                paths, rules = self.owner_keys(display)
                if len(paths) + len(rules) >= 16384:
                    return "RESOURCE_EXHAUSTED", "LEASE_KEY_LIMIT", None
            lease = self.leases.get(display)
            if lease is None or not lease.live():
                if lease is not None:
                    assert lease.generation != generation_resp
                else:
                    self.note_generation(generation_resp)
                deadline = time.monotonic() + lease_seconds
                self.leases[display] = LeaseRecord(display, owner, False, generation_resp,
                                                   lease_seconds, deadline)
            else:
                assert lease.generation == generation_resp
                deadline = max(lease.deadline, time.monotonic() + lease_seconds)
                if deadline > lease.deadline:
                    lease.lease_seconds = lease_seconds
                lease.deadline = deadline
            if old is None:
                self.paths[key] = PathRecord(req, "leased", display, generation_resp)
                outcome = pb.PATH_INJECT_OUTCOME_CREATED
            elif old.payload_key() == PathRecord(req, "leased", display).payload_key():
                old.generation = generation_resp
                outcome = pb.PATH_INJECT_OUTCOME_UNCHANGED
            else:
                self.paths[key] = PathRecord(req, "leased", display, generation_resp)
                outcome = pb.PATH_INJECT_OUTCOME_REPLACED
            return "OK", outcome, generation_resp
        old = self.paths.get(key)
        if old is not None and old.owner:
            return "FAILED_PRECONDITION", "OWNER_MISMATCH", None
        if old is None:
            self.paths[key] = PathRecord(req, "plain", "")
            return "OK", pb.PATH_INJECT_OUTCOME_CREATED, None
        if old.payload_key() == PathRecord(req, "plain", "").payload_key():
            return "OK", pb.PATH_INJECT_OUTCOME_UNCHANGED, None
        self.paths[key] = PathRecord(req, "plain", "")
        return "OK", pb.PATH_INJECT_OUTCOME_REPLACED, None

    def delete_path(self, key, allow_missing=False, owner="", override=False):
        if owner and not self.validate_owner(owner):
            return "INVALID_ARGUMENT", "", ""
        old = self.paths.get(key)
        if old is None:
            if allow_missing:
                return "OK", pb.PATH_DELETE_OUTCOME_NOT_PRESENT, ""
            return "NOT_FOUND", "", ""
        if not override:
            if owner == "":
                if old.owner:
                    return "FAILED_PRECONDITION", "OWNER_MISMATCH", ""
            elif old.owner != owner:
                if old.owner:
                    return "FAILED_PRECONDITION", "OWNER_MISMATCH", ""
                return "FAILED_PRECONDITION", "KEY_UNOWNED", ""
        removed = old.owner
        del self.paths[key]
        return "OK", pb.PATH_DELETE_OUTCOME_DELETED, removed

    # --------------------------------------------------------- export filtering
    def policy_action(self, peer, communities):
        if not peer.policy_chain or not self.policy_on:
            return "permit", []
        deny = (64512 << 16) | 1
        modify = (64512 << 16) | 2
        if deny in communities:
            return "deny", []
        if modify in communities:
            return "permit", [(64512 << 16) | 100]
        return "permit", []

    def flow_exported(self, peer, rec):
        if not self.peer_connected(peer.address):
            return None, "not_established"
        if rec.req.afi_safi not in peer.families:
            return None, "family_not_negotiated"
        action, added = self.policy_action(peer, rec.req.communities)
        if action == "deny":
            return None, "export_policy"
        out = deep_copy(rec.req)
        if added:
            out.communities.extend(added)
        return out, ""

    def path_exported(self, peer, rec):
        if not self.peer_connected(peer.address):
            return None, "not_established"
        family = IPV4_UNICAST if ":" not in rec.req.prefix else IPV6_UNICAST
        if family not in peer.families:
            return None, "family_not_negotiated"
        action, added = self.policy_action(peer, rec.req.communities)
        if action == "deny":
            return None, "export_policy"
        out = deep_copy(rec.req)
        if added:
            out.communities.extend(added)
        if family == IPV4_UNICAST and peer.limit is not None:
            key = (family, (out.prefix, out.prefix_length, out.path_id))
            if key not in self.admitted[peer.address]:
                return None, "outbound_prefix_limit"
        return out, ""

    def recompute_admissions(self, peers):
        for peer in peers:
            if peer.limit is None or not self.peer_connected(peer.address):
                continue
            eligible = []
            for _key, rec in self.paths.items():
                family = IPV4_UNICAST if ":" not in rec.req.prefix else IPV6_UNICAST
                if family != IPV4_UNICAST or family not in peer.families:
                    continue
                action, _ = self.policy_action(peer, rec.req.communities)
                if action == "deny":
                    continue
                eligible.append((family, (rec.req.prefix, rec.req.prefix_length, rec.req.path_id)))
            keep = [k for k in eligible if k in self.admitted[peer.address]][:peer.limit]
            for k in eligible:
                if len(keep) >= peer.limit:
                    break
                if k not in keep:
                    keep.append(k)
            self.admitted[peer.address] = set(keep)

    # -------------------------------------------------------------- views
    def flow_views(self, peers):
        local = sorted(self.rules.values(), key=lambda r: fm.order(r.req))
        selected = list(local)
        advertised = {}
        for peer in peers:
            rows = []
            for rec in local:
                out, _ = self.flow_exported(peer, rec)
                if out is not None:
                    rows.append(out)
            advertised[peer.address] = rows
        return selected, local, advertised

    def local_unicast_rows(self):
        return sorted(self.paths.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2], kv[0][3]))

    def received_unicast_rows(self):
        rows = []
        for address, table in self.received.items():
            for (_family, _prefix), row in table.items():
                rows.append((address, row))
        return rows

    def selected_unicast(self):
        # Hand-built histories use unique prefixes so every path is selected.
        rows = []
        for peer in self.spec["peers"]:
            for (_family, _prefix), row in self.received.get(peer.address, {}).items():
                rows.append((peer.address, row))
        for _key, rec in self.paths.items():
            rows.append((LOCAL, rec))
        return rows

    # ------------------------------------------------------ expected wire
    def expected_wire(self, peer):
        table = {}
        for rec in self.rules.values():
            out, _ = self.flow_exported(peer, rec)
            if out is None:
                continue
            standard, ext, ipv6 = fm.attrs(out)
            key = (out.afi_safi, flow_wire_key(out))
            table[key] = {
                "kind": "flowspec",
                "rule": out,
                "raw": {8: standard, 16: ext, 25: ipv6},
            }
        for _key, rec in self.paths.items():
            out, _ = self.path_exported(peer, rec)
            if out is None:
                continue
            family = IPV4_UNICAST if ":" not in out.prefix else IPV6_UNICAST
            table[(family, path_wire_key(path_key(out)))] = {
                "kind": "unicast",
                "path": out,
                "peer": peer,
                "decoded": expected_decoded_path(out, family),
            }
        return table

    # ------------------------------------------------------------- metrics
    def expected_gauges(self, peers):
        """Expected metric values for non-authz gauges/counters."""
        g = {}
        sel = defaultdict(int)
        recv = defaultdict(int)
        for rec in self.rules.values():
            sel[FAMILY_LABEL[rec.req.afi_safi]] += 1
        for address, table in self.received.items():
            for (family, _prefix), _row in table.items():
                sel[FAMILY_LABEL[family]] += 1
                recv[address, FAMILY_LABEL[family]] += 1
        for _key, rec in self.paths.items():
            family = IPV4_UNICAST if ":" not in rec.req.prefix else IPV6_UNICAST
            sel[FAMILY_LABEL[family]] += 1
        for rec in self.rules.values():
            recv[LOCAL, FAMILY_LABEL[rec.req.afi_safi]] += 1
        for _key, rec in self.paths.items():
            family = IPV4_UNICAST if ":" not in rec.req.prefix else IPV6_UNICAST
            recv[LOCAL, FAMILY_LABEL[family]] += 1
        for _family, label in FAMILY_LABEL.items():
            g[("bgp_rib_loc_prefixes", "", label)] = sel[label]
        for (peer, label), n in recv.items():
            g[("bgp_rib_prefixes", peer, label)] = n
        for peer in peers:
            wire = self.expected_wire(peer)
            counts = Counter()
            for (family, _raw), _row in wire.items():
                counts[FAMILY_LABEL[family]] += 1
            for _family, label in FAMILY_LABEL.items():
                g[("bgp_rib_adj_out_prefixes", peer.address, label)] = counts[label]
        for owner, n in self.expiries.items():
            g[("bgp_injection_lease_expiries_total", "", owner)] = n
        g[("bgp_sighup_reload_outcomes_total", "", "complete")] = self.sighup_reloads
        return g


def expected_decoded_path(req, family):
    """Expected decoded wire attributes for an injected unicast route."""
    out = {
        "origin": req.origin,
        "as_path": [(2, list(req.as_path))] if req.as_path else [],
        "communities": list(req.communities),
        "extended_communities": [int(c).to_bytes(8, "big") for c in req.extended_communities],
        "large_communities": [
            tuple(int(x) for x in item.split(":")) for item in req.large_communities
        ],
    }
    if req.HasField("med"):
        out["med"] = req.med
    if req.HasField("local_pref"):
        out["local_pref"] = req.local_pref
    nh = req.next_hop
    if not nh:
        nh = "127.0.0.1" if family == IPV4_UNICAST else "::"
    if family == IPV4_UNICAST:
        out["next_hop"] = nh
    else:
        out["next_hop_hex"] = fm.ip_address(nh).packed.hex()
    return out
