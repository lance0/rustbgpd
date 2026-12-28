"""Independent incoming-wire observation for the OpenBGPD neighbor.

OpenBGPD 9.3 negotiates IPv4/IPv6 FlowSpec, but its native CLI does not display
received FlowSpec rules.  This module runs the repository's older-neighbors
AF_PACKET tap in the OpenBGPD network namespace (via a small helper container)
and incrementally decodes BGP OPEN/UPDATE messages from both controllers to the
neighbor.  Its state is an explicitly wire-only observation of rules announced
on the current session; it is not a claim about OpenBGPD installation or
enforcement.  A controller disconnect clears that controller's wire state, and
a new BGP OPEN starts a fresh epoch before updates are accepted.
"""

import ipaddress
import threading
from collections import Counter

from flow_neighbors import CONTROLLERS, OLDER, RULES, docker, wait_for
from run import BASE

import wire as older_wire
from m105_capture_oracle import update as parse_bgp_update

MARKER = b"\xff" * 16


class WireError(Exception):
    pass


def _expected_nlri(rule):
    net = ipaddress.ip_network(rule["prefix"])
    v6 = net.version == 6
    components = bytearray([1, net.prefixlen])
    if v6:
        components.append(0)
    components += net.network_address.packed[: (net.prefixlen + 7) // 8]
    # proto == 6, dst-port == 443 (matches rbgp's CLI component encoding)
    components += bytes([3, 0x81, 6, 5, 0x91, 0x01, 0xBB])
    return bytes(components)


EXPECTED = {(rule["family"], _expected_nlri(rule)): rule["id"] for rule in RULES}
RULE_IDS = {rule["id"] for rule in RULES}


def _split_nlri(raw):
    out, i = [], 0
    while i < len(raw):
        first = raw[i]
        if first >= 240:
            if i + 1 >= len(raw):
                raise WireError("truncated two-byte FlowSpec length")
            length = ((first & 0x0F) << 8) | raw[i + 1]
            i += 2
        else:
            length = first
            i += 1
        if length == 0 or i + length > len(raw):
            raise WireError(f"bad FlowSpec NLRI length {length}")
        out.append(raw[i:i + length])
        i += length
    return out


class WireObserver:
    def __init__(self, stack, net, openbgp, output):
        self.og_ip = openbgp.ip
        self.output = output
        self.dir = output / "wire"
        self.dir.mkdir(mode=0o700, exist_ok=True)
        self.tap_path = self.dir / "openbgp.tap"
        self.err_path = self.dir / "openbgp.err"
        self.tap_path.write_bytes(b"")
        self.err_path.write_bytes(b"")
        self.name = net + "-ogtap"
        self.lock = threading.Lock()
        self.offset = 0
        self.partial = b""
        self.streams = {}
        self.state = {
            slot: {
                "announced": set(),
                "away": False,
                "epoch": 0,
                "open_families": [],
                "stats": Counter(),
            }
            for slot in CONTROLLERS
        }
        self.errors = []
        command = (
            "umask 077; exec python3 /wire.py > /wirelog/openbgp.tap "
            "2> /wirelog/openbgp.err"
        )
        docker(
            "run", "-d", "--pull=never", "--name", self.name,
            "--network", f"container:{openbgp.node.name}",
            "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
            "-v", f"{OLDER / 'wire.py'}:/wire.py:ro",
            "-v", f"{self.dir}:/wirelog",
            "--entrypoint", "sh", BASE, "-ec", command,
        )
        stack.callback(self.stop)
        wait_for(self._ready, 15, interval=0.05, label="OpenBGPD wire tap ready")

    def _ready(self):
        if not self.tap_path.exists():
            return False
        text = self.tap_path.read_text(errors="replace")
        if "ready" in text[:64]:
            return True
        if self.err_path.exists() and self.err_path.read_text(errors="replace").strip():
            raise RuntimeError("wire tap failed: " + self.err_path.read_text(errors="replace")[:400])
        return False

    def stop(self):
        docker("rm", "-f", self.name)

    # ---- wire decoding -------------------------------------------------
    def _slot_of_ip(self, ip):
        return next((slot for slot, addr in CONTROLLERS.items() if addr == ip), None)

    def _reset_session(self, slot):
        st = self.state[slot]
        st["announced"].clear()
        st["epoch"] += 1

    def _handle_open(self, slot, body):
        try:
            caps = older_wire.capabilities(body)
        except Exception as exc:
            raise WireError(f"OPEN capability parse: {exc}") from exc
        families = []
        for value in caps.get(1, []):
            if len(value) >= 4:
                afi, safi = int.from_bytes(value[:2], "big"), value[3]
                if (afi, safi) == (1, 133):
                    families.append("ipv4_flowspec")
                elif (afi, safi) == (2, 133):
                    families.append("ipv6_flowspec")
        self._reset_session(slot)
        st = self.state[slot]
        st["away"] = False
        st["open_families"] = sorted(families)
        st["stats"]["open"] += 1

    def _apply_nlri(self, slot, family, entries, withdrawing):
        st = self.state[slot]
        for entry in entries:
            rid = EXPECTED.get((family, entry))
            if rid is None:
                raise WireError(f"unexpected FlowSpec NLRI from {slot}/{family}: {entry.hex()}")
            st["stats"]["withdrawals" if withdrawing else "announcements"] += 1
            if withdrawing:
                st["announced"].discard(rid)
            else:
                st["announced"].add(rid)

    def _handle_update(self, slot, body):
        st = self.state[slot]
        if st["away"]:
            st["stats"]["ignored_while_away"] += 1
            return
        try:
            _, attrs, announced_unicast = parse_bgp_update(body)
        except Exception as exc:
            raise WireError(f"UPDATE parse from {slot}: {exc}") from exc
        if announced_unicast:
            raise WireError(f"unexpected IPv4 unicast NLRI from {slot}: {announced_unicast}")
        touched = False
        if 15 in attrs:
            raw = attrs[15][1]
            if len(raw) < 3:
                raise WireError(f"short MP_UNREACH from {slot}")
            afi, safi = int.from_bytes(raw[:2], "big"), raw[2]
            family = "ipv4_flowspec" if (afi, safi) == (1, 133) else \
                     "ipv6_flowspec" if (afi, safi) == (2, 133) else None
            if family is None:
                raise WireError(f"unexpected MP_UNREACH family {(afi, safi)} from {slot}")
            nlri = raw[3:]
            if not nlri:
                st["stats"]["eor"] += 1
            else:
                self._apply_nlri(slot, family, _split_nlri(nlri), True)
                touched = True
        if 14 in attrs:
            raw = attrs[14][1]
            if len(raw) < 5:
                raise WireError(f"short MP_REACH from {slot}")
            afi, safi, nhlen = int.from_bytes(raw[:2], "big"), raw[2], raw[3]
            family = "ipv4_flowspec" if (afi, safi) == (1, 133) else \
                     "ipv6_flowspec" if (afi, safi) == (2, 133) else None
            if family is None:
                raise WireError(f"unexpected MP_REACH family {(afi, safi)} from {slot}")
            if nhlen != 0:
                raise WireError(f"FlowSpec MP_REACH next-hop length {nhlen} from {slot}")
            nlri = raw[5 + nhlen:]
            if not nlri:
                raise WireError(f"empty MP_REACH FlowSpec NLRI from {slot}")
            if attrs.get(16, (None, None))[1] != bytes.fromhex("8006000000000000"):
                raise WireError(f"missing drop action from {slot}/{family}")
            self._apply_nlri(slot, family, _split_nlri(nlri), False)
            touched = True
        if touched:
            st["stats"]["updates"] += 1

    def _message(self, slot, kind, body):
        if kind == 1:
            self._handle_open(slot, body)
        elif kind == 2:
            self._handle_update(slot, body)
        elif kind in (3, 4):
            self.state[slot]["stats"][f"msg_{kind}"] += 1
        elif kind == 5:
            self.state[slot]["stats"]["route_refresh"] += 1
        else:
            raise WireError(f"unexpected BGP message type {kind} from {slot}")

    def _consume(self, key, slot, seq, payload):
        st = self.streams.get(key)
        if st is None:
            st = self.streams[key] = {"next": None, "open": None, "buf": bytearray()}
        # A session sends one OPEN, first. One at another sequence number is a new
        # connection on the same flow tuple; at the same number it is a resend.
        if len(payload) >= 19 and payload[:16] == MARKER and payload[18] == 1 and seq != st["open"]:
            st["buf"].clear()
            st["next"] = st["open"] = seq
        if st["next"] is None:
            st["next"] = seq
        # Sequence numbers wrap at 2^32: take the value nearest to the expected one.
        seq = st["next"] + (seq - st["next"] + 2**31) % 2**32 - 2**31
        if seq < st["next"]:
            overlap = st["next"] - seq
            if overlap >= len(payload):
                return
            payload = payload[overlap:]
        elif seq > st["next"]:
            raise WireError(f"TCP gap on wire stream {key}: expected {st['next']}, got {seq}")
        st["buf"].extend(payload)
        st["next"] += len(payload)
        while len(st["buf"]) >= 19:
            if bytes(st["buf"][:16]) != MARKER:
                raise WireError(f"bad BGP marker on wire stream {key}")
            length = int.from_bytes(st["buf"][16:18], "big")
            kind = st["buf"][18]
            if length < 19 or length > 65535:
                raise WireError(f"bad BGP length {length} on wire stream {key}")
            if len(st["buf"]) < length:
                break
            body = bytes(st["buf"][19:length])
            del st["buf"][:length]
            self._message(slot, kind, body)

    def _read_new_locked(self):
        if not self.tap_path.exists():
            return
        with self.tap_path.open("rb") as stream:
            stream.seek(self.offset)
            chunk = stream.read()
        if not chunk:
            return
        self.offset += len(chunk)
        data = self.partial + chunk
        lines = data.split(b"\n")
        self.partial = lines.pop()
        for raw in lines:
            line = raw.decode("ascii", errors="replace").strip()
            if not line or line == "ready":
                continue
            parts = line.split()
            if len(parts) != 6:
                raise WireError(f"malformed wire line {line[:120]!r}")
            src, dst, ports, seq_s, ttl, payload_hex = parts
            if dst != self.og_ip:
                continue
            slot = self._slot_of_ip(src)
            if slot is None:
                continue
            key = (src, dst, ports, ttl)
            self._consume(key, slot, int(seq_s), bytes.fromhex(payload_hex))

    def _read_safe(self):
        try:
            self._read_new_locked()
        except Exception as exc:
            self.errors.append(f"{type(exc).__name__}: {exc}")

    def disconnect(self, slot):
        with self.lock:
            self._read_safe()
            st = self.state[slot]
            st["announced"].clear()
            st["away"] = True
            st["stats"]["disconnect"] += 1
            for key in [k for k in self.streams if self._slot_of_ip(k[0]) == slot]:
                del self.streams[key]

    def snapshot(self):
        with self.lock:
            self._read_safe()
            if self.errors:
                raise RuntimeError("OpenBGPD wire capture: " + self.errors[-1])
            out = {rid: {} for rid in RULE_IDS}
            for slot, st in self.state.items():
                if st["away"]:
                    continue
                for rid in st["announced"]:
                    out[rid][slot] = {"stale": False, "wire": True}
            return out

    def summary(self):
        with self.lock:
            self._read_safe()
            return {
                "mode": "wire",
                "native_flowspec_rib": "unavailable",
                "errors": list(self.errors),
                "controllers": {
                    slot: {
                        "epoch": st["epoch"],
                        "away": st["away"],
                        "open_families": st["open_families"],
                        "announced": sorted(st["announced"]),
                        "stats": dict(st["stats"]),
                    }
                    for slot, st in self.state.items()
                },
                "tap_bytes": self.offset,
            }
