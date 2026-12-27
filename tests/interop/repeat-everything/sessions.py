"""BGP session, neighbor-management, refresh, graceful-restart and CLI cycles.

Every operation runs one complete cycle and returns the daemon to the lab's
starting state: the static peer is down, no temporary neighbor or dynamic
range remains, and injected test routes are withdrawn.
"""

from contextlib import contextmanager
import os
import select
import socket
import struct
import subprocess
import time
from ipaddress import IPv4Address, IPv4Network

import grpc
import rustbgpd_pb2 as pb

MARKER = b"\xff" * 16
OPEN = 1
UPDATE = 2
NOTIFICATION = 3
KEEPALIVE = 4
ROUTE_REFRESH = 5

AFI_IPV4 = 1
SAFI_UNICAST = 1
DAEMON_ASN = 65001
DYNAMIC_ASN = 65002
STATIC_PEER_ASN_IBGP = 65001
STATIC_PEER_ASN_EBGP = 65002

DYNAMIC_RANGE = "127.1.0.0/16"
RPC_DYNAMIC_RANGE = "127.2.0.0/16"
CLI_DYNAMIC_RANGE = "127.3.0.0/16"
PEER_GROUP = "members"
TEMP_NEIGHBOR = "127.0.0.3"

GR_PREFIX = "198.51.100.123/32"
REFRESH_PREFIX = "203.0.113.201/32"
GSHUT_PREFIX = "203.0.113.200/32"
GRACEFUL_SHUTDOWN = 0xFFFF0000

CEASE = 6
CEASE_ADMIN_SHUTDOWN = 2
CEASE_PEER_DECONFIGURED = 3
CEASE_ADMIN_RESET = 4

GR_RESTART_TIME = 5
GRACE_TIMEOUT = 10.0


class BgpNotification(Exception):
    def __init__(self, code, subcode, data=b""):
        self.code = code
        self.subcode = subcode
        self.data = bytes(data)
        text = self.data.decode("utf-8", "replace")
        detail = f": {text}" if text else ""
        super().__init__(f"NOTIFICATION {code}/{subcode}{detail}")


def _peer_asn(lab):
    return STATIC_PEER_ASN_IBGP if lab.shape == "reflector" else STATIC_PEER_ASN_EBGP


def _encode_prefix(prefix):
    network = IPv4Network(prefix)
    octets = (network.prefixlen + 7) // 8
    return bytes([network.prefixlen]) + network.network_address.packed[:octets]


def _decode_prefixes(data):
    prefixes = []
    offset = 0
    while offset < len(data):
        bits = data[offset]
        offset += 1
        if bits > 32:
            raise ValueError(f"invalid IPv4 prefix length {bits}")
        octets = (bits + 7) // 8
        if offset + octets > len(data):
            raise ValueError("truncated NLRI")
        raw = data[offset : offset + octets] + bytes(4 - octets)
        offset += octets
        value = 0 if bits == 0 else (int.from_bytes(raw, "big") & ((0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF))
        prefixes.append(str(IPv4Network((value, bits), strict=False)))
    return prefixes


class BgpPeer:
    """One IPv4-unicast BGP wire session from a chosen loopback source address."""

    def __init__(self, lab, source, local_asn, *, restart_time=GR_RESTART_TIME):
        self.lab = lab
        self.source = source
        self.local_asn = local_asn
        self.router_id = source
        self.restart_time = restart_time
        self.sock = None
        self.buffer = bytearray()
        self.routes = {}
        self.announcements = {}
        self.eor_count = 0
        self.refreshes = []
        self.notification = None
        self.eof = False

    def connect(self):
        deadline = time.monotonic() + 5.0
        last_error = None
        while True:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                sock.bind((self.source, 0))
                sock.settimeout(5.0)
                sock.connect(("127.0.0.1", self.lab.bgp_port))
                self.sock = sock
                return
            except OSError as error:
                last_error = error
                sock.close()
                if time.monotonic() >= deadline:
                    raise last_error
                time.sleep(0.01)

    def _close_socket(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.buffer.clear()
        self.eof = True

    def abort(self):
        """Abrupt transport loss: no NOTIFICATION, RST to avoid client TIME_WAIT."""
        if self.sock is not None:
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
            self._close_socket()
        else:
            self.buffer.clear()
            self.eof = True

    def close(self):
        self._close_socket()

    def _send(self, kind, body=b""):
        if self.sock is None:
            raise OSError("BGP socket is closed")
        frame = MARKER + struct.pack("!HB", 19 + len(body), kind) + body
        self.sock.sendall(frame)

    def send_keepalive(self):
        self._send(KEEPALIVE)

    def send_notification(self, code, subcode, data=b""):
        self._send(NOTIFICATION, bytes([code, subcode]) + data)

    def send_eor(self):
        self._send(UPDATE, b"\x00\x00\x00\x00")

    def send_route_refresh(self, afi=AFI_IPV4, safi=SAFI_UNICAST, subtype=0):
        self._send(ROUTE_REFRESH, struct.pack("!HBB", afi, subtype, safi))

    def _open_body(self, restart_state, forwarding, hold_time):
        caps = bytearray()

        def cap(code, value=b""):
            if len(value) > 255:
                raise ValueError("capability too long")
            caps.extend(struct.pack("!BB", code, len(value)))
            caps.extend(value)

        cap(1, struct.pack("!HBB", AFI_IPV4, 0, SAFI_UNICAST))  # MP IPv4 unicast
        cap(2)  # Route Refresh (RFC 2918)
        cap(65, struct.pack("!I", self.local_asn))  # AS4
        flags_time = (0x8000 if restart_state else 0) | (self.restart_time & 0x0FFF)
        cap(
            64,
            struct.pack("!H", flags_time)
            + struct.pack("!HBB", AFI_IPV4, SAFI_UNICAST, 0x80 if forwarding else 0),
        )
        option = bytes([2, len(caps)]) + bytes(caps)
        as16 = self.local_asn if self.local_asn <= 65535 else 23456
        header = struct.pack(
            "!BHH4sB",
            4,
            as16,
            hold_time,
            IPv4Address(self.router_id).packed,
            len(option),
        )
        return header + option

    def _send_open(self, restart_state, forwarding, hold_time):
        self._send(OPEN, self._open_body(restart_state, forwarding, hold_time))

    def handshake(self, *, restart_state=False, forwarding=False, hold_time=30):
        self._send_open(restart_state, forwarding, hold_time)
        saw_open = False
        saw_keepalive = False
        deadline = time.monotonic() + 8.0
        while not (saw_open and saw_keepalive):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("BGP handshake timed out")
            message = self.recv_message(remaining)
            if message is None:
                raise TimeoutError("BGP handshake timed out")
            kind, body = message
            if kind == OPEN:
                if saw_open:
                    raise AssertionError("duplicate OPEN from daemon")
                self._parse_open(body)
                saw_open = True
                self.send_keepalive()
            elif kind == KEEPALIVE:
                saw_keepalive = True
            elif kind == NOTIFICATION:
                self._parse_notification(body)
                raise BgpNotification(*self.notification)
            else:
                self._process(kind, body)

    def _parse_open(self, body):
        if len(body) < 10:
            raise AssertionError("truncated OPEN from daemon")
        version, my_as, hold_time, _router_id, option_length = struct.unpack(
            "!BHH4sB", body[:10]
        )
        if version != 4:
            raise AssertionError(f"unexpected BGP version {version}")
        if hold_time in (1, 2):
            raise AssertionError(f"invalid hold time {hold_time}")
        if len(body) != 10 + option_length:
            raise AssertionError("OPEN optional parameter length mismatch")
        if my_as != 23456 and my_as != DAEMON_ASN:
            raise AssertionError(f"unexpected daemon ASN {my_as}")

    def _parse_notification(self, body):
        if len(body) < 2:
            raise AssertionError("truncated NOTIFICATION from daemon")
        self.notification = (body[0], body[1], bytes(body[2:]))

    def recv_message(self, timeout):
        if self.sock is None:
            raise EOFError("BGP socket is closed")
        deadline = time.monotonic() + timeout
        while True:
            if len(self.buffer) >= 19:
                if bytes(self.buffer[:16]) != MARKER:
                    raise AssertionError("invalid BGP marker from daemon")
                length, kind = struct.unpack("!HB", self.buffer[16:19])
                if length < 19 or length > 65535:
                    raise AssertionError(f"invalid BGP frame length {length}")
                if len(self.buffer) >= length:
                    body = bytes(self.buffer[19:length])
                    del self.buffer[:length]
                    return kind, body
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            readable, _, _ = select.select([self.sock], [], [], remaining)
            if not readable:
                return None
            try:
                chunk = self.sock.recv(65536)
            except OSError as error:
                self._close_socket()
                raise EOFError("connection closed by daemon") from error
            if not chunk:
                self._close_socket()
                raise EOFError("connection closed by daemon")
            self.buffer.extend(chunk)

    def _process(self, kind, body):
        if kind == UPDATE:
            self._parse_update(body)
        elif kind == NOTIFICATION:
            self._parse_notification(body)
        elif kind == ROUTE_REFRESH:
            if len(body) != 4:
                raise AssertionError("invalid ROUTE-REFRESH message")
            afi, subtype, safi = struct.unpack("!HBB", body)
            self.refreshes.append((afi, safi, subtype))
        elif kind in (OPEN, KEEPALIVE):
            pass
        else:
            raise AssertionError(f"unexpected BGP message type {kind}")

    def _parse_update(self, body):
        if len(body) < 4:
            raise AssertionError("truncated UPDATE")
        withdrawn_length = struct.unpack("!H", body[:2])[0]
        if 2 + withdrawn_length + 2 > len(body):
            raise AssertionError("UPDATE withdrawn length out of range")
        withdrawn = body[2 : 2 + withdrawn_length]
        offset = 2 + withdrawn_length
        attributes_length = struct.unpack("!H", body[offset : offset + 2])[0]
        offset += 2
        if offset + attributes_length > len(body):
            raise AssertionError("UPDATE attribute length out of range")
        raw_attributes = body[offset : offset + attributes_length]
        nlri = body[offset + attributes_length :]
        communities = set()
        index = 0
        while index < len(raw_attributes):
            if index + 2 > len(raw_attributes):
                raise AssertionError("truncated path attribute header")
            flags = raw_attributes[index]
            code = raw_attributes[index + 1]
            index += 2
            if flags & 0x10:
                if index + 2 > len(raw_attributes):
                    raise AssertionError("truncated extended path attribute length")
                length = struct.unpack("!H", raw_attributes[index : index + 2])[0]
                index += 2
            else:
                if index + 1 > len(raw_attributes):
                    raise AssertionError("truncated path attribute length")
                length = raw_attributes[index]
                index += 1
            if index + length > len(raw_attributes):
                raise AssertionError("path attribute value overruns UPDATE")
            value = raw_attributes[index : index + length]
            index += length
            if code == 8:
                if length % 4:
                    raise AssertionError("invalid COMMUNITIES length")
                count = length // 4
                if count:
                    communities.update(struct.unpack(f"!{count}I", value))
        for prefix in _decode_prefixes(withdrawn):
            self.routes.pop(prefix, None)
        if not withdrawn and not raw_attributes and not nlri:
            self.eor_count += 1
            return
        for prefix in _decode_prefixes(nlri):
            self.routes[prefix] = set(communities)
            self.announcements[prefix] = self.announcements.get(prefix, 0) + 1

    def send_update(self, prefix, next_hop, asn, communities=()):
        attributes = bytearray()
        attributes.extend(bytes([0x40, 1, 1, 0]))  # ORIGIN IGP
        if asn == DAEMON_ASN:
            path = b""
        else:
            path = bytes([2, 1]) + struct.pack("!I", asn)
        attributes.extend(bytes([0x40, 2, len(path)]))
        attributes.extend(path)
        attributes.extend(bytes([0x40, 3, 4]))
        attributes.extend(IPv4Address(next_hop).packed)
        if asn == DAEMON_ASN:
            attributes.extend(struct.pack("!BBBI", 0x40, 5, 4, 100))  # iBGP LOCAL_PREF
        if communities:
            values = b"".join(struct.pack("!I", value) for value in communities)
            attributes.extend(bytes([0xC0, 8, len(values)]))
            attributes.extend(values)
        nlri = _encode_prefix(prefix)
        body = (
            b"\x00\x00"
            + struct.pack("!H", len(attributes))
            + bytes(attributes)
            + nlri
        )
        self._send(UPDATE, body)

    def pump_until(self, predicate, *, what, timeout=GRACE_TIMEOUT, allow_notification=False):
        deadline = time.monotonic() + timeout
        while True:
            if predicate(self):
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"timed out waiting for {what}")
            try:
                message = self.recv_message(remaining)
            except EOFError:
                if predicate(self):
                    return
                if self.notification is not None:
                    raise BgpNotification(*self.notification) from None
                raise AssertionError(f"connection closed while waiting for {what}") from None
            if message is None:
                if predicate(self):
                    return
                raise TimeoutError(f"timed out waiting for {what}")
            self._process(*message)
            if not allow_notification and self.notification is not None:
                raise BgpNotification(*self.notification)

    def read_notification(self, timeout=GRACE_TIMEOUT):
        self.pump_until(
            lambda peer: peer.notification is not None,
            what="NOTIFICATION",
            timeout=timeout,
            allow_notification=True,
        )
        return self.notification

    def expect_closed(self, timeout=GRACE_TIMEOUT):
        deadline = time.monotonic() + timeout
        while self.sock is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out waiting for peer close")
            try:
                message = self.recv_message(remaining)
            except EOFError:
                return
            if message is None:
                raise TimeoutError("timed out waiting for peer close")
            self._process(*message)

    def graceful_close(self, timeout=2.0):
        """Send Cease/Peer-Deconfigured and let the daemon close first."""
        if self.sock is None:
            return
        try:
            self.send_notification(CEASE, CEASE_PEER_DECONFIGURED)
        except OSError:
            self._close_socket()
            return
        deadline = time.monotonic() + timeout
        while self.sock is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                message = self.recv_message(remaining)
            except EOFError:
                break
            if message is None:
                break
            self._process(*message)
        self._close_socket()


def _rpc_state(lab, address):
    try:
        return lab.rpc("GetNeighborState", address=address)
    except grpc.RpcError as error:
        if error.code() == grpc.StatusCode.NOT_FOUND:
            return None
        raise


def _wait_state(lab, address, predicate):
    def check():
        state = _rpc_state(lab, address)
        if state is None:
            return None
        return state if predicate(state) else None

    return lab.wait(check)


def _wait_up(lab, address):
    def established(state):
        return (
            not state.stale
            and state.state == pb.SESSION_STATE_ESTABLISHED
            and state.HasField("negotiated_session")
        )

    return _wait_state(lab, address, established)


def _wait_static_down(lab, address):
    def down(state):
        return (
            not state.stale
            and state.state != pb.SESSION_STATE_ESTABLISHED
            and not state.HasField("negotiated_session")
            and not state.gr_retention
        )

    return _wait_state(lab, address, down)


def _wait_removed(lab, address):
    def gone():
        response = lab.rpc("ListNeighbors")
        for neighbor in response.neighbors:
            if neighbor.HasField("config") and neighbor.config.address == address:
                return None
        return _rpc_state(lab, address) is None

    return lab.wait(gone)


def _expect_notification(peer, code, subcode, reason):
    notification = peer.read_notification()
    actual_code, actual_subcode, data = notification
    if (actual_code, actual_subcode) != (code, subcode):
        raise AssertionError(
            f"expected NOTIFICATION {code}/{subcode}, got {actual_code}/{actual_subcode}"
        )
    raw_reason = reason.encode()
    expected_data = bytes([len(raw_reason)]) + raw_reason
    if data != expected_data:
        raise AssertionError(
            f"expected shutdown communication {expected_data!r}, got {data!r}"
        )
    peer.expect_closed()


def _expect_rpc_error(call, code, phrase):
    try:
        call()
    except grpc.RpcError as error:
        if error.code() != code:
            raise AssertionError(
                f"expected gRPC {code}, got {error.code()}: {error.details()}"
            ) from error
        details = error.details() or ""
        if phrase not in details:
            raise AssertionError(
                f"expected error detail containing {phrase!r}, got {details!r}"
            ) from error
        return
    raise AssertionError(f"expected gRPC {code} containing {phrase!r}, call succeeded")


def _expect_cli_failure(lab, args, phrase):
    result = subprocess.run(
        [*lab.rbgp, *args],
        capture_output=True,
        text=True,
        timeout=10,
        env={**os.environ, "TOKIO_WORKER_THREADS": "2"},
    )
    if result.returncode != 1:
        raise AssertionError(
            f"{args}: expected exit 1, got {result.returncode}: {result.stderr} {result.stdout}"
        )
    text = result.stderr + result.stdout
    if phrase not in text:
        raise AssertionError(f"{args}: expected {phrase!r} in output, got {text!r}")


@contextmanager
def _static_session(lab):
    peer = BgpPeer(lab, lab.peer, _peer_asn(lab))
    try:
        peer.connect()
        peer.handshake()
        _wait_up(lab, lab.peer)
        yield peer
    finally:
        try:
            peer.graceful_close()
        finally:
            _wait_static_down(lab, lab.peer)


@contextmanager
def _injected_route(lab, prefix):
    network = IPv4Network(prefix)
    lab.rpc(
        "AddPath",
        prefix=str(network.network_address),
        prefix_length=network.prefixlen,
        next_hop="0.0.0.0",
        origin=0,
    )
    try:
        yield
    finally:
        lab.rpc(
            "DeletePath",
            prefix=str(network.network_address),
            prefix_length=network.prefixlen,
            allow_missing=True,
        )


def _list_neighbors(lab):
    response = lab.rpc("ListNeighbors")
    if not any(
        neighbor.HasField("config") and neighbor.config.address == lab.peer
        for neighbor in response.neighbors
    ):
        raise AssertionError(f"static peer {lab.peer} missing from ListNeighbors")
    return response


def _get_neighbor_state(lab):
    state = lab.rpc("GetNeighborState", address=lab.peer)
    if state.stale:
        raise AssertionError(f"neighbor {lab.peer} state is stale")
    if not state.HasField("config") or state.config.address != lab.peer:
        raise AssertionError(f"GetNeighborState returned the wrong peer: {state}")
    return state


def _list_dynamic_neighbors(lab):
    response = lab.rpc("ListDynamicNeighbors")
    if not any(
        entry.prefix == DYNAMIC_RANGE and entry.peer_group == PEER_GROUP
        for entry in response.ranges
    ):
        raise AssertionError(
            f"configured dynamic range {DYNAMIC_RANGE} in {PEER_GROUP} is missing"
        )
    return response


def _add_delete_neighbor_rpc(lab):
    intent = pb.NeighborCreateIntent(
        config=pb.NeighborConfig(
            address=TEMP_NEIGHBOR,
            remote_asn=STATIC_PEER_ASN_EBGP,
            peer_group=PEER_GROUP,
            families=["ipv4_unicast"],
        ),
        override_mask={"paths": ["families"]},
    )
    added = False
    try:
        lab.rpc("AddNeighbor", intent=intent)
        added = True
        state = _rpc_state(lab, TEMP_NEIGHBOR)
        if state is None or state.config.address != TEMP_NEIGHBOR:
            raise AssertionError("AddNeighbor did not install the temporary peer")
    finally:
        if added:
            lab.rpc("DeleteNeighbor", address=TEMP_NEIGHBOR)
    _wait_removed(lab, TEMP_NEIGHBOR)


def _disable_enable_rpc(lab):
    with _static_session(lab) as peer:
        try:
            lab.rpc("DisableNeighbor", address=lab.peer, reason="rpc cycle")
            _expect_notification(peer, CEASE, CEASE_ADMIN_SHUTDOWN, "rpc cycle")
            _wait_state(
                lab,
                lab.peer,
                lambda state: state.admin_state
                == pb.NEIGHBOR_ADMIN_STATE_OPERATOR_DISABLED,
            )
        finally:
            lab.rpc("EnableNeighbor", address=lab.peer)
            _wait_state(
                lab,
                lab.peer,
                lambda state: state.admin_state == pb.NEIGHBOR_ADMIN_STATE_ENABLED,
            )


def _soft_reset_in_rpc(lab):
    with _static_session(lab) as peer:
        lab.rpc("SoftResetIn", address=lab.peer, families=["ipv4_unicast"])
        peer.pump_until(
            lambda p: (AFI_IPV4, SAFI_UNICAST, 0) in p.refreshes,
            what="ROUTE-REFRESH",
        )
        peer.send_eor()


def _refresh_outbound_rpc(lab):
    with _static_session(lab) as peer:
        with _injected_route(lab, REFRESH_PREFIX):
            peer.pump_until(
                lambda p: REFRESH_PREFIX in p.routes,
                what="injected route announcement",
            )
            before = peer.announcements[REFRESH_PREFIX]
            response = lab.rpc("RefreshOutbound", address=lab.peer)
            if not response.scheduled:
                raise AssertionError("RefreshOutbound did not report scheduled=true")
            peer.pump_until(
                lambda p: p.announcements.get(REFRESH_PREFIX, 0) > before,
                what="outbound refresh announcement",
            )


def _replay_outbound_rpc(lab):
    with _static_session(lab):
        _expect_rpc_error(
            lambda: lab.rpc("ReplayOutbound", address=lab.peer),
            grpc.StatusCode.FAILED_PRECONDITION,
            "BMP rib_out_post",
        )


def _reset_neighbor_rpc(lab):
    with _static_session(lab) as peer:
        lab.rpc("ResetNeighbor", address=lab.peer, reason="rpc cycle")
        _expect_notification(peer, CEASE, CEASE_ADMIN_RESET, "rpc cycle")


def _add_delete_dynamic_rpc(lab):
    added = False
    try:
        lab.rpc(
            "AddDynamicNeighbor",
            range=pb.DynamicNeighborRange(
                prefix=RPC_DYNAMIC_RANGE,
                peer_group=PEER_GROUP,
            ),
        )
        added = True
        ranges = lab.rpc("ListDynamicNeighbors").ranges
        if not any(entry.prefix == RPC_DYNAMIC_RANGE for entry in ranges):
            raise AssertionError("AddDynamicNeighbor did not publish the range")
    finally:
        if added:
            lab.rpc("DeleteDynamicNeighbor", prefix=RPC_DYNAMIC_RANGE)
    if any(
        entry.prefix == RPC_DYNAMIC_RANGE
        for entry in lab.rpc("ListDynamicNeighbors").ranges
    ):
        raise AssertionError("DeleteDynamicNeighbor left the range configured")


def _set_graceful_shutdown_rpc(lab):
    with _static_session(lab) as peer:
        with _injected_route(lab, GSHUT_PREFIX):
            peer.pump_until(
                lambda p: GSHUT_PREFIX in p.routes
                and GRACEFUL_SHUTDOWN not in p.routes[GSHUT_PREFIX],
                what="initial route announcement",
            )
            enabled = False
            try:
                lab.rpc("SetGracefulShutdown", address=lab.peer, enabled=True)
                enabled = True
                peer.pump_until(
                    lambda p: GRACEFUL_SHUTDOWN in p.routes.get(GSHUT_PREFIX, set()),
                    what="GRACEFUL_SHUTDOWN community replay",
                )
                lab.rpc("SetGracefulShutdown", address=lab.peer, enabled=False)
                enabled = False
                peer.pump_until(
                    lambda p: GSHUT_PREFIX in p.routes
                    and GRACEFUL_SHUTDOWN not in p.routes[GSHUT_PREFIX],
                    what="cleared GRACEFUL_SHUTDOWN community",
                )
            finally:
                if enabled:
                    lab.rpc("SetGracefulShutdown", address=lab.peer, enabled=False)


def _static_up_down(lab):
    with _static_session(lab) as peer:
        peer.send_keepalive()
        state = _rpc_state(lab, lab.peer)
        if state is None or state.state != pb.SESSION_STATE_ESTABLISHED:
            raise AssertionError("static peer left Established unexpectedly")


def _dynamic_source_address(lab, next_index):
    index = next_index()
    source = f"127.1.{index // 254 + 1}.{index % 254 + 1}"
    peer = BgpPeer(lab, source, DYNAMIC_ASN)
    try:
        peer.connect()
        peer.handshake()
        state = _wait_up(lab, source)
        if not state.is_dynamic:
            raise AssertionError(f"dynamic peer {source} not flagged is_dynamic")
        if not state.HasField("accepted_dynamic_range"):
            raise AssertionError(f"dynamic peer {source} lacks accepted_dynamic_range")
        if state.accepted_dynamic_range.prefix != DYNAMIC_RANGE:
            raise AssertionError(
                f"dynamic peer {source} came from {state.accepted_dynamic_range.prefix}"
            )
        peer.send_keepalive()
    finally:
        try:
            peer.graceful_close()
        finally:
            _wait_removed(lab, source)


def _graceful_restart(lab):
    peer_asn = _peer_asn(lab)
    first = BgpPeer(lab, lab.peer, peer_asn)
    second = None
    try:
        first.connect()
        first.handshake()
        state = _wait_up(lab, lab.peer)
        if not state.negotiated_session.HasField("graceful_restart"):
            raise AssertionError("daemon did not negotiate graceful restart")
        negotiated = state.negotiated_session.graceful_restart
        if negotiated.peer_restart_time_seconds != GR_RESTART_TIME:
            raise AssertionError(
                f"negotiated peer restart time {negotiated.peer_restart_time_seconds}"
            )
        first.send_update(GR_PREFIX, "192.0.2.2", peer_asn)
        _wait_state(lab, lab.peer, lambda s: s.prefixes_received >= 1)
        first.abort()

        def gr_retained():
            current = _rpc_state(lab, lab.peer)
            if (
                current is None
                or current.stale
                or current.state == pb.SESSION_STATE_ESTABLISHED
                or current.HasField("negotiated_session")
            ):
                return None
            for row in current.gr_retention:
                if row.family == "ipv4_unicast" and row.phase == "gr_restart":
                    return current
            return None

        lab.wait(gr_retained)
        second = BgpPeer(lab, lab.peer, peer_asn)
        second.connect()
        second.handshake(restart_state=True, forwarding=True)
        _wait_up(lab, lab.peer)
        second.send_eor()
        _wait_state(
            lab,
            lab.peer,
            lambda s: not s.gr_retention and s.prefixes_received == 0,
        )
    finally:
        try:
            if first.sock is not None:
                first.graceful_close()
        finally:
            if second is not None:
                second.graceful_close()
    _wait_static_down(lab, lab.peer)


def _peer_route_refresh(lab):
    with _static_session(lab) as peer:
        with _injected_route(lab, REFRESH_PREFIX):
            peer.pump_until(
                lambda p: REFRESH_PREFIX in p.routes,
                what="injected route announcement",
            )
            before_eor = peer.eor_count
            before_announcements = peer.announcements[REFRESH_PREFIX]
            peer.send_route_refresh()
            peer.pump_until(
                lambda p: p.eor_count > before_eor
                and p.announcements.get(REFRESH_PREFIX, 0) > before_announcements
                and REFRESH_PREFIX in p.routes,
                what="route-refresh response and End-of-RIB",
            )


def _cli_neighbor_list(lab):
    output = lab.cli("neighbor")
    if lab.peer not in output:
        raise AssertionError(f"rbgp neighbor output omitted {lab.peer}")
    return output


def _cli_neighbor_show(lab):
    output = lab.cli("neighbor", lab.peer)
    if lab.peer not in output:
        raise AssertionError(f"rbgp neighbor {lab.peer} output omitted the peer")
    return output


def _cli_neighbor_add_delete(lab):
    added = False
    try:
        lab.cli(
            "neighbor",
            TEMP_NEIGHBOR,
            "add",
            "--remote-asn",
            str(STATIC_PEER_ASN_EBGP),
            "--peer-group",
            PEER_GROUP,
            "--families",
            "ipv4_unicast",
        )
        added = True
        state = _rpc_state(lab, TEMP_NEIGHBOR)
        if state is None or state.config.address != TEMP_NEIGHBOR:
            raise AssertionError("rbgp neighbor add did not install the temporary peer")
    finally:
        if added:
            lab.cli("neighbor", TEMP_NEIGHBOR, "delete")
    _wait_removed(lab, TEMP_NEIGHBOR)


def _cli_disable_enable(lab):
    with _static_session(lab) as peer:
        try:
            lab.cli("neighbor", lab.peer, "disable", "--reason", "cli cycle")
            _expect_notification(peer, CEASE, CEASE_ADMIN_SHUTDOWN, "cli cycle")
            _wait_state(
                lab,
                lab.peer,
                lambda state: state.admin_state
                == pb.NEIGHBOR_ADMIN_STATE_OPERATOR_DISABLED,
            )
        finally:
            lab.cli("neighbor", lab.peer, "enable")
            _wait_state(
                lab,
                lab.peer,
                lambda state: state.admin_state == pb.NEIGHBOR_ADMIN_STATE_ENABLED,
            )


def _cli_reset(lab):
    with _static_session(lab) as peer:
        lab.cli("neighbor", lab.peer, "reset", "--reason", "cli cycle")
        _expect_notification(peer, CEASE, CEASE_ADMIN_RESET, "cli cycle")


def _cli_refresh_in(lab):
    with _static_session(lab) as peer:
        lab.cli("neighbor", lab.peer, "refresh-in", "-a", "ipv4_unicast")
        peer.pump_until(
            lambda p: (AFI_IPV4, SAFI_UNICAST, 0) in p.refreshes,
            what="ROUTE-REFRESH",
        )
        peer.send_eor()


def _cli_refresh_out(lab):
    with _static_session(lab) as peer:
        with _injected_route(lab, REFRESH_PREFIX):
            peer.pump_until(
                lambda p: REFRESH_PREFIX in p.routes,
                what="injected route announcement",
            )
            before = peer.announcements[REFRESH_PREFIX]
            output = lab.cli("neighbor", lab.peer, "refresh-out")
            if "Outbound refresh scheduled" not in output:
                raise AssertionError(f"unexpected refresh-out output: {output!r}")
            peer.pump_until(
                lambda p: p.announcements.get(REFRESH_PREFIX, 0) > before,
                what="outbound refresh announcement",
            )


def _cli_replay_out(lab):
    with _static_session(lab):
        _expect_cli_failure(
            lab,
            ["neighbor", lab.peer, "replay-out"],
            "BMP rib_out_post",
        )


def _cli_prefix_limits(lab):
    output = lab.cli("neighbor", "prefix-limits")
    if lab.peer not in output:
        raise AssertionError(f"prefix-limits output omitted {lab.peer}")
    return output


def _cli_prefix_limits_one(lab):
    output = lab.cli("neighbor", lab.peer, "prefix-limits")
    if lab.peer not in output:
        raise AssertionError(f"per-peer prefix-limits output omitted {lab.peer}")
    return output


def _cli_dynamic_list(lab):
    output = lab.cli("dynamic-neighbor", "list")
    if DYNAMIC_RANGE not in output:
        raise AssertionError(f"dynamic-neighbor list omitted {DYNAMIC_RANGE}")
    return output


def _cli_dynamic_add_delete(lab):
    added = False
    try:
        lab.cli(
            "dynamic-neighbor",
            "add",
            CLI_DYNAMIC_RANGE,
            "--peer-group",
            PEER_GROUP,
        )
        added = True
        if not any(
            entry.prefix == CLI_DYNAMIC_RANGE
            for entry in lab.rpc("ListDynamicNeighbors").ranges
        ):
            raise AssertionError("rbgp dynamic-neighbor add did not publish the range")
    finally:
        if added:
            lab.cli("dynamic-neighbor", "delete", CLI_DYNAMIC_RANGE)
    if any(
        entry.prefix == CLI_DYNAMIC_RANGE
        for entry in lab.rpc("ListDynamicNeighbors").ranges
    ):
        raise AssertionError("rbgp dynamic-neighbor delete left the range configured")


def _cli_gshut(lab, *, all_peers):
    scope = ["--all", "--yes"] if all_peers else ["--neighbor", lab.peer]
    clear_scope = [*scope, "--clear"]
    with _static_session(lab) as peer:
        with _injected_route(lab, GSHUT_PREFIX):
            peer.pump_until(
                lambda p: GSHUT_PREFIX in p.routes
                and GRACEFUL_SHUTDOWN not in p.routes[GSHUT_PREFIX],
                what="initial route announcement",
            )
            enabled = False
            try:
                lab.cli("gshut", *scope)
                enabled = True
                peer.pump_until(
                    lambda p: GRACEFUL_SHUTDOWN in p.routes.get(GSHUT_PREFIX, set()),
                    what="GRACEFUL_SHUTDOWN community replay",
                )
                lab.cli("gshut", *clear_scope)
                enabled = False
                peer.pump_until(
                    lambda p: GSHUT_PREFIX in p.routes
                    and GRACEFUL_SHUTDOWN not in p.routes[GSHUT_PREFIX],
                    what="cleared GRACEFUL_SHUTDOWN community",
                )
            finally:
                if enabled:
                    lab.cli("gshut", *clear_scope)


def config(lab):
    return (
        "[[dynamic_neighbors]]\n"
        f'prefix = "{DYNAMIC_RANGE}"\n'
        f'peer_group = "{PEER_GROUP}"\n'
    )


def operations(lab):
    counter = [0]

    def next_index():
        index = counter[0] % (254 * 254)
        counter[0] += 1
        return index

    return {
        "ListNeighbors": lambda: _list_neighbors(lab),
        "GetNeighborState": lambda: _get_neighbor_state(lab),
        "AddNeighbor+DeleteNeighbor": lambda: _add_delete_neighbor_rpc(lab),
        "DisableNeighbor+EnableNeighbor": lambda: _disable_enable_rpc(lab),
        "SoftResetIn": lambda: _soft_reset_in_rpc(lab),
        "RefreshOutbound": lambda: _refresh_outbound_rpc(lab),
        "ReplayOutbound": lambda: _replay_outbound_rpc(lab),
        "ResetNeighbor": lambda: _reset_neighbor_rpc(lab),
        "ListDynamicNeighbors": lambda: _list_dynamic_neighbors(lab),
        "AddDynamicNeighbor+DeleteDynamicNeighbor": lambda: _add_delete_dynamic_rpc(lab),
        "SetGracefulShutdown": lambda: _set_graceful_shutdown_rpc(lab),
        "lab:static-up-down": lambda: _static_up_down(lab),
        "lab:dynamic-source-address": lambda: _dynamic_source_address(
            lab, next_index
        ),
        "lab:graceful-restart": lambda: _graceful_restart(lab),
        "lab:peer-route-refresh": lambda: _peer_route_refresh(lab),
        "cli:neighbor": lambda: _cli_neighbor_list(lab),
        "cli:neighbor <address>": lambda: _cli_neighbor_show(lab),
        "cli:neighbor add+cli:neighbor delete": lambda: _cli_neighbor_add_delete(lab),
        "cli:neighbor disable+cli:neighbor enable": lambda: _cli_disable_enable(lab),
        "cli:neighbor reset": lambda: _cli_reset(lab),
        "cli:neighbor refresh-in": lambda: _cli_refresh_in(lab),
        "cli:neighbor refresh-out": lambda: _cli_refresh_out(lab),
        "cli:neighbor replay-out": lambda: _cli_replay_out(lab),
        "cli:neighbor prefix-limits": lambda: _cli_prefix_limits(lab),
        "cli:neighbor <address> prefix-limits": lambda: _cli_prefix_limits_one(lab),
        "cli:dynamic-neighbor list": lambda: _cli_dynamic_list(lab),
        "cli:dynamic-neighbor add+cli:dynamic-neighbor delete": lambda: _cli_dynamic_add_delete(lab),
        "cli:gshut --neighbor": lambda: _cli_gshut(lab, all_peers=False),
        "cli:gshut --all": lambda: _cli_gshut(lab, all_peers=True),
    }
