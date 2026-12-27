"""Process, raw-peer and CLI helpers for the redundant-pair history lab."""

import json
import os
import socket
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "daemon-comparison"))
import wire  # noqa: E402

from history_model import PEERS, PEER_ORDER, ROUTER_ASN  # noqa: E402

DAEMONS = {
    "r1": {"ip": "127.231.143.1", "router_id": "192.0.2.1"},
    "r2": {"ip": "127.231.143.2", "router_id": "192.0.2.2"},
    "c1": {"ip": "127.231.143.3", "router_id": "192.0.2.1"},
    "c2": {"ip": "127.231.143.4", "router_id": "192.0.2.2"},
}
WELL_KNOWN = {
    "NO_EXPORT": 0xFFFFFF01,
    "NO_ADVERTISE": 0xFFFFFF02,
    "NO_EXPORT_SUBCONFED": 0xFFFFFF03,
    "GRACEFUL_SHUTDOWN": 0xFFFF0000,
    "BLACKHOLE": 0xFFFF029A,
    "LLGR_STALE": 0xFFFF0006,
    "NO_LLGR": 0xFFFF0007,
}


def config_text(ip, port, runtime, router_id):
    neighbors = "\n".join(
        f'''[[neighbors]]
address = "{PEERS[peer]["ip"]}"
remote_asn = {PEERS[peer]["asn"]}
peer_group = "members"'''
        for peer in PEER_ORDER
    )
    return f'''[global]
asn = {ROUTER_ASN}
router_id = "{router_id}"
listen_addresses = ["{ip}"]
listen_port = {port}
runtime_state_dir = "{runtime}"
ebgp_requires_policy = true
worker_threads = 2

[global.telemetry]
log_format = "json"

[policy]
rpol_files = []

[policy.definitions.member-import]
default_action = "permit"

[[policy.definitions.member-import.statements]]
match_community = ["64512:666"]
action = "deny"

[policy.definitions.member-export]
default_action = "permit"

[[policy.definitions.member-export.statements]]
match_community = ["64512:999"]
action = "deny"

[[policy.definitions.member-export.statements]]
prefix = "10.231.143.240/28"
action = "deny"

[peer_groups.members]
route_server_client = true
rs_control_communities = false
interpret_rfc1997 = false
graceful_restart = false
hold_time = 90
families = ["ipv4_unicast"]
import_policy_chain = ["member-import"]
export_policy_chain = ["member-export"]

{neighbors}
'''


def free_port(ip):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((ip, 0))
        return sock.getsockname()[1]


def _read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("connection closed")
        data.extend(part)
    return bytes(data)


def read_frame(sock):
    head = _read_exact(sock, 19)
    if head[:16] != b"\xff" * 16:
        raise ValueError(f"bad BGP marker {head[:16].hex()}")
    length = int.from_bytes(head[16:18], "big")
    if not 19 <= length <= 4096:
        raise ValueError(f"bad BGP length {length}")
    return head[18], _read_exact(sock, length - 19)


def canonical_attrs(attrs):
    return json.dumps(attrs, sort_keys=True, separators=(",", ":"))


def parse_community(text):
    if text in WELL_KNOWN:
        return WELL_KNOWN[text]
    high, low = text.split(":")
    return (int(high) << 16) | int(low)


def cli_route(row):
    return (
        row["next_hop"],
        tuple(row["as_path"]),
        {"igp": 0, "egp": 1, "incomplete": 2}[row["origin"]],
        row.get("med"),
        tuple(sorted(parse_community(item) for item in row["communities"])),
        tuple(sorted(tuple(int(part) for part in item.split(":"))
                     for item in row["large_communities"])),
    )


class Daemon:
    def __init__(self, name, spec, workdir, binary, rbgp):
        self.name = name
        self.ip = spec["ip"]
        self.router_id = spec["router_id"]
        self.dir = workdir / name
        self.binary = Path(binary)
        self.rbgp = Path(rbgp)
        self.proc = None
        self.log = None
        self.port = None
        self.socket = None

    def _env(self):
        return {**os.environ, "TOKIO_WORKER_THREADS": "2", "RUST_LOG": "error"}

    def start(self):
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        runtime = self.dir / "runtime"
        runtime.mkdir(mode=0o700, exist_ok=True)
        os.chmod(runtime, 0o700)
        self.socket = runtime / "grpc.sock"
        self.port = free_port(self.ip)
        config = self.dir / "config.toml"
        config.write_text(config_text(self.ip, self.port, runtime, self.router_id))
        os.chmod(config, 0o600)
        self.log = open(self.dir / "daemon.log", "ab")
        self.proc = subprocess.Popen(
            [str(self.binary), str(config)], stdout=self.log,
            stderr=subprocess.STDOUT, env=self._env(),
        )
        self.wait_ready()
        return self

    def wait_ready(self, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"{self.name} exited {self.proc.returncode}: {self.logs()[-1500:]}"
                )
            if self.socket.exists():
                try:
                    self.cli("rib", "--count")
                    return
                except (RuntimeError, subprocess.SubprocessError):
                    pass
            time.sleep(0.005)
        raise TimeoutError(f"{self.name} did not become ready: {self.logs()[-1500:]}")

    def cli(self, *args, timeout=10):
        result = subprocess.run(
            [str(self.rbgp), "-s", f"unix://{self.socket}", "-j", *args],
            capture_output=True, text=True, timeout=timeout, env=self._env(),
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"{self.name} rbgp {' '.join(args)}: exit {result.returncode}: "
                f"{result.stderr.strip()} {result.stdout[:300]}"
            )
        return json.loads(result.stdout)

    def received(self, peer):
        rows = self.cli("rib", "received", PEERS[peer]["ip"])
        return {row["prefix"]: cli_route(row) for row in rows}

    def best(self):
        rows = self.cli("rib")
        return {row["prefix"]: (row["peer_address"], *cli_route(row))
                for row in rows}

    def logs(self):
        try:
            return (self.dir / "daemon.log").read_text(errors="replace")
        except OSError:
            return ""

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.log is not None:
            self.log.close()
            self.log = None


class Session:
    """One raw BGP session from a member to one daemon."""

    def __init__(self, peer):
        self.peer = peer
        self.spec = PEERS[peer]
        self.daemon = None
        self.sock = None
        self.reader = None
        self.table = {}
        self.lock = threading.Lock()
        self.write_lock = threading.Lock()

    def connect(self, daemon, on_refresh=None):
        self.close()
        self.daemon = daemon
        self.on_refresh = on_refresh
        sock = socket.create_connection(
            (daemon.ip, daemon.port), timeout=10,
            source_address=(self.spec["ip"], 0),
        )
        try:
            sock.settimeout(10)
            sock.sendall(wire.open_msg(
                self.spec["asn"], self.spec["rid"], ["v4"], False, hold=90,
            ))
            kind, body = read_frame(sock)
            if kind != 1:
                raise RuntimeError(f"expected OPEN from {daemon.name}, got {kind}")
            remote_asn, _, families, _, _, _ = wire.parse_open(body, details=True)
            if remote_asn != ROUTER_ASN or "v4" not in families:
                raise RuntimeError(
                    f"unexpected OPEN from {daemon.name}: {remote_asn} {families}"
                )
            sock.sendall(wire.msg(4))
            kind, body = read_frame(sock)
            if (kind, body) != (4, b""):
                raise RuntimeError(f"expected KEEPALIVE from {daemon.name}")
        except Exception:
            sock.close()
            raise
        sock.settimeout(None)
        with self.lock:
            self.sock = sock
            self.table = {}
        self.reader = threading.Thread(
            target=self._read_loop, args=(sock,), daemon=True,
        )
        self.reader.start()

    def _read_loop(self, sock):
        try:
            while True:
                kind, body = read_frame(sock)
                if kind == 2:
                    for family, key, _, attrs in wire.parse_update(body, False):
                        if family != "v4":
                            continue
                        with self.lock:
                            if self.sock is not sock:
                                return
                            if not key:
                                continue
                            if attrs is None:
                                self.table.pop(key, None)
                            else:
                                self.table[key] = attrs
                elif kind == 3:
                    return
                elif kind == 5:
                    if len(body) >= 3 and body[2] == 0 and self.on_refresh:
                        self.on_refresh(self, sock)
                elif kind == 4:
                    continue
                else:
                    return
        except (OSError, EOFError, ValueError):
            pass
        finally:
            with self.lock:
                if self.sock is sock:
                    self.sock = None

    def send(self, frame):
        sock = self.sock
        if sock is None:
            raise RuntimeError(f"{self.peer}->{self.daemon.name} is closed")
        with self.write_lock:
            sock.sendall(frame)

    def close(self):
        with self.lock:
            sock, self.sock = self.sock, None
            self.table = {}
        if sock is not None:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with suppress(OSError):
                sock.close()
        if self.reader is not None and self.reader is not threading.current_thread():
            self.reader.join(timeout=1)
        self.reader = None

    def export_table(self):
        with self.lock:
            return {prefix: canonical_attrs(attrs)
                    for prefix, attrs in self.table.items()}


def send_routes(session, routes):
    """Send a table of routes (prefix -> attrs) to one established session."""
    groups = {}
    for prefix in sorted(routes):
        attrs = routes[prefix]
        key = canonical_attrs(attrs)
        groups.setdefault(key, (attrs, []))[1].append(prefix)
    for attrs, prefixes in groups.values():
        session.send(wire.update(
            "v4", [(prefix, 0) for prefix in prefixes], [], attrs,
        ))


def diff_maps(left, right, limit=25):
    """Return compact differences between two nested string maps."""
    out = []
    for key in sorted(set(left) | set(right)):
        lval, rval = left.get(key), right.get(key)
        if lval == rval:
            continue
        if not isinstance(lval, dict) or not isinstance(rval, dict):
            out.append({"key": key, "left": lval, "right": rval})
            continue
        for sub in sorted(set(lval) | set(rval)):
            if lval.get(sub) == rval.get(sub):
                continue
            out.append({"key": f"{key}/{sub}", "left": lval.get(sub),
                        "right": rval.get(sub)})
            if len(out) >= limit:
                return out
        if len(out) >= limit:
            return out
    return out
