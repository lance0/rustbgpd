"""Two rustbgpd daemons and four dual-connected vendor neighbors.

Every neighbor holds one session to each daemon on a private internal bridge.
The native RIB query answers which daemon currently supplies each prefix, so a
caller can sample path counts without trusting rustbgpd's own view.
"""

import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
_ROOT = HERE.parents[2]
_OLDER = HERE.parent / "older-neighbors"
if str(_OLDER) not in sys.path:
    sys.path.insert(0, str(_OLDER))

import bird as bird_adapter  # noqa: E402
import frr as frr_adapter  # noqa: E402
import gopeer as gopeer_adapter  # noqa: E402
import openbgp as openbgp_adapter  # noqa: E402
from run import BASE, Node, docker  # noqa: E402

SUBNET = "10.231.141.0/24"
SUBNET_BASE = "10.231.141."
V6_SUBNET = "2001:db8:141::/64"
V6_PREFIX = "2001:db8:141::"
SERVER_IPS = {"rs1": "10.231.141.2", "rs2": "10.231.141.3"}
SERVER_ASN = 65000
CLUSTER_COMMON = "10.231.141.254"
ROUTE_COUNT = 8

# topology -> (kind, same cluster id, session between the daemons)
TOPOLOGIES = {
    "rs": ("rs", False, False),
    "rr-same-off": ("rr", True, False),
    "rr-same-on": ("rr", True, True),
    "rr-diff-off": ("rr", False, False),
    "rr-diff-on": ("rr", False, True),
}

VENDOR_SPECS = [
    # key, ip, ASN for route-server topology, image
    ("frr", "10.231.141.11", 65101, lambda: frr_adapter.image("frr10.7")),
    ("bird", "10.231.141.12", 65102, lambda: bird_adapter.image("bird3.4.1")),
    ("gobgp", "10.231.141.13", 65103, lambda: gopeer_adapter.image("gobgp4.12")),
    ("openbgp", "10.231.141.14", 65104, lambda: openbgp_adapter.image("openbgp9.3")),
]


def prefixes_for(index, count=ROUTE_COUNT):
    routes = {}
    for j in range(count):
        prefix = f"198.18.{10 * (index + 1) + j}.0/24"
        routes[prefix] = 100 + j
    return routes


EXPECTED = set()
for _index, (_key, _ip, _asn, _image) in enumerate(VENDOR_SPECS):
    EXPECTED |= set(prefixes_for(_index))


def wait_for(probe, seconds=20, interval=0.05, label="condition"):
    deadline = time.monotonic() + seconds
    last = None
    while True:
        try:
            value = probe()
            if value:
                return value
            last = None
        except Exception as error:  # transient daemon/session state while polling
            last = error
        if time.monotonic() >= deadline:
            detail = f": {last}" if last is not None else ""
            raise TimeoutError(f"timed out waiting for {label}{detail}")
        time.sleep(interval)


def network(net):
    docker("network", "create", "--internal", "--ipv6",
           "--subnet", SUBNET, "--subnet", V6_SUBNET, net)


def _markers(script_a, script_b):
    return (
        f"set +e; echo __PAIR_A__; sh -c {shlex.quote(script_a)}; echo __RC_A__$?; "
        f"echo __PAIR_B__; sh -c {shlex.quote(script_b)}; echo __RC_B__$?"
    )


def _capture(node, script, timeout=8, check=False):
    result = subprocess.run(
        ["docker", "exec", node.name, "sh", "-c", script],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"command failed rc={result.returncode}: {script[:160]}: "
                           f"{result.stdout[:200]}")
    return result.stdout


def _split_pair(out):
    try:
        _, rest = out.split("__PAIR_A__", 1)
        a, rest = rest.split("__RC_A__", 1)
        rc_a, rest = rest.split("__PAIR_B__", 1)
        b, rc_b = rest.split("__RC_B__", 1)
        return a.strip(), int(rc_a.strip() or 0), b.strip(), int(rc_b.strip() or 0)
    except ValueError as error:
        raise RuntimeError(f"malformed vendor query output: {out[:300]!r}") from error


def _json_or_empty(text):
    # Some vendor commands print a warning line before the JSON body.
    start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
    if start < 0:
        raise ValueError(f"missing vendor JSON: {text[:200]}")
    return json.loads(text[start:])


class Vendor:
    def __init__(self, stack, net, index, key, ip, asn, image, routes, rr, servers):
        self.index, self.key, self.ip, self.asn = index, key, ip, asn
        self.image, self.routes, self.rr = image, routes, rr
        self.servers = servers
        self.node = Node(stack, net, int(ip.rsplit(".", 1)[-1]), SUBNET_BASE,
                         V6_PREFIX, image)
        self.node.exec("mkdir -p /lab && chmod 700 /lab")
        self.proto = {"rs1": "peer_rs1", "rs2": "peer_rs2"}
        self.lock = threading.Lock()

    def server_asn(self):
        return SERVER_ASN

    def write(self, text):
        self.node.exec("umask 077; cat > /lab/peer.conf", text)

    def start(self):
        text = getattr(self, "render_" + self.key)()
        self.write(text)
        getattr(self, "launch_" + self.key)()

    # ---- FRR -------------------------------------------------------------
    def render_frr(self):
        out = ["frr defaults traditional", "hostname peer", "log stdout informational", "!"]
        own = sorted(self.routes)
        out += [f"ip prefix-list PL_OUT4 permit {p}" for p in own]
        out += ["!", "route-map EXPORT4 permit 10",
                " match ip address prefix-list PL_OUT4", "exit",
                "route-map EXPORT4 deny 20", "exit", "!"]
        for med in sorted({int(m) for m in self.routes.values()}):
            out += [f"route-map MED_{med} permit 10", f" set metric {med}", "exit", "!"]
        out += ["!", f"router bgp {self.asn}", f" bgp router-id {self.ip}",
                " no bgp ebgp-requires-policy", " no bgp default ipv4-unicast",
                " no bgp network import-check", " bgp graceful-restart",
                " bgp graceful-restart restart-time 10",
                " bgp long-lived-graceful-restart stale-time 30"]
        for slot, server in self.servers.items():
            out += [f" neighbor {server} remote-as {self.server_asn()}",
                    f" neighbor {server} description {slot}",
                    f" neighbor {server} timers 30 90",
                    f" neighbor {server} passive"]
            if not self.rr:
                out += [f" no neighbor {server} enforce-first-as",
                        f" neighbor {server} local-role rs-client"]
        out += [" !", " address-family ipv4 unicast"]
        for server in self.servers.values():
            out += [f"  neighbor {server} activate", f"  neighbor {server} route-map EXPORT4 out"]
        for prefix, med in sorted(self.routes.items()):
            out.append(f"  network {prefix} route-map MED_{int(med)}")
        out.append(" exit-address-family")
        return "\n".join(out + ["!"]) + "\n"

    def launch_frr(self):
        self.node.exec("mkdir -p /etc/frr /var/run/frr; rm -f /var/run/frr/bgpd.vty /var/run/frr/bgpd.pid; : > /etc/frr/vtysh.conf")
        self.node.launch("exec /usr/lib/frr/bgpd -S -Z -n -x -A 127.0.0.1 -f /lab/peer.conf")
        # vtysh needs the daemon's VTY socket, not an empty file.
        self.node.exec("i=0; while ! vtysh -c 'show running-config' >/dev/null 2>&1; do "
                       "kill -0 $(cat /pid) || exit 1; i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done")

    # ---- BIRD ------------------------------------------------------------
    def render_bird(self):
        tables = ""
        own = sorted(self.routes)
        if own:
            tables = "protocol static own4 {\n  ipv4;\n" + "".join(
                f"  route {p} blackhole;\n" for p in own) + "}\n"
        rules = "".join(f"  if net = {p} then bgp_med = {int(med)};\n"
                        for p, med in sorted(self.routes.items()))
        export = ("filter export_own {\n  if source != RTS_STATIC then reject;\n"
                  + rules + "  accept;\n}\n")
        out = [f"log stderr all;\nrouter id {self.ip};\nprotocol device {{ scan time 10; }}\n",
               tables, export]
        for slot, server in self.servers.items():
            proto = self.proto[slot]
            lines = [f"protocol bgp {proto} {{",
                     f"  local {self.ip} as {self.asn};",
                     f"  neighbor {server} as {self.server_asn()};",
                     "  direct;", "  passive on;", "  hold time 30;", "  keepalive time 10;",
                     "  connect retry time 1;", "  connect delay time 0;",
                     "  error wait time 0, 0;",
                     "  graceful restart on;", "  graceful restart time 30;",
                     "  long lived graceful restart on;", "  long lived stale time 60;",
                     "  enable route refresh on;", "  enable extended messages on;"]
            if not self.rr:
                lines += ["  enforce first as off;", "  local role rs_client;"]
            lines += ["  ipv4 {", "    gateway direct;", "    import all;",
                      "    export filter export_own;", "  };", "}"]
            out.append("\n".join(lines) + "\n")
        return "".join(out)

    def launch_bird(self):
        self.node.launch("exec bird -d -c /lab/peer.conf -s /lab/bird.ctl -P /lab/bird.pid")
        self.node.exec("i=0; while ! test -S /lab/bird.ctl; do kill -0 $(cat /pid) || exit 1; "
                       "i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done")

    # ---- GoBGP -----------------------------------------------------------
    def render_gobgp(self):
        lines = ["[global.config]", f"as = {self.asn}", f'router-id = "{self.ip}"',
                 "port = 179", f'local-address-list = ["{self.ip}"]',
                 "", "[[defined-sets.prefix-sets]]", 'prefix-set-name = "own"']
        if self.routes:
            for prefix in sorted(self.routes):
                lines += ["[[defined-sets.prefix-sets.prefix-list]]",
                          f'ip-prefix = "{prefix}"']
        lines += ["", "[[policy-definitions]]", 'name = "export-own"',
                  "[[policy-definitions.statements]]", 'name = "own"',
                  "[policy-definitions.statements.conditions.match-prefix-set]",
                  'prefix-set = "own"', 'match-set-options = "any"',
                  "[policy-definitions.statements.actions]",
                  'route-disposition = "accept-route"', ""]
        for server in self.servers.values():
            lines += [
                "[[neighbors]]", "[neighbors.config]",
                f'neighbor-address = "{server}"', f"peer-as = {self.server_asn()}",
                "[neighbors.transport.config]", "passive-mode = true",
                f'local-address = "{self.ip}"',
                "[neighbors.timers.config]", "connect-retry = 1",
                "hold-time = 30", "keepalive-interval = 10",
                "[neighbors.graceful-restart.config]", "enabled = true",
                "notification-enabled = true", "long-lived-enabled = true",
                "restart-time = 30",
                "[neighbors.apply-policy.config]",
                'default-import-policy = "accept-route"',
                'export-policy-list = ["export-own"]',
                'default-export-policy = "reject-route"',
                "[[neighbors.afi-safis]]", "[neighbors.afi-safis.config]",
                'afi-safi-name = "ipv4-unicast"',
                "[neighbors.afi-safis.mp-graceful-restart.config]", "enabled = true",
                "[neighbors.afi-safis.long-lived-graceful-restart.config]",
                "enabled = true", "restart-time = 90", "",
            ]
        return "\n".join(lines)

    def launch_gobgp(self):
        self.node.launch("exec gobgpd -f /lab/peer.conf --api-hosts=127.0.0.1:50051 --pprof-disable")
        self.node.exec("i=0; while ! gobgp neighbor -j >/dev/null 2>&1; do "
                       "kill -0 $(cat /pid) || exit 1; i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done")
        script = ["set -e"]
        for prefix, med in sorted(self.routes.items()):
            script.append(f"gobgp global rib add -a ipv4 {prefix} origin igp nexthop {self.ip} med {int(med)}")
        self.node.exec("sh -s", "\n".join(script) + "\n")

    # ---- OpenBGPD --------------------------------------------------------
    def render_openbgp(self):
        lines = [f"AS {self.asn}", f"router-id {self.ip}", "fib-update no",
                 'socket "/lab/bgpd.sock"', f"listen on {self.ip} port 179", "holdtime 30"]
        own = sorted(self.routes)
        if own:
            lines.append("prefix-set own {")
            lines.extend(f"\t{p}" for p in own)
            lines.append("}")
        for prefix, med in sorted(self.routes.items()):
            lines.append(f"network {prefix} set med {int(med)}")
        for slot, server in self.servers.items():
            lines += [f"neighbor {server} {{", f'\tdescr "{slot}"',
                      f"\tremote-as {self.server_asn()}",
                      f"\tlocal-address {self.ip}", "\tholdtime 30", "\tpassive",
                      "\tannounce IPv4 unicast"]
            if not self.rr:
                lines += ["\trole rs-client", "\tannounce policy yes",
                          "\tenforce local-as no", "\tenforce neighbor-as no"]
            lines += ["}"]
        lines += ["allow from any"]
        if own:
            lines.append("allow to any prefix-set own")
        else:
            lines.append("deny to any")
        return "\n".join(lines) + "\n"

    def launch_openbgp(self):
        self.node.exec("rm -f /lab/bgpd.sock")
        self.node.launch("exec bgpd -d -v -f /lab/peer.conf")
        self.node.exec("i=0; while ! test -S /lab/bgpd.sock; do kill -0 $(cat /pid) || exit 1; "
                       "i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done")

    # ---- native route sampling ------------------------------------------
    def sample(self):
        """Return {prefix: {daemon: stale_bool}} from the vendor's own RIB."""
        with self.lock:
            if self.key == "gobgp":
                return self._sample_gobgp()
            if self.key == "frr":
                return self._sample_frr()
            if self.key == "bird":
                return self._sample_bird()
            return self._sample_openbgp()

    def _two(self, make_cmd):
        cmd_a, cmd_b = make_cmd(self.servers["rs1"]), make_cmd(self.servers["rs2"])
        a, rc_a, b, rc_b = _split_pair(_capture(self.node, _markers(cmd_a, cmd_b)))
        if rc_a:
            raise RuntimeError(f"{self.key} query timed out/failed rc={rc_a}: {cmd_a}: {a[:200]}")
        if rc_b:
            raise RuntimeError(f"{self.key} query timed out/failed rc={rc_b}: {cmd_b}: {b[:200]}")
        return a, b

    def _sample_frr(self):
        a, b = self._two(lambda s: f"vtysh -c 'show bgp ipv4 unicast neighbors {s} routes json'")
        out = {}
        for slot, text in (("rs1", a), ("rs2", b)):
            doc = _json_or_empty(text) or {}
            routes = doc.get("routes", doc) if isinstance(doc, dict) else doc
            if not isinstance(routes, dict):
                continue
            for prefix, paths in routes.items():
                if not paths:
                    continue
                stale = any(isinstance(p, dict) and p.get("stale") for p in paths)
                out.setdefault(prefix, {})[slot] = stale
        return out

    def _sample_bird(self):
        def cmd(server):
            slot = next(name for name, address in self.servers.items() if address == server)
            return f"birdc -s /lab/bird.ctl show route protocol {self.proto[slot]}"
        a, b = self._two(cmd)
        out = {}
        pat = re.compile(r"(?m)^\s*([0-9A-Fa-f:.]+/\d+)\s")
        for slot, text in (("rs1", a), ("rs2", b)):
            for line in text.splitlines():
                m = pat.match(line)
                if m:
                    prefix = m.group(1)
                    out.setdefault(prefix, {})[slot] = "stale" in line.lower()
        return out

    def _sample_gobgp(self):
        def cmd(server):
            return f"gobgp neighbor {server} adj-in -a ipv4 -j"
        a, b = self._two(cmd)
        out = {}
        for slot, text in (("rs1", a), ("rs2", b)):
            doc = _json_or_empty(text)
            if not isinstance(doc, dict):
                continue
            for prefix, paths in doc.items():
                if isinstance(paths, dict):
                    paths = [paths]
                if not paths:
                    continue
                stale = any(isinstance(p, dict) and p.get("stale") for p in paths)
                out.setdefault(prefix, {})[slot] = stale
        return out

    def _sample_openbgp(self):
        def cmd(server):
            return f"bgpctl -s /lab/bgpd.sock show rib neighbor {server} in"
        a, b = self._two(cmd)
        out = {}
        pat = re.compile(r"^(?:[0-9A-Fa-f:.]+)/\d+$")
        for slot, text in (("rs1", a), ("rs2", b)):
            for line in text.splitlines():
                flags = line.split(None, 2)
                if len(flags) < 2:
                    continue
                prefix = next((tok for tok in line.split() if pat.match(tok)), None)
                if prefix:
                    stale = line.lstrip().startswith("S") or "S" in flags[0]
                    out.setdefault(prefix, {})[slot] = stale
        return out

    def preferred(self):
        """Return {prefix: daemon} for the neighbor's selected best path."""
        with self.lock:
            if self.key == "frr":
                return self._preferred_frr()
            if self.key == "bird":
                return self._preferred_bird()
            if self.key == "gobgp":
                return self._preferred_gobgp()
            return self._preferred_openbgp()

    def _slot(self, address):
        return next((slot for slot, value in self.servers.items() if value == address), None)

    def _preferred_frr(self):
        doc = _json_or_empty(_capture(
            self.node, "vtysh -c 'show bgp ipv4 unicast json'", check=True))
        out = {}
        if not isinstance(doc, dict):
            return out
        for prefix, paths in (doc.get("routes") or {}).items():
            for path in paths or []:
                if not isinstance(path, dict):
                    continue
                best = path.get("bestpath")
                if isinstance(best, dict):
                    best = best.get("overall")
                if not best:
                    continue
                peer = (path.get("peer") or {}).get("peerId") if isinstance(path.get("peer"), dict) else None
                peer = peer or path.get("peerId") or path.get("from")
                slot = self._slot(peer)
                if slot:
                    out[prefix] = slot
        return out

    def _preferred_bird(self):
        text = _capture(
            self.node, "birdc -s /lab/bird.ctl show route table master4", check=True)
        out = {}
        current = None
        for line in text.splitlines():
            m = re.match(r"^([0-9A-Fa-f:.]+/\d+)\s", line)
            if m:
                current = m.group(1)
            if not current:
                continue
            pm = re.search(r"\[(peer_rs[12])\b", line)
            if not pm:
                continue
            if re.search(r"\]\s*\*", line):
                slot = "rs1" if pm.group(1) == "peer_rs1" else "rs2"
                out[current] = slot
        return out

    def _preferred_gobgp(self):
        doc = _json_or_empty(_capture(
            self.node, "gobgp global rib -a ipv4 -j", check=True))
        out = {}
        if not isinstance(doc, dict):
            return out
        for prefix, paths in doc.items():
            for path in paths or []:
                if not isinstance(path, dict) or not path.get("best"):
                    continue
                peer = path.get("peer-address") or path.get("neighborIp") or path.get("neighbor-ip")
                slot = self._slot(peer)
                if slot:
                    out[prefix] = slot
        return out

    def _preferred_openbgp(self):
        text = _capture(
            self.node, "bgpctl -s /lab/bgpd.sock show rib detail", check=True)
        out = {}
        for block in text.split("BGP routing table entry for ")[1:]:
            pm = re.match(r"([0-9A-Fa-f:.]+/\d+)", block)
            if not pm:
                continue
            nm = re.search(r"Neighbor \S+ \(([0-9.]+)\)", block)
            if not nm:
                continue
            slot = self._slot(nm.group(1))
            if not slot:
                continue
            if re.search(r"\bbest\b", block.split("\n\n")[0]):
                out[pm.group(1)] = slot
        return out


def daemon_config(topology, slot, vendors):
    kind, same_cluster, session = TOPOLOGIES[topology]
    ip = SERVER_IPS[slot]
    other = SERVER_IPS["rs2" if slot == "rs1" else "rs1"]
    cluster = CLUSTER_COMMON if same_cluster else ip
    lines = [
        "[global]", f"asn = {SERVER_ASN}", f'router_id = "{ip}"',
        'listen_addresses = ["' + ip + '"]', "listen_port = 179",
        'runtime_state_dir = "/state"', "ebgp_requires_policy = true",
    ]
    if kind == "rr":
        lines.append(f'cluster_id = "{cluster}"')
    lines += [
        "[global.telemetry]", 'prometheus_addr = "127.0.0.1:9179"',
        'log_format = "json"', "[policy.definitions.allow]",
        'default_action = "permit"', "[policy]",
        'import_chain = ["allow"]', 'export_chain = ["allow"]',
        "[policy.explain]", "enabled = true", "cache_size = 512", "",
    ]
    for vendor in vendors:
        role = "route_server_client = true" if kind == "rs" else "route_reflector_client = true"
        if kind == "rs":
            role += '\nrole = "route_server"'
        lines += [
            "[[neighbors]]", f'address = "{vendor.ip}"',
            f"remote_asn = {vendor.asn if kind == 'rs' else SERVER_ASN}",
            f'description = "{vendor.key}"', "hold_time = 30",
            'families = ["ipv4_unicast"]', "graceful_restart = true",
            "gr_restart_time = 10", "llgr_stale_time = 30", role, "",
        ]
    if kind == "rr" and session:
        lines += [
            "[[neighbors]]", f'address = "{other}"', f"remote_asn = {SERVER_ASN}",
            'description = "twin"', "hold_time = 30",
            'families = ["ipv4_unicast"]', "graceful_restart = true",
            "gr_restart_time = 10", "llgr_stale_time = 30", "",
        ]
    return "\n".join(lines)


class Daemon:
    def __init__(self, stack, net, slot, binaries, topology, vendors):
        self.slot, self.ip = slot, SERVER_IPS[slot]
        mounts = [arg for name in ("rustbgpd", "rbgp")
                  for arg in ("-v", f"{binaries / name}:/usr/local/bin/{name}:ro")]
        self.node = Node(stack, net, int(self.ip.rsplit(".", 1)[-1]), SUBNET_BASE,
                         V6_PREFIX, BASE, mounts)
        self.node.exec("mkdir -p -m 700 /state /lab")
        self.node.write(daemon_config(topology, slot, vendors))

    def launch(self):
        self.node.launch("TOKIO_WORKER_THREADS=2 RUST_LOG=info exec rustbgpd /lab/peer.conf")
        wait_for(self.ready, 15, label=f"{self.slot} daemon ready")

    def ready(self):
        if self.node.exec("test -f /pid && kill -0 $(cat /pid) >/dev/null 2>&1 && echo yes") != "yes\n":
            return False
        self.node.exec("test -S /state/grpc.sock")
        self.node.exec("rbgp --addr unix:///state/grpc.sock health >/dev/null")
        return True

    def cli(self, *args, json_output=True, timeout=20):
        cmd = "rbgp --addr unix:///state/grpc.sock " + ("-j " if json_output else "") + \
            " ".join(shlex.quote(str(a)) for a in args)
        out = self.node.exec(cmd)
        return json.loads(out) if json_output else out

    def alive(self):
        try:
            return self.node.exec("kill -0 $(cat /pid) >/dev/null 2>&1 && echo yes").strip() == "yes"
        except subprocess.CalledProcessError:
            return False

    def stop(self, signal="TERM", prepare=False):
        if prepare:
            self.cli("prepare-restart", json_output=False)
        pid = self.node.exec("cat /pid").strip()
        self.node.exec(f"kill -{signal} {pid}")
        wait_for(lambda: self.node.exec(
            f"if ! kill -0 {pid} >/dev/null 2>&1; then echo gone; fi") == "gone\n",
            15, label=f"{self.slot} exit after {signal}")

    def neighbors(self):
        rows = self.cli("neighbor")
        if isinstance(rows, dict):
            rows = rows.get("neighbors", [rows])
        return {row.get("address"): row for row in rows}

    def wait_established(self, expected, timeout=25):
        def probe():
            rows = self.neighbors()
            return all(rows.get(ip, {}).get("state") == "Established" for ip in expected)
        wait_for(probe, timeout, label=f"{self.slot} sessions {sorted(expected)}")

    def log(self):
        try:
            return self.node.exec("cat /log 2>/dev/null || true")
        except subprocess.CalledProcessError:
            return ""


class PairLab:
    def __init__(self, stack, topology, binaries, logs_dir):
        self.stack, self.topology, self.binaries = stack, topology, binaries
        self.logs_dir = logs_dir
        net = f"pair-u-{os.urandom(5).hex()}"
        self.net = net
        network(net)
        stack.callback(docker, "network", "rm", net)
        kind, same_cluster, session = TOPOLOGIES[topology]
        rr = kind == "rr"
        self.vendors = []
        for index, (key, ip, asn, image_fn) in enumerate(VENDOR_SPECS):
            vendor = Vendor(stack, net, index, key, ip,
                            SERVER_ASN if rr else asn, image_fn(),
                            prefixes_for(index), rr, SERVER_IPS)
            self.vendors.append(vendor)
        self.daemons = {
            slot: Daemon(stack, net, slot, binaries, topology, self.vendors)
            for slot in ("rs1", "rs2")
        }
        self.kind, self.same_cluster, self.session = kind, same_cluster, session
        self.daemon_peers = {
            "rs1": {v.ip for v in self.vendors} | ({"10.231.141.3"} if session and rr else set()),
            "rs2": {v.ip for v in self.vendors} | ({"10.231.141.2"} if session and rr else set()),
        }

    def start(self):
        for vendor in self.vendors:
            vendor.start()
        for daemon in self.daemons.values():
            daemon.launch()
        for slot, daemon in self.daemons.items():
            daemon.wait_established(self.daemon_peers[slot])
        self.wait_converged()

    def vendor_routes(self, vendor):
        return set(vendor.routes)

    def foreign(self, vendor):
        return EXPECTED - set(vendor.routes)

    def wait_converged(self, timeout=30):
        def probe():
            for vendor in self.vendors:
                sample = vendor.sample()
                for prefix in self.foreign(vendor):
                    if set(sample.get(prefix, {})) != {"rs1", "rs2"}:
                        return False
            for daemon in self.daemons.values():
                rows = daemon.cli("rib")
                if {r["prefix"] for r in rows} != EXPECTED:
                    return False
            return True
        wait_for(probe, timeout, interval=0.1, label="pair convergence")

    def save_logs(self, prefix):
        for vendor in self.vendors:
            try:
                (self.logs_dir / f"{prefix}-{vendor.key}.log").write_text(
                    vendor.node.exec("cat /log 2>/dev/null || true"))
            except Exception:
                pass
        for slot, daemon in self.daemons.items():
            try:
                (self.logs_dir / f"{prefix}-{slot}.log").write_text(daemon.log())
            except Exception:
                pass
