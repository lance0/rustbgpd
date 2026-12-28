"""FlowSpec controllers lab: vendor neighbor configuration, launch and RIB sampling.

The lab uses one private internal bridge with the assigned IPv4 subnet and a
matching documentation IPv6 subnet for the vendor containers.  The two
controllers are rustbgpd containers at .2 and .3; each vendor talks iBGP
(64512) to both.  All four neighbors negotiate IPv4 and IPv6 FlowSpec.  FRR, BIRD and GoBGP
expose native FlowSpec RIB queries; OpenBGPD's native RIB query does not show
received FlowSpec, so its path counts come from an independent incoming wire
capture on its interface and are reported as wire observations, not installs.
"""

import json
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLDER = HERE.parent / "older-neighbors"
if str(OLDER) not in sys.path:
    sys.path.insert(0, str(OLDER))

import bird as bird_adapter  # noqa: E402
import frr as frr_adapter  # noqa: E402
import gopeer as gopeer_adapter  # noqa: E402
import openbgp as openbgp_adapter  # noqa: E402
from run import Node, docker  # noqa: E402

SUBNET = "10.231.142.0/24"
SUBNET_BASE = "10.231.142."
V6_SUBNET = "2001:db8:142::/64"
V6_PREFIX = "2001:db8:142::"
CONTROLLERS = {"a": "10.231.142.2", "b": "10.231.142.3"}


def _slot_of_peer(peer):
    return next((slot for slot, ip in CONTROLLERS.items() if ip == peer), None)
NEIGHBORS = [
    ("frr", "10.231.142.11"),
    ("bird", "10.231.142.12"),
    ("gobgp", "10.231.142.13"),
    ("openbgp", "10.231.142.14"),
]
NATIVE = {"frr", "bird", "gobgp"}
NATIVE_LIMITS = {"openbgp": "native FlowSpec RIB query unavailable; path counts from incoming wire capture"}

RULES = [
    {
        "id": "v4",
        "family": "ipv4_flowspec",
        "match": ["dest=203.0.113.0/24", "proto==6", "dst-port==443"],
        "action": ["drop"],
        "prefix": "203.0.113.0/24",
    },
    {
        "id": "v6",
        "family": "ipv6_flowspec",
        "match": ["dest=2001:db8:9999::/48", "proto==6", "dst-port==443"],
        "action": ["drop"],
        "prefix": "2001:db8:9999::/48",
    },
]

IMAGES = {
    "frr": lambda: frr_adapter.image("frr10.7"),
    "bird": lambda: bird_adapter.image("bird3.4.1"),
    "gobgp": lambda: gopeer_adapter.image("gobgp4.12"),
    "openbgp": lambda: openbgp_adapter.image("openbgp9.3"),
}


def wait_for(probe, seconds=20, interval=0.05, label="condition"):
    deadline = time.monotonic() + seconds
    last = None
    while True:
        try:
            value = probe()
            if value:
                return value
            last = None
        except Exception as exc:
            last = exc
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out waiting for {label}" + (f": {last}" if last else ""))
        time.sleep(interval)


def make_network(name):
    docker("network", "create", "--internal", "--ipv6", "--subnet", SUBNET,
           "--subnet", V6_SUBNET, name)


def _json(text):
    if not text:
        return None
    indexes = [text.find(c) for c in "{[" if c in text]
    if not indexes:
        return None
    try:
        return json.loads(text[min(indexes):])
    except json.JSONDecodeError:
        return None


def _segments(text):
    out = {}
    for piece in text.split("__MARK__")[1:]:
        name, _, body = piece.partition("\n")
        out[name.strip()] = body
    return out


def _marker_script(commands):
    lines = ["set -e"]
    for name, command in commands:
        lines += [f"echo __MARK__{name}", command]
    return "\n".join(lines) + "\n"


class Neighbor:
    unicast = False

    def __init__(self, stack, net, key, ip):
        self.key, self.ip = key, ip
        options = ["--cap-add=SYS_ADMIN"] if self.unicast and key == "frr" else []  # zebra
        self.node = Node(stack, net, int(ip.rsplit(".", 1)[1]), SUBNET_BASE, V6_PREFIX, IMAGES[key](), options)
        self.node.exec("mkdir -p /lab && chmod 700 /lab")
        self.lock = threading.Lock()
        self.wire = None

    def script(self, text):
        with self.lock:
            return self.node.exec("sh -s", text)

    # ---- configuration and launch --------------------------------------
    def config(self):
        return getattr(self, "_config_" + self.key)()

    def _config_frr(self):
        out = [
            "frr defaults traditional",
            "hostname flow-frr",
            "log stdout informational",
            "!",
            "router bgp 64512",
            f" bgp router-id {self.ip}",
            " no bgp ebgp-requires-policy",
            " no bgp default ipv4-unicast",
            " no bgp network import-check",
            " bgp graceful-restart",
            " bgp graceful-restart restart-time 10",
            " bgp long-lived-graceful-restart stale-time 30",
        ]
        for slot, ip in CONTROLLERS.items():
            out += [
                f" neighbor {ip} remote-as 64512",
                f" neighbor {ip} description ctrl-{slot}",
                f" neighbor {ip} timers 30 90",
                f" neighbor {ip} passive",
            ]
        families = ["ipv4 flowspec", "ipv6 flowspec"]
        if self.unicast:
            families += ["ipv4 unicast", "ipv6 unicast"]
        for family in families:
            out += [" !", f" address-family {family}"]
            for ip in CONTROLLERS.values():
                out.append(f"  neighbor {ip} activate")
            out.append(" exit-address-family")
        return "\n".join(out + ["!"]) + "\n"

    def _config_bird(self):
        out = [
            "log stderr all;",
            f"router id {self.ip};",
            "flow4 table flowtab4;",
            "flow6 table flowtab6;",
            "protocol device { scan time 10; }",
        ]
        for slot, ip in CONTROLLERS.items():
            proto = "peer_rs1" if slot == "a" else "peer_rs2"
            unicast = ""
            if self.unicast:
                unicast = """  ipv4 { table master4; gateway direct; import all; export filter { reject; }; };
  ipv6 { table master6; gateway direct; import all; export filter { reject; }; };
"""
            out.append(f"""protocol bgp {proto} {{
  local {self.ip} as 64512;
  neighbor {ip} as 64512;
  direct;
  passive on;
  hold time 30;
  keepalive time 10;
  connect retry time 1;
  connect delay time 0;
  error wait time 0, 0;
  graceful restart on;
  graceful restart time 30;
  long lived graceful restart on;
  long lived stale time 60;
  enable route refresh on;
  enable extended messages on;
  flow4 {{ table flowtab4; import all; export filter {{ reject; }}; }};
  flow6 {{ table flowtab6; import all; export filter {{ reject; }}; }};
""" + unicast + "}")
        return "\n".join(out) + "\n"

    def _config_gobgp(self):
        lines = [
            "[global.config]",
            "as = 64512",
            f'router-id = "{self.ip}"',
            "port = 179",
            f'local-address-list = ["{self.ip}"]',
            "",
        ]
        for slot, ip in CONTROLLERS.items():
            lines += [
                "[[neighbors]]",
                "[neighbors.config]",
                f'neighbor-address = "{ip}"',
                "peer-as = 64512",
                f'description = "ctrl-{slot}"',
                "[neighbors.transport.config]",
                "passive-mode = true",
                f'local-address = "{self.ip}"',
                "[neighbors.timers.config]",
                "connect-retry = 1",
                "hold-time = 30",
                "keepalive-interval = 10",
                "[neighbors.graceful-restart.config]",
                "enabled = true",
                "notification-enabled = true",
                "long-lived-enabled = true",
                "restart-time = 30",
                "[neighbors.apply-policy.config]",
                'default-import-policy = "accept-route"',
                'default-export-policy = "accept-route"',
            ]
            families = ["ipv4-flowspec", "ipv6-flowspec"]
            if self.unicast:
                families += ["ipv4-unicast", "ipv6-unicast"]
            for family in families:
                lines += [
                    "[[neighbors.afi-safis]]",
                    "[neighbors.afi-safis.config]",
                    f'afi-safi-name = "{family}"',
                ]
            lines.append("")
        return "\n".join(lines)

    def _config_openbgp(self):
        lines = [
            "AS 64512",
            f"router-id {self.ip}",
            "fib-update no",
            'socket "/lab/bgpd.sock"',
            f"listen on {self.ip} port 179",
            "holdtime 30",
        ]
        for slot, ip in CONTROLLERS.items():
            lines += [
                f"neighbor {ip} {{",
                f'\tdescr "ctrl-{slot}"',
                "\tremote-as 64512",
                f"\tlocal-address {self.ip}",
                "\tholdtime 30",
                "\tpassive",
                "\tannounce IPv4 flowspec",
                "\tannounce IPv6 flowspec",
                "}",
            ]
        lines += ["allow from any", "deny to any"]
        return "\n".join(lines) + "\n"

    def start(self):
        self.node.write(self.config())
        if self.key == "frr":
            bgpd = "exec /usr/lib/frr/bgpd -S "
            self.node.exec("mkdir -p /etc/frr /var/run/frr; rm -f /var/run/frr/bgpd.vty "
                           "/var/run/frr/bgpd.pid; : > /etc/frr/vtysh.conf")
            if self.unicast:
                self.node.exec("mkdir -p /run/frr; chown frr:frr /run/frr; "
                               "/usr/lib/frr/zebra -d -f /dev/null")
            else:
                bgpd += "-Z "
            self.node.launch(bgpd + "-n -x -A 127.0.0.1 -f /lab/peer.conf")
            wait_for(lambda: self.node.exec(
                "vtysh -c 'show running-config' >/dev/null 2>&1 && echo yes").strip() == "yes",
                15, label="frr vtysh")
        elif self.key == "bird":
            self.node.launch("exec bird -d -c /lab/peer.conf -s /lab/bird.ctl -P /lab/bird.pid")
            wait_for(lambda: self.node.exec(
                "test -S /lab/bird.ctl && echo yes").strip() == "yes", 15, label="bird socket")
        elif self.key == "gobgp":
            self.node.launch("exec gobgpd -f /lab/peer.conf --api-hosts=127.0.0.1:50051 --pprof-disable")
            wait_for(lambda: self.node.exec(
                "gobgp neighbor -j >/dev/null 2>&1 && echo yes").strip() == "yes",
                15, label="gobgp api")
        else:
            self.node.launch("exec bgpd -d -v -f /lab/peer.conf")
            wait_for(lambda: self.node.exec(
                "test -S /lab/bgpd.sock && echo yes").strip() == "yes", 15, label="openbgp socket")

    # ---- sampling ------------------------------------------------------
    def sample(self):
        """Return {rule_id: {slot: {'stale': bool}}} from the vendor's RIB or wire."""
        if self.key == "frr":
            return self._sample_frr()
        if self.key == "bird":
            return self._sample_bird()
        if self.key == "gobgp":
            return self._sample_gobgp()
        if self.key == "openbgp":
            if self.wire is None:
                raise RuntimeError("OpenBGPD wire observer is not attached")
            return self.wire.snapshot()
        return {}

    def _sample_frr(self):
        script = _marker_script([
            ("v4", "vtysh -c 'show bgp ipv4 flowspec json'"),
            ("v6", "vtysh -c 'show bgp ipv6 flowspec json'"),
        ])
        parts = _segments(self.script(script))
        out = {r["id"]: {} for r in RULES}
        for rule in RULES:
            doc = _json(parts.get(rule["id"], "")) or {}
            routes = doc.get("routes", {}) if isinstance(doc, dict) else {}
            for key, paths in routes.items():
                if rule["prefix"] not in key:
                    continue
                for path in paths or []:
                    if not isinstance(path, dict):
                        continue
                    peer = path.get("peerId")
                    slot = next((s for s, ip in CONTROLLERS.items() if ip == peer), None)
                    if slot:
                        out[rule["id"]][slot] = {
                            "stale": bool(path.get("stale", False)),
                            "best": bool(path.get("bestpath") if not isinstance(path.get("bestpath"), dict)
                                          else path["bestpath"].get("overall")),
                            "valid": bool(path.get("valid", True)),
                        }
        return out

    def _sample_bird(self):
        commands = []
        for slot in CONTROLLERS:
            proto = "peer_rs1" if slot == "a" else "peer_rs2"
            for rule in RULES:
                table = "flowtab4" if rule["id"] == "v4" else "flowtab6"
                commands.append((f"{slot}-{rule['id']}",
                                 f"birdc -s /lab/bird.ctl show route protocol {proto} table {table} all"))
        parts = _segments(self.script(_marker_script(commands)))
        out = {r["id"]: {} for r in RULES}
        for rule in RULES:
            for slot in CONTROLLERS:
                text = parts.get(f"{slot}-{rule['id']}", "")
                lines = [line for line in text.splitlines()
                         if line.lstrip().startswith(("flow4 {", "flow6 {"))
                         and f"dst {rule['prefix']};" in line]
                if lines:
                    out[rule["id"]][slot] = {
                        "stale": any("stale" in line.lower() for line in lines),
                        "best": any(" * " in line or line.rstrip().endswith(" *") for line in lines),
                    }
        return out

    def _sample_gobgp(self):
        commands = []
        for rule in RULES:
            family = "ipv4-flowspec" if rule["id"] == "v4" else "ipv6-flowspec"
            commands.append((rule["id"], f"gobgp global rib -a {family} -j"))
        parts = _segments(self.script(_marker_script(commands)))
        out = {r["id"]: {} for r in RULES}
        for rule in RULES:
            doc = _json(parts.get(rule["id"], ""))
            if not isinstance(doc, dict):
                raise RuntimeError(f"gobgp global rib {rule['id']} returned {parts.get(rule['id'])!r:.200}")
            for key, paths in doc.items():
                if rule["prefix"] not in key:
                    continue
                if isinstance(paths, dict):
                    paths = [paths]
                for path in paths or []:
                    if not isinstance(path, dict) or path.get("withdrawal"):
                        continue
                    slot = _slot_of_peer(path.get("peer-address") or path.get("peer"))
                    if slot:
                        entry = out[rule["id"]].setdefault(slot, {"stale": False})
                        entry["stale"] = entry["stale"] or bool(path.get("stale", False))
        return out

    def describe(self):
        """Return compact vendor-native rest evidence for the report."""
        if self.key == "frr":
            script = _marker_script([
                ("v4", "vtysh -c 'show bgp ipv4 flowspec json'"),
                ("v6", "vtysh -c 'show bgp ipv6 flowspec json'"),
            ])
            parts = _segments(self.script(script))
            result = {}
            for rule in RULES:
                doc = _json(parts.get(rule["id"], "")) or {}
                routes = {}
                for key, paths in (doc.get("routes", {}) if isinstance(doc, dict) else {}).items():
                    if rule["prefix"] not in key:
                        continue
                    routes[key] = [
                        {"peerId": p.get("peerId"), "bestpath": p.get("bestpath"),
                         "valid": p.get("valid"), "stale": p.get("stale", False)}
                        for p in paths or []
                    ]
                result[rule["id"]] = routes
            return result
        if self.key == "bird":
            commands = [(rule["id"], f"birdc -s /lab/bird.ctl show route table "
                         f"{'flowtab4' if rule['id'] == 'v4' else 'flowtab6'} all")
                        for rule in RULES]
            parts = _segments(self.script(_marker_script(commands)))
            result = {}
            for rule in RULES:
                keep, in_rule = [], False
                for line in parts.get(rule["id"], "").splitlines():
                    if line.lstrip().startswith(("flow4 {", "flow6 {")):
                        in_rule = f"dst {rule['prefix']};" in line
                        if in_rule:
                            keep.append(line)
                    elif in_rule and "[peer_rs" in line:
                        keep.append(line)
                result[rule["id"]] = keep
            return result
        if self.key == "gobgp":
            commands = []
            for rule in RULES:
                family = "ipv4-flowspec" if rule["id"] == "v4" else "ipv6-flowspec"
                commands.append((rule["id"], f"gobgp global rib -a {family} -j"))
            parts = _segments(self.script(_marker_script(commands)))
            result = {}
            for rule in RULES:
                doc = _json(parts.get(rule["id"], "")) or {}
                rows = {}
                for key, paths in (doc.items() if isinstance(doc, dict) else []):
                    if rule["prefix"] not in key:
                        continue
                    rows[key] = [
                        {"peer": p.get("peer-address"), "best": p.get("best"),
                         "stale": p.get("stale", False)}
                        for p in (paths if isinstance(paths, list) else [paths])
                        if isinstance(p, dict)
                    ]
                result[rule["id"]] = rows
            return result
        script = _marker_script([
            (slot, f"bgpctl -s /lab/bgpd.sock show neighbor {ip}")
            for slot, ip in CONTROLLERS.items()
        ])
        parts = _segments(self.script(script))
        result = {}
        for slot, text in parts.items():
            lines = [line.strip() for line in text.splitlines()
                     if any(token in line for token in
                            ("BGP state", "Multiprotocol extensions", "Negotiated capabilities",
                             "Updates", "Prefixes"))]
            result[slot] = lines[:14]
        return result

    def native_evidence(self):
        if self.key != "openbgp":
            return None
        commands = []
        for slot, ip in CONTROLLERS.items():
            commands.append((f"neighbor_{slot}", f"bgpctl -s /lab/bgpd.sock show neighbor {ip}"))
        commands += [
            ("rib", "bgpctl -s /lab/bgpd.sock show rib"),
            ("flowspec_inet", "bgpctl -s /lab/bgpd.sock flowspec show inet"),
            ("flowspec_inet6", "bgpctl -s /lab/bgpd.sock flowspec show inet6"),
        ]
        parts = _segments(self.script(_marker_script(commands)))
        evidence = {"native_flow_rib_available": False, "commands": {}}
        for name, _ in commands:
            text = parts.get(name, "")
            evidence["commands"][name] = text[:1200]
        # Native FlowSpec RIB covers received rules only if a rule prefix is present
        # in show rib or flowspec show; otherwise record the raw output as unavailable.
        for rule in RULES:
            for name in ("rib", "flowspec_inet", "flowspec_inet6"):
                if rule["prefix"] in evidence["commands"].get(name, ""):
                    evidence["native_flow_rib_available"] = True
        return evidence

    def log(self):
        with self.lock:
            return self.node.exec("cat /log 2>/dev/null || true")
