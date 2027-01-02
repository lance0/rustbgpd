#!/usr/bin/env python3
"""Measure UDP delivery through two reflected exits. Run manually; see README.md."""

import argparse
import errno
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

FRR = os.getenv("FRR_IMAGE", "quay.io/frrouting/frr:10.7.1")
RUST = "rust:1.99.1-trixie"
RR = (1, 2)
A, B, CLIENT = 11, 12, 13
PEERS = (A, B, CLIENT)
LO = {n: f"10.239.0.{n}" for n in (*RR, *PEERS)}
SERVICE = ("100.64.0.1", 41110)
PREFIX = SERVICE[0] + "/32"
HOLD = 9
STAMP = struct.Struct("!Q")
RECEIPT = struct.Struct("!QQ")  # client send time, receipt time


def probe(node, service=SERVICE, directory="/work"):
    """Run inside FRR containers. Match received payloads to client send times."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if node != CLIENT:
            sock.bind(service)
        with open(f"{directory}/{node}.ticks", "xb", buffering=0) as log:
            if node != CLIENT:
                while True:
                    packet = sock.recv(64)
                    if len(packet) == STAMP.size:
                        log.write(packet + STAMP.pack(time.time_ns()))
            deadline = time.monotonic()
            while True:
                packet = STAMP.pack(time.time_ns())
                try:
                    sock.sendto(packet, service)
                except OSError as exc:
                    if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                        raise
                log.write(packet)
                deadline += 0.01
                time.sleep(max(0, deadline - time.monotonic()))


def ticks(out, node):
    """Send times for the client, (send, receipt) times for an exit."""
    data = (out / f"{node}.ticks").read_bytes()
    if node == CLIENT:
        return [t for (t,) in STAMP.iter_unpack(data)]
    return list(RECEIPT.iter_unpack(data))


def measure(out, start, end):
    sent = [t for t in ticks(out, CLIENT) if start <= t < end]
    if not sent or sent[0] - start > 100_000_000:
        raise RuntimeError("no probes at fault injection")
    received = {n: {t for t, at in ticks(out, n) if at < end} for n in (A, B)}
    missing = lost = 0
    scored = None
    for t, stop in zip(sent, sent[1:] + [end], strict=True):
        if not 0 < stop - t <= 100_000_000:
            raise RuntimeError("client probe clock jumped or paused")
        # Do not score the last 10 ms of sends: they may still be on the way.
        if t >= end - 10_000_000:
            break
        scored = t
        if t not in received[A] and t not in received[B]:
            missing += stop - t
            lost += 1
    last = next((LO[n] for n in (A, B) if scored in received[n]), None)
    return {"start_ns": start, "window_s": (end - start) / 1e9, "sent": len(sent),
            "lost": lost, "missing_s": round(missing / 1e9, 3), "last_exit": last,
            "censored": last is None}


def docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"docker {args}: {result.stdout[-500:]} {result.stderr[-500:]}")
    return result.stdout


def ospf(n):
    return f"""interface eth0
 ip ospf hello-interval 1
 ip ospf dead-interval 4
 ip ospf priority {99 if n == CLIENT else 0}
 ip ospf area 0.0.0.0
exit
interface lo
 ip ospf area 0.0.0.0
exit
router ospf
 ospf router-id {LO[n]}
 timers throttle spf 50 100 500
exit
"""


def bgp(n):
    lines = ["router bgp 65000", f" bgp router-id {LO[n]}", " no bgp default ipv4-unicast",
             " no bgp network import-check",
             " bgp graceful-restart-disable", f" timers bgp {HOLD // 3} {HOLD}"]
    for rr in RR:
        lines.extend([f" neighbor {LO[rr]} remote-as 65000",
                      f" neighbor {LO[rr]} update-source {LO[n]}",
                      f" neighbor {LO[rr]} timers connect 1"])
    lines.append(" address-family ipv4 unicast")
    for rr in RR:
        lines.append(f"  neighbor {LO[rr]} activate")
        if n != CLIENT:
            lines.extend([f"  neighbor {LO[rr]} route-map OUT out",
                          f"  neighbor {LO[rr]} route-map BLOCK in"])
    if n != CLIENT:
        lines.append(f"  network {PREFIX}")
    lines.extend([" exit-address-family", "exit"])
    if n != CLIENT:
        lines.extend(["route-map BLOCK deny 10", "exit", "route-map OUT permit 10",
                      f" set ip next-hop {LO[n]}", f" set local-preference {200 if n == A else 150}",
                      "exit"])
    return "\n".join(lines) + "\n"


def reflector(rr, add_path):
    config = f"""[global]
asn = 65000
ebgp_requires_policy = true
router_id = "{LO[rr]}"
listen_addresses = ["{LO[rr]}"]
listen_port = 179
cluster_id = "{LO[1]}"
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:9179"
[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"
"""
    for n in PEERS:
        config += f"""
[[neighbors]]
address = "{LO[n]}"
remote_asn = 65000
route_reflector_client = true
hold_time = {HOLD}
families = ["ipv4_unicast"]
graceful_restart = false
"""
        if n == CLIENT and add_path:
            config += "[neighbors.add_path]\nsend = true\nsend_max = 2\n"
    return config


class Lab:
    def __init__(self, out, add_path):
        self.out = out
        self.add_path = add_path
        self.net = "xg-" + os.urandom(5).hex()
        self.nodes = {n: f"{self.net}-n{n}" for n in LO}
        self.rrs = {n: f"{self.net}-rr{n}" for n in RR}

    def shell(self, n, command):
        return docker("exec", self.nodes[n], "sh", "-ec", command)

    def vty(self, n, *commands):
        return docker("exec", self.nodes[n], "vtysh", *[x for c in commands for x in ("-c", c)])

    def start(self, stack, bin_dir):
        self.out.mkdir()
        print(f"network={self.net} output={self.out}", flush=True)
        docker("network", "create", "--internal", "--subnet", "198.18.241.0/24",
               "--gateway", "198.18.241.254", self.net)
        stack.callback(docker, "network", "rm", self.net)
        for n, name in self.nodes.items():
            (self.out / f"ospf{n}.conf").write_text(ospf(n))
            docker("run", "-d", "--name", name, "--network", self.net, "--ip", f"198.18.241.{n}",
                   "--cap-add", "NET_ADMIN", "--cap-add", "SYS_ADMIN", "-v", f"{self.out}:/work",
                   "-v", f"{Path(__file__).resolve()}:/lab.py:ro", FRR, "sleep", "infinity")
            stack.callback(docker, "rm", "-fv", name)
            commands = ["mkdir -p /run/frr", "chown frr:frr /run/frr", f"ip addr add {LO[n]}/32 dev lo"]
            if n in RR:
                # Keep BGP transport alive without supplying next-hop resolution in main.
                commands.append("ip rule add pref 80 ipproto tcp lookup 80")
                commands.extend(f"ip route add table 80 {LO[k]}/32 via 198.18.241.{k} dev eth0 "
                                f"src {LO[n]}" for k in PEERS)
            else:
                (self.out / f"bgp{n}.conf").write_text(bgp(n))
                if n != CLIENT:
                    commands.extend(["ip link add svc type dummy", "ip link set svc up",
                                     f"ip addr add {PREFIX} dev svc"])
            commands.extend(["/usr/lib/frr/zebra -d -f /dev/null",
                             f"/usr/lib/frr/ospfd -d -f /work/ospf{n}.conf"])
            self.shell(n, "; ".join(commands))
        for rr, name in self.rrs.items():
            config = f"rr{rr}.toml"
            (self.out / config).write_text(reflector(rr, self.add_path))
            docker("run", "-d", "--init", "--name", name, "--network", f"container:{self.nodes[rr]}",
                   "-v", f"{self.out}:/work", "-v", f"{bin_dir}:/binrr:ro", "-e", "TOKIO_WORKER_THREADS=2",
                   "-e", "RUSTBGPD_ADDR=unix:///var/lib/rustbgpd/grpc.sock", RUST, "sh", "-ec",
                   f"install -d -m700 /var/lib/rustbgpd; exec /binrr/rustbgpd /work/{config} "
                   f">/work/rr{rr}.log 2>&1")
            stack.callback(docker, "rm", "-fv", name)
        for n in PEERS:
            docker("exec", "-d", self.nodes[n], "sh", "-ec",
                   f"exec python3 -B /lab.py probe {n} >/work/probe{n}.log 2>&1")
        for n in PEERS:
            self.shell(n, f"timeout 5 sh -c 'until test -e /work/{n}.ticks; do sleep 0.1; done'"
                          f" || {{ cat /work/probe{n}.log; exit 1; }}")
        for name in self.rrs.values():
            docker("exec", name, "/binrr/rbgp", "health")
        for n in (B, CLIENT):
            self.start_bgp(n)
        # Prove the alternate actually forwards before allowing A to win.
        self.wait_ready(B)
        self.start_bgp(A)

    def start_bgp(self, n):
        self.shell(n, f"/usr/lib/frr/bgpd -d -f /work/bgp{n}.conf --limit-fds 1024")

    def sessions(self, peers):
        flaps = {}
        for rr, name in self.rrs.items():
            rows = json.loads(docker("exec", name, "/binrr/rbgp", "--json", "neighbor"))
            for peer in rows:
                if peer["address"] in peers and peer["state"] == "Established":
                    flaps[rr, peer["address"]] = peer["flap_count"]
        if len(flaps) != len(RR) * len(peers):
            raise RuntimeError(f"expected {peers} established on both reflectors, got {flaps}")
        return flaps

    def wait_ready(self, best):
        want = (A, B) if self.add_path and best == A else (best,)
        expected = {(LO[n], LO[rr]) for n in want for rr in RR}
        deadline = time.monotonic() + 60
        routes = "no sustained delivery"
        while time.monotonic() < deadline:
            time.sleep(0.2)
            if not (self.out / f"{best}.ticks").exists():
                continue
            latest = ticks(self.out, best)[-30:]
            if len(latest) < 30 or latest[0][0] <= time.time_ns() - 400_000_000:
                continue
            routes = self.vty(CLIENT, f"show bgp ipv4 unicast {PREFIX}")
            paths = set(re.findall(r"^ +(\S+) .*?from (\S+) ", routes, re.MULTILINE))
            if paths == expected and all("proto ospf" in self.shell(n, f"ip route show {LO[best]}/32")
                                         for n in (*RR, CLIENT)):
                return
        raise TimeoutError(f"expected {expected} and delivery via {LO[best]}, got {routes}")

    def trial(self, event):
        self.wait_ready(A)
        peers = {LO[n] for n in PEERS}
        before = self.sessions(peers)
        crash = event == "crash"
        window = HOLD + 3 if crash else 8
        start = time.time_ns()
        if crash:
            self.shell(A, "tc qdisc add dev eth0 clsact; tc filter add dev eth0 egress matchall "
                          "action drop; tc filter add dev eth0 ingress matchall action drop")
        else:
            self.vty(A, "conf t", "interface lo", "no ip ospf area 0.0.0.0")
        if self.sessions(peers) != before:
            raise RuntimeError("fault reset a BGP session at injection")
        end = start + window * 10**9
        time.sleep(max(0, (end - time.time_ns()) / 1e9))
        for n in (*RR, CLIENT):
            if self.shell(n, f"ip route show {LO[A]}/32").strip():
                raise RuntimeError(f"node {n} still has a route to A")
        if crash:
            peers.remove(LO[A])
        after = self.sessions(peers)
        if any(before[k] != v for k, v in after.items()):
            raise RuntimeError(f"unrelated session flap: {before} -> {after}")
        routes = self.vty(CLIENT, "show bgp ipv4 unicast")
        (self.out / f"{event}.rib").write_text(routes)
        result = measure(self.out, start, end)
        print(f"Add-Path {'on' if self.add_path else 'off'} {event}: {result['missing_s']:.3f} s "
              f"without delivery; last exit: {result['last_exit'] or 'none (censored)'}", flush=True)
        if not crash:
            self.vty(A, "conf t", "interface lo", "ip ospf area 0.0.0.0")
        return {"add_path": self.add_path, "event": event, **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[3]
    parser.add_argument("--bin-dir", type=Path, default=root / "target/debug")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    for name in ("rustbgpd", "rbgp"):
        if not os.access(args.bin_dir / name, os.X_OK):
            parser.error(f"missing executable {args.bin_dir / name}")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        parser.error(f"output directory must be empty: {out}")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    results = []
    for add_path in (False, True):
        with ExitStack() as stack:
            lab = Lab(out / ("on" if add_path else "off"), add_path)
            lab.start(stack, args.bin_dir.resolve())
            for event in ("loopback", "crash"):
                results.append(lab.trial(event))
                (out / "report.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    if sys.argv[1:2] == ["probe"]:
        probe(int(sys.argv[2]))
    else:
        main()
