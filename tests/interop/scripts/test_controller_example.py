#!/usr/bin/env python3
"""Prove examples/python-client/controller.py against a daemon and FRR 10.7.1.

The lab creates an isolated Docker network with a daemon built from this tree
and one FRR 10.7.1 neighbor. A fault-injecting gRPC proxy and controllers run
on loopback against the daemon's published listener. The cases are listed in
CASES and share one lab; each asserts the neighbor's table and the owned state.
Requires the example requirements (grpcio, grpcio-status, grpcio-tools) and a
built rustbgpd binary.
"""

import argparse
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

import grpc

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "daemon-comparison"))
from compare import IMAGES, docker  # noqa: E402

EXAMPLE = ROOT / "examples/python-client"
TOKEN = ROOT / "tests/fixtures/grpc-test-only-operator.token"
FRR_IMAGE = IMAGES["frr"][0]

PROXY_PATH = HERE / "controller_example_proxy.py"


def run_command(command, *, check=True, timeout=120):
    result = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command)}\n"
                           f"{result.stdout}\n{result.stderr}")
    return result


def make_route(prefix, daemon_ip, **attrs):
    return {"prefix": prefix, "next_hop": daemon_ip, **attrs}


def desired_prefixes(routes):
    return {r["prefix"] for r in routes}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Lab:
    def __init__(self, args):
        self.args = args
        self.work = Path(tempfile.mkdtemp(prefix="controller-example-"))
        self.desired_dir, self.config_dir, self.logs_dir = (
            self.work / "desired", self.work / "config", self.work / "logs")
        for path in (self.desired_dir, self.config_dir, self.logs_dir):
            path.mkdir()
        (self.desired_dir / "empty.json").write_text("[]\n", encoding="utf-8")
        self.prefix = f"ctrl-ex-{os.getpid()}-{random.randint(1000, 9999)}"
        self.processes, self.names, self.proxy_process = {}, [], None
        self.network, self.cleanup_done = None, False

    def __enter__(self):
        try:
            self.setup()
        except BaseException:  # Python calls __exit__ only after __enter__ returns
            self.cleanup(show_logs=True)
            raise
        return self

    def __exit__(self, exc_type, _exc, _tb):
        self.cleanup(show_logs=exc_type is not None)

    def setup(self):
        binary = Path(self.args.binary).resolve()
        if not binary.is_file():
            raise RuntimeError(f"rustbgpd binary not found: {binary}")
        run_command([sys.executable, "-m", "grpc_tools.protoc", "-I", str(ROOT / "proto"),
                     f"--python_out={self.work}", f"--grpc_python_out={self.work}",
                     str(ROOT / "proto/rustbgpd.proto")])
        for name in ("controller.py", "explain.py"):
            shutil.copy2(EXAMPLE / name, self.work / name)
        for _ in range(10):
            lane = random.randint(1, 250)
            subnet = f"10.213.{lane}.0/24"
            network = f"{self.prefix}-net"
            try:
                docker("network", "create", "--subnet", subnet, "--gateway",
                       subnet.rsplit(".", 1)[0] + ".254", network)
            except subprocess.CalledProcessError:
                continue
            self.network, self.lane = network, lane
            break
        if self.network is None:
            raise RuntimeError("could not create an isolated Docker network")
        base = f"10.213.{self.lane}."
        self.daemon_ip, self.frr_ip = base + "1", base + "2"
        self.daemon_port, self.proxy_port, self.control_port = (
            free_port(), free_port(), free_port())
        token = TOKEN.read_text(encoding="utf-8").strip()
        (self.config_dir / "token").write_text(token + "\n", encoding="utf-8")
        (self.config_dir / "config.toml").write_text(f'''[global]
asn = 65001
router_id = "{self.daemon_ip}"
listen_port = 179
gr_eor_replay_owners = ["controller-a"]
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
token_file = "/etc/rustbgpd/token"
principal = "rustbgpd://operator/test-only"
[security.grpc]
enforcement = "tier"
[security.grpc.roles]
"rustbgpd://operator/test-only" = "operator"
[policy.definitions.allow-all]
default_action = "permit"
[[neighbors]]
address = "{self.frr_ip}"
remote_asn = 65002
hold_time = 90
graceful_restart = true
gr_restart_time = 120
gr_eor_grace_time = 40
families = ["ipv4_unicast"]
export_policy_chain = ["allow-all"]
import_policy_chain = ["allow-all"]
''', encoding="utf-8")
        (self.config_dir / "frr.conf").write_text(f'''frr version 10.7.1
frr defaults traditional
hostname controller-example-frr
log stdout informational
bgp graceful-restart
bgp graceful-restart restart-time 1
router bgp 65002
 bgp router-id {self.frr_ip}
 no bgp ebgp-requires-policy
 no bgp graceful-restart notification
 bgp graceful-restart stalepath-time 360
 neighbor {self.daemon_ip} remote-as 65001
 neighbor {self.daemon_ip} timers 10 30
!
''', encoding="utf-8")
        self.frr, self.daemon = self.prefix + "-frr", self.prefix + "-daemon"
        self.names = [self.frr, self.daemon]
        docker("run", "-d", "--name", self.frr, "--network", self.network,
               "--ip", self.frr_ip, "--cap-add", "NET_ADMIN", "--cap-add", "SYS_ADMIN",
               "-v", f"{self.config_dir / 'frr.conf'}:/etc/frr/frr.conf:ro",
               "-v", f"{ROOT / 'tests/interop/configs/frr-daemons'}:/etc/frr/daemons:ro",
               FRR_IMAGE)
        docker("run", "-d", "--name", self.daemon, "--network", self.network,
               "--ip", self.daemon_ip, "-p", f"127.0.0.1:{self.daemon_port}:50051",
               "--entrypoint", "/usr/local/bin/rustbgpd",
               "-v", f"{binary}:/usr/local/bin/rustbgpd:ro",
               "-v", f"{self.config_dir}:/etc/rustbgpd:ro",
               "python:3-slim", "/etc/rustbgpd/config.toml")
        self.frr_started = time.monotonic()
        self.channel = grpc.insecure_channel(f"127.0.0.1:{self.daemon_port}")
        self.proxy_channel = grpc.insecure_channel(f"127.0.0.1:{self.proxy_port}")
        self.meta = (("authorization", f"Bearer {token}"),)
        self.wait("daemon health", self.daemon_healthy, 30)
        self.wait("FRR session established", self.frr_established, 60)
        self.start_proxy()

    def cleanup(self, show_logs=False):
        if self.cleanup_done:
            return
        self.cleanup_done = True
        if show_logs:
            for name in self.names:
                result = run_command(["docker", "logs", name], check=False)
                print(f"--- {name} ---\n{result.stdout}{result.stderr}", file=sys.stderr)
            for name, (_, log_path) in self.processes.items():
                if log_path.exists():
                    print(f"--- controller {name} ---\n"
                          f"{log_path.read_text(errors='replace')}", file=sys.stderr)
        self.stop_proxy()
        for name in list(self.processes):
            self.stop_controller(name)
        for name in self.names:
            docker("rm", "-f", name, check=False)
        if self.network:
            docker("network", "rm", self.network, check=False)
        shutil.rmtree(self.work, ignore_errors=True)

    def stubs(self):
        if str(self.work) not in sys.path:
            sys.path.insert(0, str(self.work))
        import rustbgpd_pb2
        import rustbgpd_pb2_grpc
        return rustbgpd_pb2, rustbgpd_pb2_grpc

    def call(self, method, request, timeout=10):
        return method(request, metadata=self.meta, timeout=timeout)

    def daemon_healthy(self):
        pb2, pb2_grpc = self.stubs()
        try:
            return self.call(pb2_grpc.ControlServiceStub(self.channel).GetHealth,
                             pb2.HealthRequest()).healthy
        except grpc.RpcError:
            return False

    def start_proxy(self):
        self.stop_proxy()
        log = (self.logs_dir / "proxy.log").open("w", encoding="utf-8")
        self.proxy_process = subprocess.Popen([
            sys.executable, str(PROXY_PATH),
            "--upstream", f"127.0.0.1:{self.daemon_port}",
            "--listen", f"127.0.0.1:{self.proxy_port}",
            "--control", f"127.0.0.1:{self.control_port}"], cwd=self.work, stdout=log,
            stderr=subprocess.STDOUT, env={**os.environ, "PYTHONPATH": str(self.work)})
        self.wait("proxy health", self.proxy_healthy, 30)
        self.wait("proxy forwarding", self.proxy_ready, 30)

    def stop_proxy(self):
        if self.proxy_process is None:
            return
        self.proxy_process.terminate()
        try:
            self.proxy_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proxy_process.kill()
            self.proxy_process.wait(timeout=5)
        self.proxy_process = None

    def proxy_healthy(self):
        try:
            url = f"http://127.0.0.1:{self.control_port}/health"
            with urllib.request.urlopen(url, timeout=2) as response:
                return json.load(response).get("ok") is True
        except Exception:
            return False

    def proxy_ready(self):
        try:
            pb2, pb2_grpc = self.stubs()
            stub = pb2_grpc.InjectionServiceStub(self.proxy_channel)
            return stub.ListLeasedKeys(pb2.ListLeasedKeysRequest(owner="probe"),
                                       metadata=self.meta, timeout=5) is not None
        except grpc.RpcError:
            return False

    def frr_established(self):
        try:
            data = self.frr_json(f"show bgp neighbors {self.daemon_ip} json")
            return data.get(self.daemon_ip, {}).get("bgpState") == "Established"
        except Exception:
            return False

    def frr_json(self, command):
        out = docker("exec", self.frr, "vtysh", "-c", command)
        return json.loads(out[out.index("{"):])

    def frr_prefixes(self):
        data = self.frr_json("show bgp ipv4 unicast json")
        return {prefix for prefix, paths in (data.get("routes") or {}).items()
                if any(p.get("valid") and p.get("bestpath") for p in paths)}

    def proxy_control(self, path, payload):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.control_port}{path}", data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.load(response)

    def proxy_fault(self, method, action, count=1):
        return self.proxy_control("/fault", {"method": method, "action": action, "count": count})

    def proxy_clear(self):
        return self.proxy_control("/clear", {})

    def proxy_stats(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.control_port}/stats",
                                    timeout=5) as response:
            return json.load(response)

    def local_routes(self, owner=None):
        pb2, pb2_grpc = self.stubs()
        stub = pb2_grpc.RibServiceStub(self.channel)
        routes, token = {}, ""
        while True:
            response = self.call(stub.ListReceivedRoutes, pb2.ListRoutesRequest(
                neighbor_address="0.0.0.0", page_size=1000, page_token=token))
            for route in response.routes:
                if owner is None or route.injection_owner == owner:
                    routes[(route.prefix, route.prefix_length, route.path_id)] = route
            token = response.next_page_token
            if not token:
                return routes

    def wait(self, label, predicate, timeout=40, interval=0.25):
        deadline, last = time.monotonic() + timeout, None
        while True:
            try:
                value = predicate()
                if value:
                    return value
                last = f"returned {value!r}"
            except Exception as error:
                last = f"{type(error).__name__}: {error}"
            if time.monotonic() >= deadline:
                raise AssertionError(f"{label} did not converge within {timeout}s: {last}")
            time.sleep(interval)

    def write_desired(self, name, routes):
        path = self.desired_dir / name
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(routes, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)

    def controller_args(self, owner, desired, target=None, lease=180, interval=2, rate=50,
                        withdraw=False, allow_empty=False, refused_retry=300, extra=()):
        args = ["--target", target or f"127.0.0.1:{self.proxy_port}",
                "--token-file", str(self.config_dir / "token"), "--owner", owner,
                "--desired", str(self.desired_dir / desired), "--lease-seconds", str(lease),
                "--interval", str(interval), "--mutations-per-second", str(rate),
                "--refused-retry-seconds", str(refused_retry)]
        if withdraw:
            args.append("--withdraw-on-exit")
        if allow_empty:
            args.append("--allow-empty")
        return [*args, *extra]

    def start_controller(self, name, _ip, owner, desired, **kwargs):
        self.stop_controller(name)
        log_path = self.logs_dir / f"{name}.log"
        log = log_path.open("w", encoding="utf-8")
        command = [sys.executable, str(self.work / "controller.py"),
                   *self.controller_args(owner, desired, **kwargs)]
        process = subprocess.Popen(command, cwd=self.work, stdout=log,
                                   stderr=subprocess.STDOUT,
                                   env={**os.environ, "PYTHONPATH": str(self.work)})
        self.processes[name] = (process, log_path)

    def stop_controller(self, name, sig=signal.SIGKILL):
        entry = self.processes.get(name)
        if entry is None:
            return None
        process, _ = entry
        if process.poll() is None:
            process.send_signal(sig)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        return process.returncode

    def run_controller_once(self, owner, desired, extra=(), **kwargs):
        extra = tuple(extra)
        if "--dry-run" not in extra and "--once" not in extra:
            extra = (*extra, "--once")
        command = [sys.executable, str(self.work / "controller.py"),
                   *self.controller_args(owner, desired, extra=extra, **kwargs)]
        return subprocess.run(command, cwd=self.work, capture_output=True, text=True,
                              timeout=60, env={**os.environ, "PYTHONPATH": str(self.work)})

    def docker_logs(self, name):
        result = run_command(["docker", "logs", name], check=False)
        return result.stdout + result.stderr

    def controller_log(self, name):
        entry = self.processes.get(name)
        if entry is not None:
            return entry[1].read_text(encoding="utf-8", errors="replace")
        path = self.logs_dir / f"{name}.log"
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    def wait_log(self, name, text, timeout=40, minimum=1):
        self.wait(f"{name} log {text!r}",
                  lambda: self.controller_log(name).count(text) >= minimum, timeout)

    def assert_frr_equals(self, expected, label):
        def check():
            actual = self.frr_prefixes()
            if actual != set(expected):
                raise AssertionError(f"FRR table {sorted(actual)} != {sorted(expected)}")
            return True
        self.wait(label, check, 40)

    def poll_present(self, required, seconds, label, interval=0.5):
        required, deadline = set(required), time.monotonic() + seconds
        while True:
            missing = required - self.frr_prefixes()
            if missing:
                raise AssertionError(f"{label}: FRR lost required prefixes {sorted(missing)}")
            if time.monotonic() >= deadline:
                return
            time.sleep(interval)

    def lease_expired(self, owner):
        return any("injection lease expired" in line and owner in line
                   for line in self.docker_logs(self.daemon).splitlines())

    def daemon_prepare_restart(self):
        pb2, pb2_grpc = self.stubs()
        response = self.call(pb2_grpc.ControlServiceStub(self.channel).PrepareRestart,
                             pb2.PrepareRestartRequest())
        assert response.neighbors and response.neighbors[0].without_notification, response
        return response

    def hand_delete(self, prefix, owner):
        pb2, pb2_grpc = self.stubs()
        address, length = prefix.split("/")
        self.call(pb2_grpc.InjectionServiceStub(self.channel).DeletePath,
                  pb2.DeletePathRequest(prefix=address, prefix_length=int(length),
                                        allow_missing=True, owner=owner))

    def wait_process_exit(self, name, timeout=15):
        entry = self.processes.get(name)
        if entry is None:
            raise AssertionError(f"no controller process named {name}")
        try:
            return entry[0].wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise AssertionError(f"controller {name} did not exit") from error

    def container_running(self, name):
        return docker("inspect", "-f", "{{.State.Running}}", name, check=False) == "true"



def case_first_sync(lab):
    ip = lab.daemon_ip
    lab.a1 = make_route("198.51.100.11/32", ip)
    lab.a2 = make_route("198.51.100.12/32", ip, med=10)
    lab.a3 = make_route("198.51.100.13/32", ip)
    lab.desired_a = [lab.a1, lab.a2, lab.a3]
    lab.write_desired("a.json", lab.desired_a)
    dry = lab.run_controller_once("controller-a", "a.json", extra=("--dry-run",))
    assert dry.returncode == 0, dry.stderr
    assert "plan: 3 add/replace, 0 delete, 0 unchanged" in dry.stdout, dry.stdout
    assert lab.local_routes("controller-a") == {} and lab.frr_prefixes() == set()
    lab.start_controller("ctrl-a", "local", "controller-a", "a.json", withdraw=True)
    lab.assert_frr_equals(desired_prefixes(lab.desired_a), "first sync FRR table")
    lab.wait("first sync local routes", lambda: len(lab.local_routes("controller-a")) == 3)
    logs = lab.controller_log("ctrl-a")
    assert logs.index("event watch open") < logs.index("reconciled"), logs


def case_add_change_delete(lab):
    ip = lab.daemon_ip
    lab.a4 = make_route("198.51.100.14/32", ip)
    changed = make_route("198.51.100.12/32", ip, med=20)
    lab.desired_a = [lab.a1, changed, lab.a4]
    lab.write_desired("a.json", lab.desired_a)
    lab.assert_frr_equals(desired_prefixes(lab.desired_a), "add/change/delete FRR table")
    lab.poll_present([lab.a1["prefix"], lab.a2["prefix"]], 1.0, "add/change/delete stability")
    route = lab.local_routes("controller-a")[("198.51.100.12", 32, 0)]
    assert route.HasField("med_attr") and route.med_attr == 20, route
    local = lab.local_routes("controller-a")
    assert ("198.51.100.13", 32, 0) not in local and ("198.51.100.14", 32, 0) in local
    table = lab.frr_json("show bgp ipv4 unicast json")
    paths = table.get("routes", {}).get(lab.a2["prefix"], [])
    if paths and "metric" in paths[0]:
        assert paths[0]["metric"] == 20, paths[0]


def case_hand_delete(lab):
    lab.start_controller("ctrl-a", "local", "controller-a", "a.json", interval=30,
                         withdraw=True)
    lab.wait_log("ctrl-a", "event watch open")
    lab.wait_log("ctrl-a", "reconciled")
    before = lab.controller_log("ctrl-a")
    lab.hand_delete(lab.a4["prefix"], "controller-a")
    lab.wait("hand delete visible",
             lambda: "198.51.100.14" not in {k[0] for k in lab.local_routes("controller-a")}, 5)
    lab.wait("hand-deleted route restored",
             lambda: lab.frr_prefixes() == desired_prefixes(lab.desired_a), 8)
    after = lab.controller_log("ctrl-a")
    assert "ROUTE_WITHDRAWN" in after[len(before):], after
    assert after.count("reconciled") > before.count("reconciled"), after
    lab.poll_present([lab.a1["prefix"], lab.a2["prefix"]], 1.0, "hand delete other routes")
    lab.start_controller("ctrl-a", "local", "controller-a", "a.json", interval=2,
                         withdraw=True)
    lab.wait_log("ctrl-a", "event watch open")
    lab.wait_log("ctrl-a", "reconciled")


def case_lost_answers(lab):
    lab.a5 = make_route("198.51.100.15/32", lab.daemon_ip)
    lab.desired_a = [lab.a1, lab.a4, lab.a5]
    lab.proxy_clear()
    lab.proxy_fault("AddLeasedPath", "lost_after", 1)
    lab.proxy_fault("DeletePath", "lost_after", 1)
    lab.write_desired("a.json", lab.desired_a)
    lab.assert_frr_equals(desired_prefixes(lab.desired_a), "lost-answer final table")
    lab.wait_log("ctrl-a", f"add {lab.a5['prefix']}: lost answer", 15)
    lab.wait_log("ctrl-a", f"delete {lab.a2['prefix']}: lost answer", 15)
    lab.wait_log("ctrl-a", "read back applied", 15, minimum=2)
    stats = lab.proxy_stats()["stats"]
    assert stats.get("AddLeasedPath", 0) >= 1 and stats.get("DeletePath", 0) >= 1, stats


def case_unavailable(lab):
    lab.a6 = make_route("198.51.100.16/32", lab.daemon_ip)
    lab.desired_a = [lab.a1, lab.a5, lab.a6]
    lab.proxy_clear()
    lab.proxy_fault("AddLeasedPath", "unavailable", 1)
    lab.proxy_fault("DeletePath", "unavailable", 1)
    lab.write_desired("a.json", lab.desired_a)
    lab.assert_frr_equals(desired_prefixes(lab.desired_a), "UNAVAILABLE retry final table")
    lab.wait_log("ctrl-a", "retry after UNAVAILABLE", 15)
    stats = lab.proxy_stats()["stats"]
    assert stats.get("AddLeasedPath", 0) >= 2 and stats.get("DeletePath", 0) >= 2, stats
    assert lab.processes["ctrl-a"][0].poll() is None


def case_proxy_transparent(lab):
    pb2, pb2_grpc = lab.stubs()
    stub = pb2_grpc.InjectionServiceStub(lab.proxy_channel)
    try:
        lab.call(stub.RenewLease, pb2.RenewLeaseRequest(
            owner="nobody", generation=pb2.LeaseGeneration(incarnation=1, sequence=1),
            lease_seconds=5))
    except grpc.RpcError as error:
        details = dict(error.trailing_metadata()).get("grpc-status-details-bin", b"")
        assert b"GENERATION_NOT_LIVE" in details, details
    else:
        raise AssertionError("renewal of an unknown lease succeeded")
    # More quiet watches than the proxy has workers, each left by its client.
    events = pb2_grpc.EventServiceStub(lab.proxy_channel)
    for _ in range(40):
        watch = events.WatchEvents(pb2.WatchEventsRequest(
            categories=[pb2.EVENT_CATEGORY_POLICY]), metadata=lab.meta, timeout=5)
        watch.initial_metadata()
        watch.cancel()
    lab.wait("proxy still forwards after abandoned watches", lab.proxy_ready, 10)


def case_event_gap(lab):
    lab.proxy_fault("WatchEvents", "lag", 1)
    lab.start_controller("ctrl-a", "local", "controller-a", "a.json", interval=2,
                         withdraw=True)
    lab.wait_log("ctrl-a", "event gap: reopening watch and reconciling", 15)
    lab.wait_log("ctrl-a", "event watch open", 15, minimum=2)
    lab.assert_frr_equals(desired_prefixes(lab.desired_a), "event gap final table")


def case_second_controller(lab):
    ip = lab.daemon_ip
    lab.b1 = make_route("203.0.113.21/32", ip)
    lab.b2 = make_route("203.0.113.22/32", ip)
    lab.desired_b = [lab.b1, lab.b2]
    lab.write_desired("b.json", lab.desired_b)
    lab.start_controller("ctrl-b", "local", "controller-b", "b.json", withdraw=True)
    lab.union = desired_prefixes(lab.desired_a) | desired_prefixes(lab.desired_b)
    lab.assert_frr_equals(lab.union, "second controller union")
    lab.wait_log("ctrl-b", "reconciled")
    lab.desired_a = [*lab.desired_a, make_route("198.51.100.17/32", ip)]
    lab.write_desired("a.json", lab.desired_a)
    lab.poll_present(desired_prefixes(lab.desired_b), 2.0, "second controller routes stay")
    lab.union = desired_prefixes(lab.desired_a) | desired_prefixes(lab.desired_b)
    lab.assert_frr_equals(lab.union, "second controller after A change")
    lab.write_desired("c.json", [lab.b1])
    once = lab.run_controller_once(
        "controller-c", "c.json", extra=("--once",),
        target=f"127.0.0.1:{lab.daemon_port}")
    assert once.returncode == 1, (once.stdout, once.stderr)
    assert f"add {lab.b1['prefix']} refused:" in once.stderr, once.stderr
    assert "OWNER_MISMATCH" in once.stderr and "refused=1" in once.stdout, (
        once.stdout, once.stderr)
    lab.assert_frr_equals(lab.union, "ownership refusal leaves routes")


def case_mid_sync(lab):
    ip = lab.daemon_ip
    mid = [make_route(f"198.18.{i}.1/32", ip) for i in range(20)]
    lab.write_desired("mid.json", mid)
    lab.start_controller("ctrl-mid", "local", "controller-mid", "mid.json", interval=30,
                         rate=4, withdraw=True)
    lab.poll_present(lab.union, 3.0, "mid-sync existing routes stay")
    lab.wait("partial mid sync",
             lambda: 0 < len(lab.local_routes("controller-mid")) < 20, 20, 0.1)
    partial = set(lab.local_routes("controller-mid"))
    assert lab.stop_controller("ctrl-mid", signal.SIGKILL) != 0
    time.sleep(1.0)
    still = lab.local_routes("controller-mid")
    assert set(still) == partial and 0 < len(still) < 20, (len(still), len(partial))
    lab.start_controller("ctrl-mid", "local", "controller-mid", "mid.json", interval=2,
                         rate=50, withdraw=True)
    lab.wait("full mid sync after restart",
             lambda: len(lab.local_routes("controller-mid")) == 20)
    lab.assert_frr_equals(lab.union | desired_prefixes(mid), "mid-sync final table")
    lab.poll_present(lab.union, 1.0, "mid-sync restart existing routes stay")
    assert lab.stop_controller("ctrl-mid", signal.SIGTERM) == 0
    lab.wait_log("ctrl-mid", "clean shutdown: withdrew 20 owned route(s)")
    lab.assert_frr_equals(lab.union, "clean shutdown leaves other controllers")


def case_daemon_restart(lab):
    if (remaining := 126.0 - (time.monotonic() - lab.frr_started)) > 0:
        print(f"waiting {remaining:.0f}s for FRR's startup GR timer", flush=True)
        time.sleep(remaining)
    lab.wait_log("ctrl-b", "reconciled")
    lab.assert_frr_equals(lab.union, "pre-restart convergence")
    os.kill(lab.processes["ctrl-a"][0].pid, signal.SIGSTOP)
    lab.daemon_prepare_restart()
    docker("kill", "--signal", "TERM", lab.daemon)
    lab.wait("daemon stopped", lambda: not lab.container_running(lab.daemon), 15)
    lab.poll_present(lab.union, 2.0, "FRR keeps stale routes while daemon is down")
    docker("start", lab.daemon)
    lab.wait("daemon healthy after restart", lab.daemon_healthy, 30)
    lab.wait("FRR session re-established", lab.frr_established, 60)
    lab.wait("grace hold logged",
             lambda: "planned restart: holding End-of-RIB" in lab.docker_logs(lab.daemon), 15)
    time.sleep(3.0)
    assert "198.51.100.11" not in {
        k[0] for k in lab.local_routes("controller-a")}, "paused controller should not replay"
    lab.poll_present(desired_prefixes(lab.desired_a), 3.0, "held End-of-RIB keeps stale routes")
    os.kill(lab.processes["ctrl-a"][0].pid, signal.SIGCONT)
    lab.wait_log("ctrl-a", "REPLAY_COMPLETE_OUTCOME_RELEASED", 30)
    lab.wait("daemon released End-of-RIB",
             lambda: "every listed controller signalled replay complete" in
             lab.docker_logs(lab.daemon), 15)
    lab.assert_frr_equals(lab.union, "post-restart final table")
    lab.poll_present(lab.union, 2.0, "post-restart stability")
    lab.wait("controller A replay local routes",
             lambda: len(lab.local_routes("controller-a")) == len(lab.desired_a))


def case_connection_cut(lab):
    before = lab.controller_log("ctrl-a")
    lab.stop_proxy()
    try:
        lab.poll_present(lab.union, 60.0, "connection cut keeps routes", interval=2.0)
        assert lab.processes["ctrl-a"][0].poll() is None, "controller exited during cut"
    finally:
        lab.start_proxy()
    lab.wait("controller A watch reopened after cut",
             lambda: lab.controller_log("ctrl-a").count("event watch open") >
             before.count("event watch open"), 30)
    lab.wait("controller A still owns its routes after cut",
             lambda: len(lab.local_routes("controller-a")) == len(lab.desired_a), 30)
    lab.desired_a = [*lab.desired_a, make_route("198.51.100.18/32", lab.daemon_ip)]
    lab.write_desired("a.json", lab.desired_a)
    lab.union = desired_prefixes(lab.desired_a) | desired_prefixes(lab.desired_b)
    lab.assert_frr_equals(lab.union, "post-cut update final table")


def case_damaged_file(lab):
    owner, ip = "controller-damaged", lab.daemon_ip
    path = lab.desired_dir / "damaged.json"
    path.write_text('[{"prefix": "198.51.101.', encoding="utf-8")
    lab.start_controller("ctrl-damaged-bad", "local", owner, "damaged.json", lease=5,
                         interval=1, withdraw=True)
    assert lab.wait_process_exit("ctrl-damaged-bad", 15) != 0
    bad_log = lab.controller_log("ctrl-damaged-bad")
    assert "desired file unusable" in bad_log, bad_log
    d1, d2, d3 = (make_route(f"198.51.101.{i}/32", ip) for i in range(1, 4))
    lab.write_desired("damaged.json", [d1, d2])
    lab.start_controller("ctrl-damaged", "local", owner, "damaged.json", lease=5,
                         interval=1, withdraw=True)
    base = lab.union | {d1["prefix"], d2["prefix"]}
    lab.assert_frr_equals(base, "damaged initial table")
    lab.wait("damaged initial local routes", lambda: len(lab.local_routes(owner)) == 2)
    path.write_text('[{"prefix": "198.51.101.', encoding="utf-8")
    lab.wait_log("ctrl-damaged", "desired file unusable", 10)
    lab.poll_present(base, 6.0, "damaged file keeps routes", interval=1.0)
    assert len(lab.local_routes(owner)) == 2 and not lab.lease_expired(owner)
    path.unlink()
    lab.wait_log("ctrl-damaged", "desired file unusable", 10, minimum=2)
    lab.poll_present(base, 1.0, "missing file keeps routes", interval=0.5)
    assert not lab.lease_expired(owner)
    lab.write_desired("damaged.json", [d1, d3])
    lab.assert_frr_equals(lab.union | {d1["prefix"], d3["prefix"]}, "repaired file table")
    lab.wait("repaired local routes", lambda: set(lab.local_routes(owner)) == {
        ("198.51.101.1", 32, 0), ("198.51.101.3", 32, 0)})
    assert lab.stop_controller("ctrl-damaged", signal.SIGTERM) == 0
    lab.wait_log("ctrl-damaged", "clean shutdown: withdrew 2 owned route(s)")
    lab.assert_frr_equals(lab.union, "damaged controller cleanup")


def case_refused_route(lab):
    owner, ip = "controller-c", lab.daemon_ip
    own = make_route("203.0.113.31/32", ip)
    lab.write_desired("refused.json", [lab.b1, own])
    lab.start_controller("ctrl-c", "local", owner, "refused.json", interval=0.5,
                         refused_retry=2, withdraw=True, target=f"127.0.0.1:{lab.daemon_port}")
    lab.wait("refused other route added",
             lambda: ("203.0.113.31", 32, 0) in lab.local_routes(owner), 15)
    lab.assert_frr_equals(lab.union | {own["prefix"]}, "refused other route table")
    refused_text = f"add {lab.b1['prefix']} refused:"
    lab.wait_log("ctrl-c", refused_text, 10)
    lab.wait_log("ctrl-c", "refused=1", 10)
    assert lab.processes["ctrl-c"][0].poll() is None
    time.sleep(1.0)
    assert lab.controller_log("ctrl-c").count(refused_text) == 1
    lab.wait("slow refused retry",
             lambda: lab.controller_log("ctrl-c").count(refused_text) >= 2, 5, interval=0.2)
    changed = make_route(lab.b1["prefix"], ip, med=99)
    lab.write_desired("refused.json", [changed, own])
    before = lab.controller_log("ctrl-c").count(refused_text)
    started = time.monotonic()
    lab.wait("refused retry on entry change",
             lambda: lab.controller_log("ctrl-c").count(refused_text) > before, 1.5, 0.1)
    assert time.monotonic() - started < 1.5
    assert lab.stop_controller("ctrl-c", signal.SIGTERM) == 0
    lab.wait_log("ctrl-c", "clean shutdown: withdrew 1 owned route(s)")
    lab.assert_frr_equals(lab.union, "refused controller cleanup")
    lab.write_desired("collision.json", [lab.b1])
    once = lab.run_controller_once(owner, "collision.json", extra=("--once",),
                                   target=f"127.0.0.1:{lab.daemon_port}")
    assert once.returncode == 1, (once.stdout, once.stderr)
    assert refused_text in once.stderr and "OWNER_MISMATCH" in once.stderr, once.stderr
    assert "refused=1" in once.stdout, once.stdout
    for action, code in (("permission_denied", "PERMISSION_DENIED"),
                         ("unauthenticated", "UNAUTHENTICATED"),
                         ("unimplemented", "UNIMPLEMENTED")):
        lab.proxy_clear()
        lab.proxy_fault("CheckLiveness", action, 1)
        result = lab.run_controller_once(owner, "collision.json", extra=("--once",))
        assert result.returncode != 0 and code in result.stderr, (
            action, result.stdout, result.stderr)
        assert "refused=" not in result.stdout, result.stdout


def case_restart_gap(lab):
    owner, ip = "controller-restart", lab.daemon_ip
    routes = [make_route(f"203.0.114.{i}/32", ip) for i in range(1, 4)]
    lab.write_desired("restart.json", routes)
    required = lab.union | desired_prefixes(routes)
    lab.start_controller("ctrl-restart", "local", owner, "restart.json", lease=10, interval=1)
    lab.assert_frr_equals(required, "restart initial table")
    stops, failures, completed = threading.Event(), [], []

    def poll():
        while not stops.is_set():
            try:
                missing = required - lab.frr_prefixes()
                completed.append(time.monotonic())
                if missing:
                    failures.append(f"missing {sorted(missing)} at {time.monotonic():.3f}")
            except Exception as error:
                failures.append(repr(error))
            stops.wait(0.02)

    thread = threading.Thread(target=poll, daemon=True)
    start = time.monotonic()
    thread.start()
    time.sleep(0.2)
    assert lab.stop_controller("ctrl-restart", signal.SIGTERM) == 0
    lab.wait_log("ctrl-restart", "leaving owned routes to the lease")
    time.sleep(0.4)
    assert not failures, failures[:3]
    assert required <= lab.frr_prefixes(), "routes disappeared while controller stopped"
    lab.start_controller("ctrl-restart", "local", owner, "restart.json", lease=10, interval=1)
    lab.wait_log("ctrl-restart", "reconciled: desired=3 sent=0 deleted=0 refused=0", 15)
    time.sleep(1.0)
    end = time.monotonic()
    stops.set()
    thread.join(timeout=5)
    assert not thread.is_alive(), "neighbor read still in progress"
    duration = end - start
    samples = [start, *(t for t in completed if t <= end), end]
    max_gap = max(b - a for a, b in zip(samples, samples[1:]))
    count = len(samples) - 2
    print(f"neighbor poll: {count} over {duration:.2f}s, max gap {max_gap * 1000:.0f}ms",
          flush=True)
    assert not failures, failures[:3]
    assert count >= int(duration / 0.1), (count, duration)
    assert max_gap < 0.15, max_gap
    assert not lab.lease_expired(owner)
    assert lab.stop_controller("ctrl-restart", signal.SIGTERM) == 0
    lab.wait_log("ctrl-restart", "leaving owned routes to the lease")
    cleanup = lab.run_controller_once(owner, "empty.json", extra=("--allow-empty",))
    assert cleanup.returncode == 0, (cleanup.stdout, cleanup.stderr)
    lab.assert_frr_equals(lab.union, "restart controller cleanup")


def case_long_turn(lab):
    owner, ip = "controller-long", lab.daemon_ip
    routes = [make_route(f"198.19.{i // 200 + 1}.{i % 200 + 1}/32", ip) for i in range(300)]
    lab.write_desired("long.json", routes)
    lab.start_controller("ctrl-long", "local", owner, "long.json", lease=5, interval=1,
                         rate=20, allow_empty=True)
    lab.wait("long add turn", lambda: len(lab.local_routes(owner)) == 300, 45, 0.5)
    lab.assert_frr_equals(lab.union | desired_prefixes(routes), "long add FRR table")
    assert not lab.lease_expired(owner), lab.docker_logs(lab.daemon)[-3000:]
    lab.write_desired("long.json", [])
    lab.wait("long delete turn", lambda: len(lab.local_routes(owner)) == 0, 45, 0.5)
    lab.assert_frr_equals(lab.union, "long delete FRR table")
    lab.wait_log("ctrl-long", "deleted=300", 10)
    assert not lab.lease_expired(owner), lab.docker_logs(lab.daemon)[-3000:]
    assert lab.stop_controller("ctrl-long", signal.SIGTERM) == 0
    lab.wait_log("ctrl-long", "leaving owned routes to the lease")


def case_empty_list(lab):
    owner, ip = "controller-empty", lab.daemon_ip
    lab.write_desired("empty.json", [])
    lab.start_controller("ctrl-empty-bad", "local", owner, "empty.json", withdraw=True)
    assert lab.wait_process_exit("ctrl-empty-bad", 15) != 0
    bad_log = lab.controller_log("ctrl-empty-bad")
    assert "desired list is empty" in bad_log and "--allow-empty" in bad_log, bad_log
    lab.assert_frr_equals(lab.union, "refused empty list leaves routes")
    lab.start_controller("ctrl-empty", "local", owner, "empty.json", allow_empty=True,
                         withdraw=True)
    lab.wait_log("ctrl-empty", "reconciled: desired=0 sent=0 deleted=0 refused=0", 10)
    routes = [make_route(f"198.51.102.{i}/32", ip) for i in range(1, 4)]
    lab.write_desired("empty.json", routes)
    lab.assert_frr_equals(lab.union | desired_prefixes(routes), "empty list add table")
    lab.wait("empty owner local routes", lambda: len(lab.local_routes(owner)) == 3)
    lab.write_desired("empty.json", [])
    lab.wait("empty list removed routes", lambda: len(lab.local_routes(owner)) == 0, 10)
    lab.assert_frr_equals(lab.union, "empty list withdraw table")
    lab.wait_log("ctrl-empty", "deleted=3", 10)
    assert lab.processes["ctrl-empty"][0].poll() is None
    assert lab.stop_controller("ctrl-empty", signal.SIGTERM) == 0


def case_clean_shutdown(lab):
    for name in ("ctrl-a", "ctrl-b"):
        assert lab.stop_controller(name, signal.SIGTERM) == 0
        lab.wait_log(name, "clean shutdown: withdrew", 15)
    lab.assert_frr_equals(set(), "clean shutdown final table")


CASES = [
    ("first sync (dry run made no change)", case_first_sync),
    ("add, change and delete in the desired list", case_add_change_delete),
    ("route removed by hand is re-added from the event watch", case_hand_delete),
    ("lost add/delete answers are read back", case_lost_answers),
    ("UNAVAILABLE is retried", case_unavailable),
    ("proxy keeps error details and releases abandoned watches", case_proxy_transparent),
    ("event watch gap reopens and reconciles", case_event_gap),
    ("second controller and ownership refusal", case_second_controller),
    ("controller killed mid-sync restarts and --withdraw-on-exit withdraws", case_mid_sync),
    ("daemon restart with replay hold and MarkReplayComplete", case_daemon_restart),
    ("connection cut for a minute", case_connection_cut),
    ("damaged file keeps last good list and renews lease", case_damaged_file),
    ("refused route continues, backs off, and --once returns 1", case_refused_route),
    ("default stop keeps routes across restart without neighbor gap", case_restart_gap),
    ("long turn renews lease during add and delete turns", case_long_turn),
    ("empty list refused unless --allow-empty", case_empty_list),
    ("clean shutdown withdraws controllers", case_clean_shutdown),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=str(ROOT / "target/debug/rustbgpd"),
                        help="rustbgpd binary built from this tree")
    args = parser.parse_args()
    with Lab(args) as lab:
        for label, case in CASES:
            print(f"--- {label}", flush=True)
            case(lab)
            print(f"PASS {label}", flush=True)
        print("ALL CASES PASS", flush=True)


if __name__ == "__main__":
    main()
