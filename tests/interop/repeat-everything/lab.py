"""One daemon per trial. Only loopback listeners and an owner-only control socket."""

import os
import signal
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as services


class Lab:
    peer = "127.0.0.2"

    def __init__(self, binaries, shape, root, cleanup):
        self.binaries = binaries
        self.shape = shape
        self.root = root
        self.defer = cleanup.callback
        self.state = root / "state"
        self.state.mkdir(mode=0o700)
        self.config = root / "rustbgpd.toml"
        self.socket = self.state / "grpc.sock"
        self.address = f"unix://{self.socket}"
        self.rbgp = [str(binaries / "rbgp"), "--addr", self.address]
        self.ports = set()
        self.bgp_port = self.port()
        self.metrics_port = self.port()

    def port(self):
        while True:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
                if port not in self.ports:
                    self.ports.add(port)
                    return port

    def settings(self, modules):
        reflector = self.shape == "reflector"
        cluster = 'cluster_id = "192.0.2.1"' if reflector else ""
        role = {
            "exchange": "route_server_client = true",
            "reflector": "route_reflector_client = true",
            "controller": "",
        }[self.shape]
        second = '"ipv4_flowspec"' if self.shape == "controller" else '"ipv4_unicast"'
        text = f'''[security.grpc]
enforcement = "tier"
[security.grpc.roles]
"rustbgpd://operator/repetition" = "operator"
[global]
asn = 65001
router_id = "192.0.2.1"
worker_threads = 2
listen_port = {self.bgp_port}
listen_addresses = ["127.0.0.1"]
runtime_state_dir = "{self.state}"
ebgp_requires_policy = false
{cluster}
[global.telemetry]
prometheus_addr = "127.0.0.1:{self.metrics_port}"
log_format = "json"
[global.telemetry.grpc_uds]
path = "{self.socket}"
principal = "rustbgpd://operator/repetition"
[peer_groups.members]
[policy.explain]
enabled = true
cache_size = 64
[policy.definitions.allow]
default_action = "permit"
[[neighbors]]
address = "{self.peer}"
remote_asn = {65001 if reflector else 65002}
families = ["ipv4_unicast"]
graceful_restart = true
{role}
[[neighbors]]
address = "127.0.0.254"
remote_asn = {65003 if self.shape == 'exchange' else 65001}
families = [{second}]
{role}
'''
        for module in modules:
            for hook in ("config", "telemetry"):
                if hasattr(module, hook):
                    text += "\n" + getattr(module, hook)(self) + "\n"
        return text

    def start(self, modules, log):
        self.base = self.settings(modules)
        self.config.write_text(self.base)
        self.process = subprocess.Popen(
            [self.binaries / "rustbgpd", self.config],
            env={**os.environ, "TOKIO_WORKER_THREADS": "2", "RUST_LOG": "error"},
            stdout=log, stderr=log,
        )
        self.defer(self.stop)
        self.wait(self.socket.exists)
        self.channel = grpc.insecure_channel(self.address, options=[
            ("grpc.default_authority", "localhost"),
            ("grpc.max_receive_message_length", 32 * 1024 * 1024),
        ])
        self.defer(self.channel.close)
        self.methods = {}
        for service in pb.DESCRIPTOR.services_by_name.values():
            stub = getattr(services, service.name + "Stub")(self.channel)
            for method in service.methods:
                request = getattr(pb, method.input_type.name)
                self.methods[method.name] = (getattr(stub, method.name), request)
        # The control socket and health service precede roster registration.
        self.wait(lambda: len(self.rpc("ListNeighbors").neighbors) == 2)
        self.wait(lambda: self.rpc("GetHealth").healthy)
        for module in modules:
            if hasattr(module, "setup"):
                module.setup(self)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            code = self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise
        if code:
            raise RuntimeError(f"daemon exited {code}")

    def child(self):
        return daemon(self.binaries, self.shape, [])

    def wait(self, predicate):
        deadline = time.monotonic() + 10
        while not (value := predicate()):
            if self.process.poll() is not None:
                raise RuntimeError("daemon exited while waiting")
            if time.monotonic() > deadline:
                raise TimeoutError(f"condition not met: {predicate}")
            time.sleep(0.005)
        return value

    def rpc(self, method, frames=None, **fields):
        call, request = self.methods[method]
        return call(request(**fields) if frames is None else iter(frames), timeout=10)

    def cli(self, *args, ok=(0,), timeout=10):
        result = subprocess.run([*self.rbgp, *args], capture_output=True, text=True,
                                timeout=timeout, env={**os.environ, "TOKIO_WORKER_THREADS": "2"})
        if result.returncode not in ok:
            raise RuntimeError(f"{args}: exit {result.returncode}: {result.stderr} {result.stdout[:500]}")
        return result.stdout

    def refused(self, detail, *args):
        result = subprocess.run([*self.rbgp, *args], capture_output=True, text=True, timeout=10)
        if result.returncode != 1 or detail not in result.stderr:
            raise AssertionError((args, result.returncode, result.stderr))

    def reload(self):
        start = time.monotonic_ns() // 1000
        self.process.send_signal(signal.SIGHUP)

        def settled():
            result = self.rpc("GetLastSighupReload")
            return result if result.record.started_monotonic_micros >= start else None

        return self.wait(settled)


@contextmanager
def daemon(binaries, shape, modules):
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryFile() as log:
        try:
            with ExitStack() as cleanup:
                lab = Lab(binaries, shape, Path(root), cleanup)
                lab.start(modules, log)
                yield lab
        except Exception as error:
            log.seek(max(0, log.seek(0, os.SEEK_END) - 3000))
            error.add_note(log.read().decode(errors="replace"))
            raise
