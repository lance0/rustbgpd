"""Measure configuration operations on Linux. JSON lines on stdout, one daemon at a time.

Build rustbgpd, rbgp and rs-config-render with --profile scale. Run with
Python 3.12+, grpcio-tools, PyYAML, tomli-w and GNU time. Default: smoke both roles.
--full: absent then 50 established peers at each size. --keep DIR retains
private inputs, command output and logs (including synthetic passwords).
Use a private directory and short paths for the Unix sockets.
"""

import argparse
import json
import os
import random
import re
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from time import monotonic as now

import grpc
import grpc_tools
import tomli_w
from grpc_tools import protoc

from fixtures import render
from peers import peers

ROOT = Path(__file__).resolve().parents[3]
if not __debug__:
    sys.exit("assertions must be enabled")
with tempfile.TemporaryDirectory() as out:
    assert not protoc.main(
        [
            "protoc",
            f"-I{ROOT}/proto",
            f"-I{Path(grpc_tools.__file__).parent}/_proto",
            f"--python_out={out}",
            f"--grpc_python_out={out}",
            "rustbgpd.proto",
        ]
    )
    sys.path.insert(0, out)
    import rustbgpd_pb2 as pb
    import rustbgpd_pb2_grpc as rpc


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def cpu(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def peak(pid):
    return int(Path(f"/proc/{pid}/status").read_text().split("VmHWM:")[1].split()[0])


def ms(seconds):
    return round(seconds * 1000, 2)


class Probes:
    """Issue both RPCs every 50 ms even if previous requests are still pending."""

    def __init__(self, ch):
        self.health = rpc.ControlServiceStub(ch).GetHealth
        self.route = rpc.InjectionServiceStub(ch).AddPath
        self.med = 0

    def sample(self, stop, results):
        sent = 0
        done = threading.Condition()

        def complete(future, kind, start):
            with done:
                status = future.code().name
                if status != "OK":
                    status += ": " + future.details()
                results[kind].append((ms(now() - start), status))
                done.notify()

        tick = now()
        while not stop.is_set():
            self.med += 1
            update = pb.AddPathRequest(
                prefix="198.51.100.0", prefix_length=24, next_hop="192.0.2.1", med=self.med
            )
            for kind, method, req in [
                ("health", self.health, pb.HealthRequest()),
                ("route", self.route, update),
            ]:
                start = now()
                call = method.future(req, timeout=10)
                call.add_done_callback(lambda f, k=kind, t=start: complete(f, k, t))
                sent += 1
            tick += 0.05
            stop.wait(max(0, tick - now()))
        with done:
            done.wait_for(lambda: sum(map(len, results.values())) == sent)


class Lab:
    def __init__(self, root, binaries, role, size, live):
        self.root, self.bin = root, binaries
        self.case = dict(role=role, size=size, live=live)
        self.file = root / "config.toml"
        self.addr = f"unix://{root}/grpc.sock"
        self.cli = [binaries / "rbgp", "-s", self.addr, "-j"]
        self.config = render(root, binaries, role, size, port())
        self.config["policy"].setdefault("definitions", {})["lab-deny"] = {"default_action": "deny"}
        self.file.write_text(tomli_w.dumps(self.config))
        self.emit(
            "inputs",
            toml=self.file.stat().st_size,
            sessions=len(self.config["neighbors"]),
            passwords=sum("md5_password" in n for n in self.config["neighbors"]),
            policy_files=len(self.config["policy"].get("rpol_files", [])),
            datasets=len(self.config["policy"].get("datasets", {})),
        )

    def emit(self, op, **data):
        print(json.dumps(dict(self.case, op=op, **data)), flush=True)

    @contextmanager
    def boot(self, fresh=False):
        log = self.root / ("fresh.log" if fresh else "daemon.log")
        with log.open("w") as output:
            start = now()
            proc = subprocess.Popen([self.bin / "rustbgpd", self.file], stdout=output, stderr=output)
        self.pid = proc.pid
        try:
            with log.open() as stream:
                while "rustbgpd ready:" not in stream.read():
                    if proc.poll() is not None or now() - start > 300:
                        raise RuntimeError(log.read_text()[-1500:])
                    time.sleep(0.005)
            self.emit(
                "fresh" if fresh else "start",
                start=start,
                wall_ms=ms(now() - start),
                daemon_cpu_ms=ms(cpu(self.pid)),
                daemon_kib=peak(self.pid),
            )
            with grpc.insecure_channel(
                self.addr,
                options=[
                    ("grpc.default_authority", "localhost"),
                    ("grpc.max_receive_message_length", 64 << 20),
                ],
            ) as ch:
                self.ch, self.probes = ch, Probes(ch)
                live = self.case["live"]
                with peers(self.config, live):
                    deadline = now() + 30
                    while self.probes.health(pb.HealthRequest(), timeout=10).active_peers != live:
                        if now() > deadline:
                            raise TimeoutError("session establishment")
                        time.sleep(0.02)
                    self.emit("connected", active=live, fds=len(os.listdir(f"/proc/{self.pid}/fd")))
                    yield
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise

    def command(self, op, *args, codes=(0,)):
        cmd = [self.bin / "rustbgpd", "--check", self.file] if op == "check" else [*self.cli, *args]
        path = self.root / f"{op}.out"
        err = path.with_suffix(".err")
        results = {"health": [], "route": []}
        stop = threading.Event()
        thread = threading.Thread(target=self.probes.sample, args=(stop, results))
        with path.open("wb") as out, err.open("wb") as errors:
            Path(f"/proc/{self.pid}/clear_refs").write_text("5")  # reset RSS high-water mark
            # wait4 on our own child includes the generator's RSS before exec.
            # Measure the CLI from a small, freshly executed parent instead.
            usage = self.root / "client.rss"
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            baseline = cpu(self.pid)
            start = now()
            thread.start()
            try:
                proc = subprocess.run(
                    ["timeout", "-k", "5", "600", "/usr/bin/time", "-q", "-f", "%M", "-o", usage, *cmd],
                    stdout=out,
                    stderr=errors,
                    check=False,
                )
                wall = now() - start
                daemon_cpu = cpu(self.pid) - baseline
                after = resource.getrusage(resource.RUSAGE_CHILDREN)
                rss = peak(self.pid)
            finally:
                stop.set()
                thread.join()
        probes = {}
        for kind, rows in results.items():
            assert rows, kind
            probes[kind] = dict(max_ms=max(t for t, _ in rows), codes=Counter(c for _, c in rows))
        self.emit(
            op,
            start=start,
            wall_ms=ms(wall),
            daemon_cpu_ms=ms(daemon_cpu),
            daemon_kib=rss,
            client_cpu_ms=ms(after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime),
            client_kib=int(usage.read_text()),
            rc=proc.returncode,
            **probes,
        )
        if proc.returncode not in codes:
            raise RuntimeError(op, err.read_text()[-800:], path.read_text()[-800:])
        return path

    def operations(self):
        self.command("check")
        candidate = self.root / "candidate.toml"
        target = self.config["neighbors"][-1]
        key = next(k for k in target if k.startswith("max_prefixes"))
        for action in ["confirm", "abort"]:
            target[key] += 1
            candidate.write_text(tomli_w.dumps(self.config))
            if action == "confirm":
                self.command("diff", "config", "diff", candidate, codes=(1,))
            suffix = "" if action == "confirm" else "-abort"
            plan = json.loads(
                self.command("plan" + suffix, "config", "plan", candidate, codes=(2,)).read_bytes()
            )
            handle = "lab-" + action
            receipt = self.command(
                "apply" + suffix,
                "config",
                "apply",
                candidate,
                "--plan-token",
                plan["plan_token"],
                "--expected-runtime-snapshot-token",
                plan["runtime_snapshot_token"],
                "--confirm-id",
                handle,
                "--confirm-timeout",
                "600",
            )
            assert json.loads(receipt.read_bytes())["status"] == "committable"
            self.command(action, "config", action, handle)
        # The abort restored +1. Reapply +2 from the file and roll back one row.
        self.file.write_bytes(candidate.read_bytes())
        self.command("reload", "reload")
        rollback = self.command("rollback", "config", "rollback", "1")
        assert json.loads(rollback.read_bytes())["status"] == "committable"
        target[key] -= 1
        effective = json.loads(self.command("effective", "config", "effective").read_bytes())
        assert (
            next(p[key] for p in effective["neighbors"] if p["address"] == target["address"]) == target[key]
        )
        history = json.loads(self.command("history", "config", "history").read_bytes())["entries"]
        self.emit(
            "retained",
            entries=len(history),
            normalized=history[0]["normalized_toml_bytes"],
            eligible=history[1]["rollback_eligible"],
        )
        self.command("stats", "policy", "stats", "--direction", "both")
        self.command("doctor", "doctor", "--output", self.root / "doctor.tgz", codes=(0, 2))

    def changes(self):
        rng = random.Random(7947)
        for i in range(10):
            peer = rng.choice(self.config["neighbors"])
            if i % 3 == 0:
                key = next(k for k in peer if k.startswith("max_prefixes"))
                peer[key] += rng.randint(10, 1000)
            elif i % 3 == 1:
                peer["description"] = f"edited-{rng.getrandbits(32)}"
            else:
                peer["export_policy_chain"] = (
                    ["lab-deny"] if peer.get("export_policy_chain") != ["lab-deny"] else []
                )
            self.file.write_text(tomli_w.dumps(self.config))
            self.command(f"change-{i}", "reload")

    def snapshot(self):
        service = rpc.NeighborServiceStub(self.ch)
        sessions, token = {}, ""
        while True:
            page = service.ListNeighbors(
                pb.ListNeighborsRequest(page_size=500, page_token=token), timeout=30
            )
            for row in page.neighbors:
                assert not row.stale and not row.flap_count, row.config.address
                limits = [(v.family, v.stage, v.limit) for v in row.inbound_prefix_limits]
                sessions[row.config.address] = (
                    row.config,
                    row.state == pb.SESSION_STATE_ESTABLISHED,
                    row.authentication,
                    row.route_reflector_client,
                    limits,
                )
            token = page.next_page_token
            if not token:
                break
        assert len(sessions) == len(self.config["neighbors"])
        assert sum(v[1] for v in sessions.values()) == self.case["live"]
        service = rpc.PolicyServiceStub(self.ch)
        policies = service.ListPolicies(pb.ListPoliciesRequest(), timeout=30)
        stats = service.GetPolicyStats(pb.GetPolicyStatsRequest(direction="both"), timeout=30)
        assert not stats.incomplete_peers
        chains = {
            (c.peer_address, c.direction): [
                (t.policy_index, t.policy, t.term_index, t.term) for t in c.terms
            ]
            for c in stats.chains
        }
        datasets = {d.name: (d.kind, d.records, d.path, d.last_error) for d in stats.datasets}
        effective = json.loads(subprocess.check_output([*self.cli, "config", "effective"], timeout=60))
        effective["neighbors"].sort(key=lambda p: p["address"])
        return dict(
            sessions=sessions,
            policies={p.name: p.definition for p in policies.policies},
            effective=effective,
            chains=chains,
            datasets=datasets,
        )

    def stalls(self):
        metrics = rpc.ControlServiceStub(self.ch).GetMetrics(pb.MetricsRequest(), timeout=30)
        buckets = {}
        for name, labels, bound, count in re.findall(
            r"^bgp_(rib_actor_turn_duration|rib_actor_work_duration|peer_manager_operator_query_wait|rib_readiness_query_wait)"
            r'_seconds_bucket\{(.+?),le="(0.05|\+Inf)"\} (\d+)$',
            metrics.prometheus_text,
            re.M,
        ):
            buckets.setdefault(f"{name}:{labels}", {})[bound] = int(count)
        counts = Counter({key: row["+Inf"] - row["0.05"] for key, row in buckets.items()})
        assert counts and min(counts.values()) >= 0, counts
        assert any(key.startswith("rib_actor_turn_duration:") for key in counts)
        self.emit("over_50ms", counts=+counts)

    def run(self):
        with self.boot():
            self.operations()
            self.changes()
            running = self.snapshot()
            self.stalls()
        (self.root / "state").rename(self.root / "old-state")
        with self.boot(fresh=True):
            fresh = self.snapshot()
        for section, values in running.items():
            other = fresh[section]
            if values != other:
                raise AssertionError(
                    section, [k for k in values.keys() | other.keys() if values.get(k) != other.get(k)][:10]
                )
        self.emit(
            "equal",
            changes=10,
            inline=len(fresh["policies"]),
            chains=len(fresh["chains"]),
            datasets=len(fresh["datasets"]),
            records=sum(d[1] for d in fresh["datasets"].values()),
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/scale")
    parser.add_argument("--role", choices=["rs", "rr"])
    parser.add_argument("--size", type=int)
    parser.add_argument("--live", type=int)
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--keep", type=Path)
    args = parser.parse_args()
    for role in [args.role] if args.role else ["rs", "rr"]:
        sizes = [100, 500, 1000, 2000] if role == "rs" else [1000]
        for size in [args.size] if args.size else sizes if args.full else [8]:
            for live in [args.live] if args.live is not None else [0, min(size, 50 if args.full else 2)]:
                if not 0 <= live <= min(50, size):
                    parser.error("live count must be between zero and min(size, 50)")
                with tempfile.TemporaryDirectory(
                    delete=not args.keep, dir=args.keep, prefix=f"{role}-{size}-{live}-"
                ) as tmp:
                    Lab(Path(tmp).resolve(), args.bin_dir.resolve(), role, size, live).run()


if __name__ == "__main__":
    main()
