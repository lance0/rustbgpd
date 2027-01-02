#!/usr/bin/env python3
"""Compare received BGP tables on an internal Docker bridge (Python 3.11+).

Quick check after building the release daemon:
  python3 compare.py rr /tmp/rr-check --daemons rust frr --strict

Use a new output directory. Images must already be present, including
ubuntu:24.04 and python:3.12-slim. Each lane saves its configs, frames.gz
and tables.jsonl. A 'new' entry gives reference daemon, observer, family,
route key and two path lists. For rr, rs, add and vpn in table mode these
are rustbgpd and reference paths. Otherwise they are expected and received
paths. 'gone' means agreement again.
By default collect differences for analysis, not as a conformance verdict:
vendors differ in route selection and capability support. FRR lacks RTC;
the VPN role omits BIRD. Only x, y and late joiner z are observers.
"""

import argparse
import concurrent.futures
import ipaddress
import json
import os
from pathlib import Path
import socketserver
import threading
import subprocess
import uuid

import bird
import frr
import gopeer
import rustpeer
from histories import transport6
from roles import MODULES, lab

HERE = Path(__file__).resolve().parent
IMAGES = {
    "rust": ("ubuntu:24.04", rustpeer),
    "frr": (
        os.environ.get(
            "FRR_IMAGE",
            "quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2",
        ),
        frr,
    ),
    "bird3": ("bird:v3.4.1-m101", bird),
    "bird2": ("bird:v2.20.1-m104", bird),
    "go": ("gobgp:v4.12.0-m122", gopeer),
}


def docker(*args, check=True, timeout=120):
    return subprocess.run(
        ["docker", *args], check=check, text=True, stdout=subprocess.PIPE, timeout=timeout
    ).stdout.strip()


def lane(args, network, slot):
    root = args.output / str(slot)
    root.mkdir()
    offset = slot * 48
    peers = {name: f"{args.prefix}.{offset + i}" for i, name in enumerate("abcxyz", 11)}
    addresses = {
        name: f"{args.prefix}.{offset + i}"
        for i, name in enumerate(IMAGES, 21)
        if name in args.daemons and not (args.role == "vpn" and name.startswith("bird"))
    }
    scenario = lab(args.role)
    settings = dict(
        role=args.role,
        sessions=args.sessions,
        rtr_version=args.rtr_version,
        peers=peers,
        addresses={
            d: transport6(ip) if d == "frr" and not scenario and args.role != "vpn" else ip
            for d, ip in addresses.items()
        },
        seeds=list(range(args.seed + slot, args.seed + args.count, args.sets)),
        only=args.only,
        quiet=args.quiet,
        events=args.events,
    )
    (root / "run.json").write_text(json.dumps(settings, indent=2))
    owned = []
    daemons = {}

    def render(name, module, endpoint, neighbors, kw, deny=False):
        if scenario and hasattr(scenario, "render"):
            return scenario.render(
                name, args.role, endpoint, neighbors, sessions=args.sessions, deny=deny
            )
        return module.render(
            args.role, endpoint, neighbors, sessions=args.sessions, deny=deny, **kw
        )

    def apply(name, action):
        container, module, config, endpoint, neighbors, kw = daemons[name]
        if action == b"restart":
            docker("restart", "-t", "10", container)
            return
        if action not in (b"permit", b"deny"):
            raise ValueError(action)
        deny = action == b"deny"
        tmp = config.with_suffix(".next")
        tmp.write_text(render(name, module, endpoint, neighbors, kw, deny))
        tmp.replace(config)
        role = "vpn" if args.role == "evpn" else args.role
        commands = module.reload_commands(role, endpoint, neighbors, deny=deny, **kw)
        if not commands:
            docker("kill", "--signal=HUP", container)
        for command in commands:
            print(name, docker("exec", container, *command), flush=True)

    class Control(socketserver.StreamRequestHandler):
        def handle(self):
            action = self.rfile.readline(16).strip()
            with concurrent.futures.ThreadPoolExecutor(len(daemons)) as pool:
                tasks = [pool.submit(apply, name, action) for name in daemons]
                for task in tasks:
                    task.result()
            self.wfile.write(b"ok\n")

    control = None

    def start(name, ip, image, options, command):
        container = f"{network}-{slot}-{name}"
        # A failed start may still have created the container.
        owned.append((name, container))
        docker(
            "run",
            "--pull=never",
            "-d",
            "--name",
            container,
            "--network",
            network,
            "--ip",
            ip,
            "--memory=512m",
            "--memory-swap=512m",
            "--pids-limit=128",
            "--log-opt",
            "max-size=16m",
            *options,
            "--entrypoint",
            command[0],
            image,
            *command[1:],
            timeout=300,
        )
        return container

    try:
        for name, ip in addresses.items():
            image, module = IMAGES[name]
            kw = {"major": int(name[-1])} if module is bird else {}
            folder = root / name
            folder.mkdir()
            config = folder / (name + (".conf" if module in (frr, bird) else ".toml"))
            # Without Zebra, bgpd learns its local v6 address only from the
            # transport. Its router ID and the advertised next hops stay fixed.
            endpoint = settings["addresses"][name]
            neighbors = {p: transport6(v) for p, v in peers.items()} if ":" in endpoint else peers
            config.write_text(render(name, module, endpoint, neighbors, kw))
            path = "/config/" + config.name
            options = ["-v", f"{folder}:/config:ro"]
            if ":" in endpoint:
                options.extend(["--ip6", endpoint])
            if name == "rust":
                options.extend(["-v", f"{args.binary}:/lab/rustbgpd:ro", "-e", "RUST_LOG=warn"])
            command = module.command(path, **kw)
            if module is frr:
                if args.role == "mp":
                    command.append("-x")
                elif args.role in ("rpki-rs", "rpki-rr"):
                    command.extend(["-M", "rpki"])
            if args.sessions and module in (gopeer, bird):
                flag = "-r" if module is gopeer else "-R"
                command = [
                    "sh",
                    "-ec",
                    f'if test -e /tmp/started; then set -- "$@" {flag}; fi; touch /tmp/started; exec "$@"',
                    "launch",
                    *command,
                ]
            container = start(name, ip, image, options, command)
            daemons[name] = container, module, config, endpoint, neighbors, kw
        if args.sessions:
            # The unprivileged speaker may request only these fixed lab actions.
            path = root / "control"
            control = socketserver.UnixStreamServer(str(path), Control)
            path.chmod(0o666)
            thread = threading.Thread(target=control.serve_forever, daemon=True)
            thread.start()
        script = ["roles.py", args.role] if scenario else ["sessions.py" if args.sessions else "speaker.py"]
        driver = start(
            "speaker",
            f"{args.prefix}.{offset + 10}",
            "python:3.12-slim",
            [
                "--cap-add=NET_ADMIN",
                "-v",
                f"{HERE}:/driver:ro",
                "-v",
                f"{root}:/run/lab",
                "-w",
                "/run/lab",
            ],
            ["python3", "-Bu", f"/driver/{script[0]}", *script[1:]],
        )
        status = docker("wait", driver, timeout=120 + 180 * len(settings["seeds"]))
        if status != "0":
            raise RuntimeError(f"lane {slot} exited {status}; see {root}/speaker.log")
        differences = known = completed = 0
        with (root / "tables.jsonl").open() as stream:
            for line in stream:
                row = json.loads(line)
                differences += len(row.get("new", ())) + len(row.get("violations", ()))
                known += len(row.get("known", ())) + len(row.get("known_violations", ()))
                if row.get("end"):
                    completed += 1
                    if (
                        not args.only
                        and not args.events
                        and any(not counts[p] for counts in row["counts"].values() for p in "xyz")
                    ):
                        raise RuntimeError(
                            f"empty observer table in lane {slot}, seed {row['seed']}"
                        )
        if completed != len(settings["seeds"]):
            raise RuntimeError(f"incomplete lane {slot}; see {root}/tables.jsonl")
        print(
            f"lane {slot}: {completed} histories complete, {known} known, {differences - known} unexpected differences",
            flush=True,
        )
        return differences - known
    finally:
        if control:
            control.shutdown()
            thread.join()
            control.server_close()
            (root / "control").unlink()
        try:
            for name, container in reversed(owned):
                with (root / f"{name}.log").open("w") as log:
                    subprocess.run(
                        ["docker", "logs", container],
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        timeout=120,
                    )
        finally:
            if owned:
                docker("rm", "-f", *(container for _, container in owned), check=False)


def main():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("role", choices=["rr", "rs", "add", "vpn", *MODULES])
    p.add_argument(
        "output", type=Path, help="new directory for configs, first observations and differences"
    )
    p.add_argument("--binary", type=Path, default=HERE.parents[2] / "target/release/rustbgpd")
    p.add_argument("--seed", type=int, default=41001)
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--sets", type=int, choices=range(1, 5), default=1)
    p.add_argument("--prefix", default="10.234.127", help="free private /24, first three octets")
    p.add_argument("--quiet", type=float, default=0.16, help="minimum seconds of UPDATE silence")
    p.add_argument("--daemons", nargs="+", choices=IMAGES)
    p.add_argument(
        "--rtr-version", type=int, choices=(1, 2), default=2,
        help="RTR version served to rustbgpd in the validation roles (v1: origins only)",
    )
    p.add_argument(
        "--sessions",
        action="store_true",
        help="check session events against per-peer export and restart rules",
    )
    p.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 on an unexpected difference, even if later resolved",
    )
    p.add_argument("--only", help="comma-separated 1-based event indices for a reduction")
    p.add_argument(
        "--events", help="replay a JSON list of explicit events instead of generating histories"
    )
    args = p.parse_args()
    scenario = lab(args.role)
    supported = scenario.DAEMONS if scenario else IMAGES
    if args.daemons is None:
        args.daemons = list(supported)
    elif not set(args.daemons) <= set(supported):
        p.error(f"{args.role} supports only {', '.join(supported)}")
    if args.events:
        args.events = json.loads(Path(args.events).read_text())
        if not isinstance(args.events, list) or not args.events:
            p.error("--events requires a nonempty JSON list")
    if args.only:
        size = len(args.events) if args.events else 60
        if any(not n.isdecimal() or not 1 <= int(n) <= size for n in args.only.split(",")):
            p.error(f"--only requires indices in 1..{size}")
    args.output = args.output.resolve()
    args.binary = args.binary.resolve(strict=True)
    if (
        not ipaddress.ip_network(args.prefix + ".0/24").is_private
        or args.quiet <= 0
        or args.count < args.sets
    ):
        p.error("require a private /24, positive silence and at least one history per set")
    if (
        "rust" not in args.daemons
        or not scenario and not args.sessions
        and not any(
            n != "rust" and (args.role != "vpn" or not n.startswith("bird")) for n in args.daemons
        )
    ):
        p.error("select rust and at least one reference supporting the role")
    args.output.mkdir(parents=True)
    network = "bgp-diff-" + uuid.uuid4().hex[:10]
    (args.output / "network").write_text(network + "\n")
    docker(
        "network",
        "create",
        "--internal",
        "--subnet",
        args.prefix + ".0/24",
        "--ip-range",
        args.prefix + ".224/27",
        "--ipv6",
        "--subnet",
        "fd42:1234::/64",
        network,
    )
    try:
        with concurrent.futures.ThreadPoolExecutor(args.sets) as pool:
            tasks = [pool.submit(lane, args, network, i) for i in range(args.sets)]
            differences = sum(task.result() for task in tasks)
    finally:
        docker("network", "rm", network)
    if args.strict and differences:
        raise SystemExit(f"{differences} unexpected differences; see {args.output}/*/tables.jsonl")


if __name__ == "__main__":
    main()
