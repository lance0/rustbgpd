"""Import generated sources and compare live BGP sessions, RIBs and exports."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from importlib import import_module
import ipaddress
import json
from pathlib import Path
import re
import select
import subprocess
import sys
import uuid

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent / "daemon-comparison"
sys.path.insert(0, str(SHARED))
from compare import IMAGES, docker  # noqa: E402
from cases import transport6  # noqa: E402

SOURCES = {"bird2": "bird", "bird3": "bird", "frr": "frr", "go": "gobgp"}
PREFIXES = {f"10.1.{i}.0/24" for i in range(1, 5)}


def rebind_local_address(text, endpoints):
    # The emitter writes one canonical IP per local_address line, on either a
    # peer or a group. Keep wrong addresses visible and leave the router ID alone.
    source = ipaddress.ip_address(endpoints["source"])
    target = ipaddress.ip_address(endpoints["import"])
    return text.replace(f'\nlocal_address = "{source}"\n', f'\nlocal_address = "{target}"\n')


def translate(binaries, root, source):
    with (root / "report").open("w") as report:
        result = subprocess.run(
            [binaries / "rbgp", "config", "import", source, "--out", "import.toml"],
            cwd=root,
            stdout=report,
            stderr=subprocess.STDOUT,
            timeout=10,
        )
    if result.returncode not in (0, 2):
        return {"import": result.returncode}
    with (root / "check").open("w") as log:
        check = subprocess.run(
            [binaries / "rustbgpd", "--check", "import.toml"],
            cwd=root,
            stdout=log,
            stderr=subprocess.STDOUT,
            timeout=10,
        )
    return {"import": result.returncode, "check": check.returncode}


@contextmanager
def daemon(container, command, log):
    # Reuse only the container. Each case gets a fresh process, socket and RIB.
    script = """
    "$@" </dev/null & pid=$!
    read -r done
    kill -KILL "$pid" || exit 1
    wait "$pid" 2>/dev/null
    exit 0
    """
    with (
        log.open("w") as stream,
        subprocess.Popen(
            ["docker", "exec", "-i", container, "sh", "-c", script, "start", *command],
            stdin=subprocess.PIPE,
            stdout=stream,
            stderr=subprocess.STDOUT,
        ) as child,
    ):
        try:
            yield
        finally:
            child.communicate("\n".encode(), timeout=10)
            if child.returncode:
                raise RuntimeError(f"daemon stopped early: {log}")


def accepted(name, container, peer, log, established):
    if name == "rust":
        cmd = ["/lab/rbgp", "rib", "received", peer, "-a", "ipv4", "-j"]
    elif name == "frr":
        cmd = ["vtysh", "-d", "bgpd", "-c", "show bgp ipv4 unicast json"]
    elif name == "go":
        # Route-server clients do not populate the global table. GoBGP's JSON
        # CLI path also bypasses the accepted/rejected filter.
        if established:
            cmd = ["gobgp", "neighbor", peer, "accepted", "-a", "ipv4"]
        else:
            cmd = ["gobgp", "global", "rib", "-a", "ipv4", "-j"]
    else:
        cmd = ["birdc", "show route table all all"]
    with log.with_suffix(".stderr").open("w") as err:
        query = subprocess.run(
            ["docker", "exec", container, *cmd],
            text=True,
            stdout=subprocess.PIPE,
            stderr=err,
            timeout=10,
        )
    text = query.stdout
    log.write_text(text)
    # Without any channels BIRD 3 does not create even the master tables.
    if name == "bird3" and not established and text.splitlines()[-1:] == ["No valid tables"]:
        return []
    query.check_returncode()
    if name == "go" and established:
        keys = text.split()
    elif name.startswith("bird"):
        keys = re.findall(r"(?m)^([0-9./]+)\s", text)
    else:
        data = json.loads(text)
        if name == "rust":
            keys = [route["prefix"] for route in data]
        elif name == "frr":
            keys = data["routes"]
        else:
            keys = data
    return sorted(PREFIXES.intersection(keys))


def differences(left, right):
    fields = []
    for name in ("a", "x"):
        a, b = left[name], right[name]
        for key in ("state", "routes"):
            if a[key] != b[key]:
                fields.append(f"{name}.{key}")
        if a["caps"] and b["caps"]:
            for key in sorted(a["caps"].keys() | b["caps"].keys()):
                if key not in a["caps"] or key not in b["caps"] or a["caps"][key] != b["caps"][key]:
                    fields.append(f"{name}.{key}")
    if left["accepted"] != right["accepted"]:
        fields.append("accepted")
    return fields


def checkpoint(driver, root, stage, containers, peer, timeout):
    if not select.select([driver.stdout], [], [], timeout + 10)[0]:
        raise TimeoutError(f"probe timed out at {root}")
    line = driver.stdout.readline()
    if not line:
        raise RuntimeError(f"probe exited at {root}")
    views = json.loads(line)
    for side, (name, container) in containers.items():
        view = views[side]
        view["accepted"] = accepted(
            name, container, peer, root / f"{side}-{stage}.rib", view["a"]["state"] == "up"
        )
    driver.stdin.write("\n")
    driver.stdin.flush()
    views["diff"] = differences(views["source"], views["import"])
    return views


def lane(args, network, slot, vendor, indices):
    base = 10 + 8 * slot
    peers = {"a": f"{args.prefix}.{base}", "x": f"{args.prefix}.{base + 1}"}
    addresses = {"source": f"{args.prefix}.{base + 2}", "import": f"{args.prefix}.{base + 3}"}
    folder = args.output / f"{vendor}-{slot}"
    folder.mkdir()
    major = int(vendor[-1]) if vendor.startswith("bird") else None
    generator = import_module(SOURCES[vendor] + "_cases")
    source = "source.toml" if vendor == "go" else "source.conf"
    options = ["--network", network, "--pull=never", "--memory=512m", "--pids-limit=128"]
    containers = {}
    with ExitStack() as stack:
        for side, name in [("source", vendor), ("import", "rust")]:
            image = IMAGES[name][0]
            mounts = ["-v", f"{folder}:/config:ro"]
            if vendor == "frr":
                mounts.extend(["--ip6", transport6(addresses[side])])
            if name == "rust":
                for binary in ("rbgp", "rustbgpd"):
                    mounts.extend(["-v", f"{args.bin_dir / binary}:/lab/{binary}:ro"])
                mounts.extend(["--tmpfs", "/var/lib/rustbgpd:mode=700"])
            container = docker(
                "run",
                "-d",
                *options,
                "--ip",
                addresses[side],
                *mounts,
                "--entrypoint",
                "sleep",
                image,
                "infinity",
            )
            stack.callback(docker, "rm", "-f", container)
            containers[side] = name, container
        speaker = f"{network}-{slot}"
        driver = stack.enter_context(
            subprocess.Popen(
                [
                    "docker",
                    "run",
                    "-i",
                    *options,
                    "--name",
                    speaker,
                    "--cap-add=NET_ADMIN",
                    "-v",
                    f"{SHARED}:/shared:ro",
                    "-v",
                    f"{HERE}:/lab:ro",
                    "-e",
                    "PYTHONPATH=/shared",
                    "python:3.12-slim",
                    "python3",
                    "-Bu",
                    "/lab/probe.py",
                    json.dumps(peers),
                    vendor,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
        )
        stack.callback(docker, "rm", "-f", speaker, check=False)
        assert driver.stdin is not None
        invalid = 0
        for index in indices:
            # Standalone bgpd has no Zebra to supply a local IPv6 next hop.
            # Use IPv6 transport when it negotiates IPv6, as in daemon-comparison.
            ipv6 = vendor == "frr" and generator.ipv6_transport(index)
            endpoints = {k: transport6(v) for k, v in addresses.items()} if ipv6 else addresses
            neighbors = [transport6(ip) for ip in peers.values()] if ipv6 else list(peers.values())
            case = generator.generate(index, endpoints["source"], *neighbors, major=major)
            root = folder / str(index)
            root.mkdir()
            (root / source).write_text(case.text)
            if case.include is not None:
                (folder / "extra.conf").write_text(case.include)
                (root / "extra.conf").write_text(case.include)
            row = dict(label=case.label, **translate(args.bin_dir, root, source))
            if row.get("check") == 0:
                runtime = rebind_local_address((root / "import.toml").read_text(), endpoints)
                (root / "runtime.toml").write_text(runtime)
                with ExitStack() as running:
                    for side, (name, container) in containers.items():
                        config = source if side == "source" else "runtime.toml"
                        command = IMAGES[name][1].command(f"/config/{index}/{config}")
                        running.enter_context(daemon(container, command, root / f"{side}.log"))
                    settings = dict(
                        peers=peers,
                        addresses=endpoints,
                        asns=case.asns,
                        password=case.password,
                        timeout=args.timeout,
                        settle=args.settle,
                    )
                    driver.stdin.write(json.dumps(settings) + "\n")
                    driver.stdin.flush()
                    for stage in ("before", "after"):
                        row[stage] = checkpoint(
                            driver, root, stage, containers, neighbors[0], args.timeout
                        )
            else:
                invalid += 1
            (root / "result.json").write_text(json.dumps(row, indent=2) + "\n")
            diff = row.get("after", {}).get("diff", row)
            print(f"{vendor} {index} {case.label} {diff}", flush=True)
        return invalid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--bin-dir", type=Path, default=HERE.parents[2] / "target/release")
    parser.add_argument("--sources", nargs="+", choices=SOURCES, default=list(SOURCES))
    parser.add_argument("--prefix", default="10.236.126")
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--lanes", type=int, choices=range(1, 5), default=1, help="per source")
    parser.add_argument("--timeout", type=float, default=4.0, help="seconds to establish")
    parser.add_argument("--settle", type=float, default=0.5, help="seconds per observation")
    args = parser.parse_args()
    subnet = args.prefix + ".0/24"
    if not ipaddress.ip_network(subnet).is_private or args.timeout <= 0 or args.settle <= 0:
        parser.error("require a private /24 and positive timeouts")
    if args.start < 0 or args.count < args.lanes or args.start + args.count > 150:
        parser.error("select at least one case per lane within indices 0..149")
    args.output = args.output.resolve()
    args.bin_dir = args.bin_dir.resolve(strict=True)
    args.output.mkdir(parents=True)
    network = "import-" + uuid.uuid4().hex[:12]
    ipv6 = []
    if "frr" in args.sources:
        subnet6 = ipaddress.ip_network(transport6(args.prefix + ".0") + "/64", strict=False)
        ipv6 = ["--ipv6", "--subnet", str(subnet6)]
    docker(
        "network",
        "create",
        "--internal",
        "--subnet",
        subnet,
        "--ip-range",
        args.prefix + ".192/26",
        *ipv6,
        network,
    )
    try:
        with ThreadPoolExecutor(max_workers=16) as pool:
            jobs = []
            for vendor in dict.fromkeys(args.sources):
                for i in range(args.lanes):
                    indices = range(args.start + i, args.start + args.count, args.lanes)
                    jobs.append(pool.submit(lane, args, network, len(jobs), vendor, indices))
            invalid = sum(job.result() for job in jobs)
    finally:
        docker("network", "rm", network)
    if invalid:
        raise SystemExit(f"{invalid} import or check failures")


if __name__ == "__main__":
    main()
