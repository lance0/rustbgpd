"""Local candidate prerequisites. Never pull images or invoke toolchain installers."""

import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
from shutil import which
import socket
import subprocess
import tempfile
import tomllib

ROOT = Path.cwd()
SRV6_RUNTIME = os.getenv("RB_IMAGE") or "frr-run:trixie-10.7.1"
UV_ROW_PACKAGES = {
    "write-recovery": ("grpcio-tools==1.86.1", "googleapis-common-protos==1.76.0"),
    "documented-limits": ("grpcio-tools==1.86.1", "googleapis-common-protos==1.76.0"),
    "reload-matrix": ("grpcio-tools==1.86.1", "tomli-w==1.2.0"),
    "everything-on": ("grpcio-tools==1.86.1",),
    "observer-histories": ("grpcio-tools==1.86.1",),
}
UV_ROWS = set(UV_ROW_PACKAGES)


def _run(argv, seconds=3):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=seconds)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return done.returncode, (done.stdout + done.stderr).strip()


def module_available(module):
    try:
        return importlib.util.find_spec(module) is not None
    except ImportError:
        return False


def disk_free_gb(path):
    return shutil.disk_usage(path).free / 2**30


def model_problems(selected):
    if not any(name.startswith("check-") and name != "check-model-functions" for name in selected):
        return
    recipes = re.findall(r"^(check-[\w-]+):\n    (?:bash|python3) (formal/\S+/check\S*)$",
                         (ROOT / "justfile").read_text(), re.M)
    scripts = [ROOT / path for name, path in recipes if name in selected]
    text = "\n".join(path.read_text() for path in scripts)
    # Recipes append ~/.elan/bin. Check the installed pin, not just the
    # launcher: invoking an elan proxy can download a missing toolchain.
    elan = Path.home() / ".elan/bin"
    for marker, tool in (("lake build", "lake"), ("run_lean", "lean")):
        if marker not in text:
            continue
        binary = Path(which(tool) or elan / tool)
        if not os.access(binary, os.X_OK):
            yield f"missing Lean tool: {tool} (install elan)"
            continue
        if (binary.parent / "elan").exists() and binary.samefile(binary.parent / "elan"):
            home = Path(os.getenv("ELAN_HOME", Path.home() / ".elan"))
            pins = {p.with_name("lean-toolchain") for p in scripts if p.with_name("lean-toolchain").exists()}
            for pin in {p.read_text().strip() for p in pins}:
                folder = pin.replace("/", "--").replace(":", "---")
                if not (home / "toolchains" / folder / "bin" / tool).is_file():
                    yield f"missing Lean toolchain: {pin} ({tool})"
    if "tlc.sh" in text:
        if not which("java"):
            yield "missing tool: java (needed by TLC)"
        config = dict(re.findall(r"^(version|sha)=(\S+)$", (ROOT / "formal/tlc.sh").read_text(), re.M))
        cache = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local/share") / "rustbgpd"
        jar = Path(os.getenv("TLA2TOOLS_JAR") or cache / f"tla2tools-{config['version']}.jar")
        if not jar.is_file():
            yield f"missing TLC jar: {jar} (set TLA2TOOLS_JAR)"
        else:
            with jar.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != config["sha"]:
                    yield f"TLC jar SHA-256 mismatch: {jar}"
    if "check-kani" in selected:
        version = re.findall(r'^VERSION = "([^"]+)"$', text, re.M)[0]
        launcher = which("cargo-kani")
        # cargo kani can initiate setup. Read Cargo's install receipt instead.
        receipt = Path(launcher).parent.parent / ".crates.toml" if launcher else None
        if not receipt or not receipt.is_file() or not any(
                key.startswith(f"kani-verifier {version} ") for key in tomllib.loads(receipt.read_text())["v1"]):
            yield f"missing cargo-kani {version} installation on PATH"
        if not (Path.home() / f".kani/kani-{version}/bin/kani-driver").is_file():
            yield f"missing Kani {version} setup"


def docker_problems(selected, images):
    if not images and "host-and-network-trouble" not in selected:
        return
    if not which("docker"):
        yield "missing tool: docker"
        return
    rc, ids = _run(["docker", "network", "ls", "-q"])
    if rc or not ids:
        yield "docker daemon not reachable"
        return
    lane = os.getenv("LANE")
    reserved = []
    if any(name.startswith(("tables-", "sessions-")) or name == "clear-f" for name in selected):
        reserved.extend(("10.234.127.0/24", "fd42:1234::/64"))
    if selected & {"exchange-filters", "exchange-features"}:
        reserved.extend((f"10.77.{lane or 1}.0/24", f"fd77:{lane or 1}::/64"))
    if "reflector-features" in selected:
        reserved.append(f"10.88.{lane or 77}.0/24")
    wanted = [ipaddress.ip_network(subnet) for subnet in reserved]
    rc, networks = _run(["docker", "network", "inspect", *ids.split()])
    if rc:
        yield "could not inspect Docker networks"
    else:
        for network in json.loads(networks):
            name = network["Name"]
            if network.get("Containers") and (name.startswith("clab") or any(
                    c["Name"].startswith("clab-") for c in network["Containers"].values())):
                yield f"containerlab network in use: {name}"
            for config in network["IPAM"].get("Config") or []:
                if config.get("Subnet") and any(ipaddress.ip_network(config['Subnet']).overlaps(net) for net in wanted):
                    yield f"Docker network {name} occupies {config['Subnet']}"
    if images:
        rc, detail = _run(["docker", "image", "inspect", "--format", "{{.Id}}", *sorted(images)])
        if rc:
            yield "image inspection failed: " + "; ".join(line for line in detail.splitlines() if not line.startswith("sha256:"))
        elif SRV6_RUNTIME in images:
            tools = ["ip", "tcpdump"]
            if "srv6-usid-frr" in selected:
                tools.append("tshark")
            rc, detail = _run(["docker", "run", "--rm", "--pull", "never", "--network", "none",
                               "--entrypoint", "sh", SRV6_RUNTIME, "-ec",
                               'for tool do command -v "$tool" || { echo "missing $tool"; exit 1; }; done',
                               "sh", *tools], seconds=15)
            if rc:
                yield f"SRv6 runtime {SRV6_RUNTIME}: {detail}"


def port_problems(selected):
    # These labs use a PID-specific loopback IP. Probe the same range to
    # catch wildcard listeners, not unrelated services on 127.0.0.1.
    host = str(ipaddress.IPv4Address(0x7f800000 + os.getpid()))
    for row in sorted(selected & {"everything-on", "observer-histories", "rtr-md5"}):
        if row == "rtr-md5":
            bgp = os.getenv("BGP_PORT") or "11179"
            endpoints = [("0.0.0.0", os.getenv("RTR_PORT") or "13323"),
                         ("127.0.0.1", os.getenv("METRICS_PORT") or "19179"),
                         ("0.0.0.0", bgp), ("::", bgp)]
        else:
            endpoints = [(host, port) for port in (1179, 9179, 11019, 3323, 3324)]
            if row == "observer-histories":
                endpoints.append((host, 11020))
        for address, port in endpoints:
            family = socket.AF_INET6 if address == "::" else socket.AF_INET
            try:
                with socket.socket(family, socket.SOCK_STREAM) as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if family == socket.AF_INET6:
                        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    probe.bind((address, int(port)))
            except (OSError, ValueError, OverflowError) as exc:
                yield f"{row} needs TCP {port} on {address}: {exc}"


def problems(selected, images):
    issues = list(port_problems(selected))
    tools = {"git"}
    if "build" in selected:
        tools.update(("cargo", "rustc", "cc", "protoc", "jq"))
        if os.environ.get("PYTHONOPTIMIZE") or not __debug__:
            issues.append("PYTHONOPTIMIZE is set; lab assertions require normal Python")
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
        if manifest.get("profile", {}).get("ci", {}).get("inherits") != "release":
            issues.append("Cargo profile ci must inherit release in Cargo.toml")
        if "library-crates" in selected:
            msrv = manifest["workspace"]["package"]["rust-version"] + ".0"
            rc, installed = _run(["rustup", "toolchain", "list"])
            if rc or not any(line.startswith(msrv + "-") for line in installed.splitlines()):
                issues.append(f"missing Rust toolchain {msrv}")
    if any(name.startswith("check-") for name in selected):
        tools.add("just")
        justfile = ROOT / "justfile"
        if justfile.is_file():
            recipes = re.findall(
                r"^(check-[\w-]+):\n    (?:bash|python3) (formal/\S+/check\S*)$",
                justfile.read_text(), re.M)
            if any(re.search(r"\bcargo\b", (ROOT / path).read_text())
                   for name, path in recipes if name in selected):
                tools.add("cargo")
    for row, tool in (("package-install", "gh"), ("histories", "grpcurl"), ("rtr-md5", "curl"),
                      ("host-and-network-trouble", "grpc_python_plugin")):
        if row in selected:
            tools.add(tool)
    if selected & {"operators-at-once", "flowspec-controller", "flowspec-histories"}:
        for module in ("grpc", "grpc_tools", "google.rpc"):
            if not module_available(module):
                issues.append(f"missing Python module: {module}")
    if selected & {"vrf-neighbors", "networks-frr", "fib-recursive-next-hops"}:
        tools.update(("python3", "timeout", "awk", "realpath", "od", "tr"))
    if selected & {"vrf-neighbors", "fib-netns"} and not Path("/proc/sys/net/vrf/strict_mode").exists():
        issues.append("VRF tests require Linux VRF support")
    srv6 = {row for row in selected if row.startswith("srv6-")}
    if srv6:
        if srv6 - {"srv6-netns"}:
            tools.update(("ping", "timeout", "od", "tr", "realpath"))
        for knob in ("/proc/sys/net/vrf/strict_mode", "/proc/sys/net/ipv6/conf/all/seg6_enabled"):
            if not Path(knob).exists():
                issues.append(f"SRv6 requires kernel support: missing {knob}")
    if "monitoring" in selected and not module_available("yaml"):
        issues.append("missing Python module: yaml")
    if selected & UV_ROWS:
        tools.update(("uv", "python3.12"))
    missing = {tool for tool in tools if not which(tool)}
    issues.extend(f"missing tool: {tool}" for tool in sorted(missing))
    if selected & UV_ROWS and not ({"uv", "python3.12"} & missing):
        packages = sorted({package for name in selected & UV_ROWS
                           for package in UV_ROW_PACKAGES[name]})
        try:
            with tempfile.TemporaryDirectory() as target:
                rc, text = _run(["uv", "pip", "install", "--offline", "--dry-run", "--no-python-downloads",
                                 "--python", "3.12", "--target", target, *packages])
            if rc:
                issues.append(f"uv offline cache is incomplete for Python 3.12: {text.splitlines()[0] if text else 'unknown error'}")
        except OSError as exc:
            issues.append(f"cannot check uv offline cache: {exc}")
    for check, args in ((model_problems, (selected,)), (docker_problems, (selected, images))):
        try:
            issues.extend(check(*args))
        except (OSError, ValueError, KeyError, IndexError) as exc:
            issues.append(f"cannot check prerequisites: {exc}")
    checked = set()
    for find in (lambda: "/tmp", tempfile.gettempdir, Path.cwd):
        try:
            path = Path(find())
            device = path.stat().st_dev
            if device in checked:
                continue
            checked.add(device)
            free = disk_free_gb(path)
            if free < 10:
                issues.append(f"low disk space: {free:.1f} GB free at {path}, need 10 GB")
        except OSError as exc:
            issues.append(f"cannot check disk space: {exc}")
    return issues
