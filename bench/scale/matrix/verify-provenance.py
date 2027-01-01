#!/usr/bin/env python3
import json
import re
import sys
from pathlib import Path

HASH = re.compile(r"[0-9a-f]{64}")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
COMMON = {
    "bench/scale/provenance.sh",
    "bench/scale/matrix/run-matrix.sh",
    "bench/scale/matrix/verify-provenance.py",
    "bench/scale/matrix/rss-sampler.sh",
    "bench/scale/host-quiet.sh",
    "tests/soak/host-lock.sh",
}
GENERATORS = {
    "rustbgpd": "bench/scale/reloadstall/gen-scenario.py",
    "bird": "bench/scale/reloadstall/gen-bird-scenario.py",
    "openbgpd": "bench/scale/reloadstall/gen-obgpd-scenario.py",
    "gobgp": "bench/scale/reloadstall/gen-gobgp-scenario.py",
}
COMPETITOR_GENERATIONS = {
    "historical": {
        "bird": "bird:3.3.1",
        "openbgpd": "openbgpd/openbgpd:9.1",
    },
    "current": {
        "bird": "bird:v3.3.3-m101",
        "openbgpd": "openbgpd/openbgpd@sha256:8f4b44f25796beaecb72ab7f099a3914961ac444a9de094ffca6a4614e741412",
    },
    "rerun": {
        "bird": "localhost/rustbgpd-rerun/bird:3.4.1",
        "openbgpd": "openbgpd/openbgpd@sha256:8f4b44f25796beaecb72ab7f099a3914961ac444a9de094ffca6a4614e741412",
        "gobgp": "localhost/rustbgpd-rerun/gobgp:4.13.0",
    },
}
# Offline only: published v0.74.0 and v0.75.0 receipts used BIRD 3.3.2
# with OpenBGPD 9.2 or 9.3, and the rerun kit first built GoBGP 4.12.0. Live
# runs and resumes require the runner's own reference.
PRIOR = {
    "current": {
        "bird": "bird:v3.3.2-m101",
        "openbgpd": "openbgpd/openbgpd@sha256:b2e94bd1538102a89cff96867993eabb6dbb27720de4ab7b588860880e3e3bf9",
    },
    "rerun": {
        "gobgp": "localhost/rustbgpd-rerun/gobgp:4.12.0",
    },
}

INPUT_KEYS = {
    "N_PEERS", "TOTAL_PREFIXES", "PORT", "RELOADS", "CONTROL_SECS",
    "CHANGED_PEERS", "FLAPSTORM", "BIRD_THREADS", "PROBE_PREFIXES",
}
# Recorded only when set, so earlier receipts keep their exact inputs.
OPTIONAL_INPUT_KEYS = {"FLAP_ROUNDS", "RSS_LIMIT_GIB", "HARNESS_TIMEOUT_SECS", "MATRIX_SMOKE"}

def fail(message):
    raise ValueError(message)

def hashed_map(value, expected):
    if not isinstance(value, dict) or set(value) != expected:
        fail("wrong source hash roster")
    if not all(isinstance(v, str) and HASH.fullmatch(v) for v in value.values()):
        fail("malformed source hash")

def verify(path, expected_cell, competitor_generation="historical", live=False):
    if competitor_generation not in COMPETITOR_GENERATIONS:
        fail("unknown competitor generation")
    data = json.loads(Path(path).read_text())
    if set(data) != {"schema", "cell", "git", "toolchain", "host", "sources", "workload"} or type(data["schema"]) is not int or data["schema"] not in (1, 2):
        fail("wrong provenance schema")
    cell = data["cell"]
    if cell not in GENERATORS:
        fail("unknown cell")
    if cell != expected_cell:
        fail("provenance cell does not match requested cell")
    git = data["git"]
    if set(git) != {"commit", "tree", "dirty"} or not re.fullmatch(r"[0-9a-f]{40}", git["commit"]) or not re.fullmatch(r"[0-9a-f]{40}", git["tree"]) or not isinstance(git["dirty"], bool):
        fail("malformed git identity")
    if not isinstance(data["toolchain"], str) or not data["toolchain"] or not isinstance(data["host"], str) or not data["host"]:
        fail("missing toolchain or host")
    sources = data["sources"]
    if set(sources) != {"common", "generator", "reloadstall"}:
        fail("wrong source fields")
    if not isinstance(data["workload"], dict):
        fail("malformed workload identity")
    common = COMMON.copy()
    inputs = data["workload"].get("inputs", {})
    if not isinstance(inputs, dict):
        fail("malformed workload inputs")
    if inputs.get("RELOADSTALL_MEMBERSHIP_CHURN") == "1":
        if cell != "rustbgpd":
            fail("membership churn only supports rustbgpd")
        common.add("bench/scale/reloadstall/membership_churn.py")
    if live or (isinstance(sources["common"], dict) and "bench/scale/cgroup-memory.sh" in sources["common"]):
        common.add("bench/scale/cgroup-memory.sh")
    hashed_map(sources["common"], common)
    hashed_map(sources["generator"], {GENERATORS[cell]})
    if set(sources["reloadstall"]) != {"path", "sha256"} or sources["reloadstall"]["path"] not in {"bench/scale/target/release/reloadstall", "target/scale/reloadstall"} or not HASH.fullmatch(sources["reloadstall"]["sha256"]):
        fail("malformed reloadstall identity")
    if not isinstance(data["workload"], dict):
        fail("malformed workload identity")
    workload = data["workload"].copy()
    # Historical receipts remain valid offline; live resume additionally requires
    # exact equality with the runner's current effective workload inputs.
    if "inputs" in workload:
        inputs = workload.pop("inputs")
        if not isinstance(inputs, dict) or not INPUT_KEYS <= inputs.keys():
            fail("missing workload input fields")
        if any(not isinstance(v, str) or (k not in INPUT_KEYS | OPTIONAL_INPUT_KEYS and not k.startswith(("GEN_", "RELOADSTALL_"))) for k, v in inputs.items()):
            fail("malformed workload inputs")
    if cell == "rustbgpd":
        if set(workload) != {"binary", "sha256"} or workload["binary"] != "target/release/rustbgpd" or not HASH.fullmatch(workload["sha256"]):
            fail("malformed rustbgpd workload")
    elif set(workload) != {"image_ref", "image_id"} or not workload["image_ref"] or workload["image_ref"] not in {COMPETITOR_GENERATIONS[competitor_generation].get(cell), None if live else PRIOR.get(competitor_generation, {}).get(cell)} or not IMAGE.fullmatch(workload["image_id"]):
        fail("malformed competitor workload")

if __name__ == "__main__":
    try:
        if len(sys.argv) not in {3, 4, 5} or sys.argv[2] not in GENERATORS or (len(sys.argv) == 5 and sys.argv[4] != "--live"):
            fail("usage: verify-provenance.py PROVENANCE_JSON EXPECTED_CELL [historical|current|rerun [--live]]")
        verify(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) >= 4 else "historical", live=len(sys.argv) == 5)
    except (OSError, ValueError, json.JSONDecodeError, KeyError, TypeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
