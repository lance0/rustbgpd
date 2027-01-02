#!/usr/bin/env python3
"""Check the clean candidate at the current repository root (Linux, Python 3.11+).

Use a fresh output directory outside the checkout. CANDIDATE_PREFIX prefixes
check commands (each Java invocation for TLC-only recipes). CANDIDATE_CARGO_PREFIX
replaces it for Cargo, including inside formal recipes. Preload the images
shown by --list. Exit 0 means all selected checks passed, 1 a failure,
2 invalid input and 3 incomplete. Only a full verdict qualifies a commit.
"""

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import uuid

from candidate_preflight import SRV6_RUNTIME

HERE = Path(__file__).resolve().parent
SHOWS_WORK = runpy.run_path(str(HERE.parents[1] / "scripts/run-formal-models.py"))["shows_work"]
PY = [sys.executable, "-B"]
OLD = ("0.80.0", "0.85.0", "0.88.0", "0.89.1", "0.90.4")
COMPARE = Path("tests/interop/daemon-comparison/compare.py")
PREFIX = shlex.split(os.getenv("CANDIDATE_PREFIX", ""))
CARGO = shlex.split(os.environ["CANDIDATE_CARGO_PREFIX"]) if "CANDIDATE_CARGO_PREFIX" in os.environ else PREFIX
# A job started in the background by a script ignores SIGINT, and so would the
# checks. They need it to clean up when they are stopped.
signal.signal(signal.SIGINT, signal.default_int_handler)

UNITTEST = """\
import sys, unittest

module, results = sys.argv[1], sys.argv[2]
loader = unittest.TestLoader()
if patterns := sys.argv[3:]:
    loader.testNamePatterns = [f"*{pattern}*" for pattern in patterns]
suite = loader.loadTestsFromName(module)
with open(results, "w") as log:
    class Result(unittest.TextTestResult):
        def addSuccess(self, test):
            super().addSuccess(test)
            log.write(f"ok {test.id()}\\n")
    result = unittest.TextTestRunner(verbosity=2, resultclass=Result).run(suite)
sys.exit(not result.wasSuccessful())
"""


def output(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def clean(commit):
    if output("git", "rev-parse", "HEAD") != commit or output("git", "rev-parse", "--show-prefix"):
        raise ValueError(f"run from the root of the checkout at {commit} (full SHA required)")
    if HERE.parents[1] != Path.cwd():
        raise ValueError(f"use the candidate's own tests/release/candidate.py, not {HERE}")
    if changes := output("git", "status", "--porcelain", "--untracked-files=all"):
        raise ValueError(f"dirty candidate: {changes.splitlines()[0]}")


def run(log, argv, *, seconds=865, cwd=None, env=None, prefix=PREFIX):
    cmd = [*(CARGO if argv[0] == "cargo" else prefix), *map(str, argv)]
    with log.open("w") as stream:
        print("+", shlex.join(cmd), file=stream, flush=True)
        with subprocess.Popen(cmd, stdout=stream, stderr=subprocess.STDOUT, cwd=cwd,
                              env=env, start_new_session=True) as proc:
            try:
                status = proc.wait(timeout=seconds)
            except BaseException as exc:
                # Let Python finally blocks and shell EXIT traps remove owned
                # containers first. Model scripts can start more process groups.
                subprocess.run(["pkill", "-INT", "-s", str(proc.pid)], check=False)
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    pass
                subprocess.run(["pkill", "-KILL", "-s", str(proc.pid)], check=False)
                if isinstance(exc, subprocess.TimeoutExpired):
                    raise ValueError(f"timeout after {seconds}s: {log.name}") from exc
                raise
    text = log.read_text(errors="replace")
    if status:
        raise ValueError(f"exit {status}: {log.name}: {text.splitlines()[-1][:200]}")
    return text


def require(text, pattern, label):
    if not re.search(pattern, text, re.M):
        raise ValueError(f"no completed {label}")


def test_results(path):
    # The test runner writes its own result file, apart from test stdout.
    return set(re.findall(r"^ok (\S+)$", path.read_text(), re.M))


def python_contract(log, module, names, cwd=None):
    results = log.with_suffix(".results")
    run(log, [*PY, "-c", UNITTEST, module, str(results), *sorted(names)], cwd=cwd)
    return {name.removeprefix(module + ".") for name in test_results(results)}


def require_count(text, pattern, label, minimum):
    match = re.search(pattern, text, re.M)
    if not match:
        raise ValueError(f"no completed {label}")
    count = int(match.group(1))
    if count < minimum:
        raise ValueError(f"{label}: {count} is below {minimum}")


def require_cases(text, inventory, passed, label):
    declared = re.findall(rf"^{inventory} cases: (.+)$", text, re.M)
    expected = declared[0].split() if len(declared) == 1 else []
    if not expected or len(set(expected)) != len(expected) or sorted(expected) != sorted(passed):
        raise ValueError(f"incomplete {label}")


def promises():
    tests = defaultdict(set)
    rows = set()
    for line in (HERE / "promises.md").read_text().splitlines():
        if line.startswith("| ") and line[2].isdigit():
            number, _, names = map(str.strip, line.strip("|").split("|"))
            for entry in names.split("<br>"):
                target, test = entry.strip(" `").split()
                tests[target].add(test)
            if number in rows:
                raise ValueError(f"duplicate promise {number}")
            rows.add(number)
    sizes = (14, 8, 37, 23, 7, 19, 16, 18, 7, 5)
    expected = {f"{area}.{i+1}" for area, n in enumerate(sizes, 1) for i in range(n)}
    if rows != expected:
        raise ValueError(f"promise table mismatch: {sorted(rows ^ expected)}")
    return tests, len(rows)


# Release checks beyond the v1 promises. Keep the target with each test so
# Cargo builds it once, even when a lab and a promise share an executable.
FEATURE_TESTS = {
    "rustbgpd:bin:rustbgpd": {
        "a_vrf_remembers_its_own_forwarding_loss",
        "a_neighbor_of_a_vrf_without_a_rib_reaches_no_table",
        "a_full_vrf_rib_delays_no_other_table",
        "loss_requires_two_hundred_ms_and_recovery_about_five_seconds",
        "reader_failure_preserves_last_answer_without_renewing_its_age",
        "qualified_underlay_needs_a_usable_non_bgp_cover_at_the_watched_length",
        "main_table_names_all_missing_settings_at_once",
        "fib_tables_resolve_via_table_change_is_hot_applied_and_transactional",
        "reload_applies_srv6_enable_and_disable_without_sessions",
        "reload_applies_srv6_live_bindings_without_restart",
        "reload_pins_srv6_underlay_device_and_reports_it_on_a_second_reload",
        "srv6_locator_layout_change_is_live_and_new_vrf_uses_new_prefix",
        "srv6_locator_reassignment_is_live",
        "an_abort_takes_back_a_mixed_edit",
        "a_timeout_takes_back_a_mixed_edit",
        "a_refused_save_takes_back_a_mixed_edit",
    },
    "rustbgpd-rib:lib": {
        "next_hop_order_precedes_retention_and_validation",
        "next_hop_vpn_rank_preserves_labels_and_sole_down_exports",
        "next_hop_orr_add_path_limit_omits_the_closest_down_exit",
        "post_live_unicast_and_policy_withdrawal_emit_post_policy_attributes",
        "post_vpn_announce_and_withdraw_carry_path_id",
    },
    "rustbgpd-bmp:lib": {
        "live_unchanged_collector_keeps_connection_and_sibling_gets_nothing",
        "live_collector_connected_gauge_and_status_follow_live_changes",
        "rib_in_post_route_monitoring_reaches_only_post_collectors_with_l_flag",
    },
    "rustbgpd-api:lib": {"next_hops_cross_empty_filtered_page"},
    "rustbgpctl:test:nexthop": {
        "nexthop_follows_pages_and_keeps_resolver_tables_in_json",
        "nexthop_shows_disabled_tracking_and_lists_recursive_entries",
        "nexthop_rejects_a_repeated_page_token",
    },
    "rustbgpctl:test:config_import": {
        "frr_network_becomes_a_networks_entry",
        "frr_bmp_targets_translate",
        "frr_rpki_caches_translate",
        "frr_bfd_follows_the_session_that_frr_starts",
        "frr_mixed_transports_and_interface_overrides_do_not_inherit_the_wrong_bind",
    },
    "rustbgpd:test:config_import_emitted_check": {"new_import_mappings_pass_strict_check"},
    "py:test_check_release_install_contract": {
        "test_openrc_service_runs_every_command_as_the_daemon",
        "test_destructive_mutations_fail",
        "test_tarball_failure_branches_must_exit",
    },
}


def build(root, tests, binaries):
    # Integration targets make Cargo emit both real executables alongside
    # the test harnesses. Use this invocation's artifacts, never a target glob.
    targets = [key.split(":") for key in tests if not key.startswith("py:") and key != "inventory"]
    args = ["cargo", "test", "--locked", "--no-run", "--message-format=json-render-diagnostics"]
    for package in sorted({parts[0] for parts in targets}):
        args.extend(["-p", package])
    for flags in sorted({tuple(["--" + kind, *name]) for _, kind, *name in targets}):
        args.extend(flags)
    for line in run(root / "build.log", args).splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        if item.get("reason") != "compiler-artifact" or not item["executable"]:
            continue
        target = item["target"]
        kind, name = target["kind"][0], target["name"]
        if item["profile"]["test"]:
            package = tomllib.loads(Path(item["manifest_path"]).read_text())["package"]["name"]
            key = f"{package}:{kind}" + ("" if kind == "lib" else f":{name}")
        elif kind == "bin":
            key = name
        else:
            continue
        binaries[key] = (Path(item["executable"]), Path(item["manifest_path"]).parent)
    for name in ("rustbgpd", "rbgp"):
        if name not in binaries or not binaries[name][0].is_file():
            raise ValueError(f"missing build artifact: {name}")
    return "rustbgpd, rbgp and test executables"


def contract_review():
    text = "docs/reference/v1-stable-contract.md"
    if output("git", "hash-object", text) not in (HERE / "promises.md").read_text():
        return [f"{text} changed: review promises.md, then record the new hash there"]
    return []


def contract(root, tests, count, binaries):
    result = named_tests(root, tests, binaries, contract_review())
    return f"{count} promises, {result}"


def named_tests(root, tests, binaries, errors):
    for target, names in tests.items():
        log = root / (target.replace(":", "-") + ".log")
        try:
            if target == "inventory":
                text = run(log, [*PY, "scripts/check-v1-stable-surface.py"])
                require(text, "^v1 stable-surface inventory: OK$", "inventory check")
                passed = {"check-v1-stable-surface.py"}
            elif target.startswith("py:"):
                module = "scripts." + target.split(":")[1]
                passed = python_contract(log, module, names)
            else:
                path, cwd = binaries[target]
                with tempfile.TemporaryDirectory() as tmp:
                    listing = run(log.with_suffix(".list"), [path, "--list"], cwd=cwd)
                    available = re.findall(r"^(\S+): test$", listing, re.M)
                    exact = []
                    for name in sorted(names):
                        hits = [test for test in available if test == name or test.endswith("::" + name)]
                        if len(hits) != 1:
                            errors.append(f"{target}: {len(hits)} matches for {name}")
                        else:
                            exact.extend(hits)
                    if not exact:
                        continue
                    results = Path(tmp) / "results"
                    run(log, [path, "--test-threads=1", "--logfile", results, "--exact", *exact],
                        cwd=cwd, env=tool_environment(tmp, "cargo", CARGO))
                    passed = test_results(results)
            for name in sorted(names):
                if not any(test == name or test.endswith(("::" + name, "." + name)) for test in passed):
                    errors.append(f"{target}: no pass for {name}")
        except (ValueError, OSError, KeyError) as exc:
            errors.append(f"{target}: {exc}")
    (root / "contract.log").write_text("\n".join(errors))
    if errors:
        raise ValueError(f"{errors[0]} (see contract.log)")
    return f"{sum(map(len, tests.values()))} named tests"


@contextmanager
def socket_work(root, name):
    # The output directory can have shared ancestors or exceed AF_UNIX's
    # path limit. Start daemons only in a short private tree.
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        work = Path(tmp) / name
        try:
            yield work
        finally:
            if work.exists():
                shutil.move(work, root / name)


def histories(root, folder):
    with socket_work(root, "history") as work:
        text = run(root / "histories.log", [*PY, "tests/support/config_histories.py", "--bin", folder,
                                            "--work", work, "--grpc-edits", "--count", "12"])
    require(text, r"^12 histories, 0 with findings,", "histories")
    require(text, r"^\s*[1-9]\d* gRPC \w+ ok$", "gRPC edits")
    return "12 histories with gRPC edits"


def image(ref, images):
    item, = json.loads(output("docker", "image", "inspect", ref))
    images[ref] = item["Id"]
    return item


@contextmanager
def release_binaries(version, images):
    ref = f"ghcr.io/lance0/rustbgpd:{version}"
    item = image(ref, images)
    tag = output("git", "rev-parse", f"refs/tags/v{version}^{{commit}}")
    if item["Config"]["Labels"]["org.opencontainers.image.revision"] != tag:
        raise ValueError(f"{ref} does not match v{version}")
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        old = Path(tmp)
        # A timed-out client can leave a created container without returning
        # its ID. Never infer ownership from an image tag or creation time.
        owner = f"rustbgpd.release-check={uuid.uuid4()}"
        try:
            container = output("docker", "create", "--label", owner, item["Id"])
        except subprocess.TimeoutExpired:
            ids = output("docker", "ps", "-aq", "--no-trunc", "--filter", f"label={owner}").split()
            if ids:
                output("docker", "rm", "-v", *ids)
            raise
        try:
            for binary in ("rustbgpd", "rbgp"):
                output("docker", "cp", f"{container}:/usr/local/bin/{binary}", str(old))
                if (found := output(str(old / binary), "--version")) != f"{binary} {version}":
                    raise ValueError(f"{ref} contains {found}")
        finally:
            output("docker", "rm", "-v", container)
        yield old


def upgrade(root, folder, version, images):
    with release_binaries(version, images) as old, socket_work(root, f"v{version}") as work:
        text = run(root / f"upgrade-{version}.log", [*PY, HERE / "upgrade.py", "--old", old,
                                                    "--bin", folder, "--work", work])
    require(text, "^PASS old -> candidate -> old$", "round trip")
    return f"v{version} -> candidate -> v{version}"


def upgrade_history(root, folder, images):
    with (release_binaries(OLD[0], images) as old, release_binaries(OLD[-1], images) as middle,
          socket_work(root, "upgrade-history") as work):
        text = run(root / "upgrade-history.log", [*PY, HERE / "upgrade_history.py", "--old", old,
                   "--middle", middle, "--bin", folder, "--work", work, "--seed", "1"])
    require(text, r"^PASS seed=1 rows=[1-9]\d*$", "staged upgrade and rollback")
    return f"jump and staged via v{OLD[-1]} from v{OLD[0]}"


def comparison_images():
    sys.path.insert(0, str(COMPARE.parent.resolve()))
    try:
        return runpy.run_path(str(COMPARE))["IMAGES"]
    finally:
        sys.path.pop(0)


def compare(root, binary, role, mode, images):
    name = f"{mode}-{role}"
    session = mode == "sessions"
    for peer, (ref, _) in comparison_images().items():
        if role != "vpn" or not peer.startswith("bird"):
            image(ref, images)
    image("python:3.12-slim", images)
    args = [*PY, COMPARE, role, "--binary", binary, "--strict"]
    if session:
        # Clear F, returning peer, policy reload and LLGR respectively.
        seed = {"rr": 52003, "rs": 52006, "add": 52008, "vpn": 52005}.get(role, 52000)
        args.extend(["--sessions", "--seed", str(seed)])
    with comparison_work(root, name) as path:
        text = run(root / f"{name}.log", [*args, path], seconds=480)
    require(text, r"^lane 0: 1 histories complete, \d+ known, 0 unexpected differences$", name)
    return "1 history, no unexpected differences"


@contextmanager
def comparison_work(root, name):
    # The session driver binds <lane>/control under its output directory.
    with socket_work(root, name) as path:
        comparison = path / "comparison" if name == "clear-f" else path
        try:
            yield path
        finally:
            # Forced termination can bypass the driver's own cleanup.
            marker = comparison / "network"
            if marker.exists():
                network = marker.read_text().strip()
                if re.fullmatch(r"bgp-diff-[0-9a-f]{10}", network):
                    ids = output("docker", "ps", "-aq", "--filter", f"network={network}").split()
                    if ids:
                        output("docker", "rm", "-f", *ids)
                    if output("docker", "network", "ls", "-q", "--filter", f"name=^{network}$"):
                        output("docker", "network", "rm", network)
            for control in comparison.glob("*/control"):
                if control.is_socket():
                    control.unlink()


# Each driver must both exit successfully and report work. These run serially:
# some need fixed subnets, and several observe restart and expiry deadlines.
INTEROP = Path("tests/interop")
# tests/interop/observer-histories/observe.py runs seeds 1-4. Each runs the
# full 41-event matrix plus reconnect (seed 1), restart (seed 2) and 4 random
# events. Every event settles once; each history also settles at startup and
# inside gr, gr7 and late-evpn (twice), and seed 1's lag loop settles 27 times.
# A slower machine can only add quiet points between those required settles.
OBSERVER_QUIET_FLOOR = 4 * 41 + 2 + 4 * 4 + 4 * 5 + 27
# invalid_cases() in tests/interop/flowspec-histories/run.py has 111 entries.
FLOW_SPEC_INVALID_FLOOR = 111
SRV6_LABS = ("srv6-vpn-edge-frr", "srv6-vpn-edge-rr", "srv6-usid-frr", "srv6-packed")
NETNS_TESTS = {"srv6": ("srv6_inner", "forwarded_inner"), "vrf_routes": ("vrf_routes_inner",),
               "replaced_vrf": ("srv6_edge::tests::netns_replaced_vrf_inner",),
               "locator_change": ("srv6_edge::imports::tests::netns_locator_change_inner",)}
FIB_TESTS = tuple("fib_runtime::tests::" + name for name in (
    "netns_vrf_route_waits_for_a_gateway_inside_the_vrf",
    "netns_general_unicast_fib_finds_a_source_in_a_vrf",
    "netns_general_unicast_fib_preferred_source_follows_the_address",
    "netns_general_unicast_fib_main_table_history_leaves_other_rows_alone",
    "netns_general_unicast_fib_main_table_keeps_the_neighbor_reachable",
    "netns_general_unicast_fib_main_table_has_one_writer",
    "main_protection::netns_main_table_keeps_the_paths_of_neighbors_and_next_hops",
    "recursive::netns_recursive_next_hops",
    "recursive::netns_recursive_refused_edit_still_follows_the_kernel",
    "recursive::netns_recursive_own_cover_and_exact_links",
    "recursive::netns_recursive_main_table_gives_way_during_group_changes",
    "recursive::netns_tracking_route_and_link_wakes",
))
NETNS_IMAGE = os.getenv("IMAGE_TAG") or "rustbgpd-netns-tests:latest"
LABS = {
    "vrf-neighbors": (["bash", INTEROP / "scripts/lab-vrf-neighbors.sh"], r"^(\d+) checks passed$"),
    "networks-frr": (["bash", INTEROP / "scripts/lab-networks-frr.sh"], r"^(\d+) checks passed; artifacts in .+$"),
    "fib-recursive-next-hops": (["bash", INTEROP / "scripts/lab-fib-recursive-next-hops.sh"],
                                r"^(initial|moved): 10000 routes via (\S+), \d+ ms since observing OSPF route$"),
    "srv6-netns": (["bash", "crates/evpn-linux/tests/docker/run-netns-tests.sh"], r"^test {} \.\.\. ok$"),
    **{name: (["bash", INTEROP / f"scripts/lab-{name}.sh"], r"^ALL PASS \([1-9]\d* checks\); artifacts: .+$")
       for name in SRV6_LABS},
    "write-recovery": (["bash", HERE / "write-recovery.sh"], r"^(\w+) points [1-9]\d* trials [1-9]\d* failures 0$"),
    "rrtransport": (["cargo", "run", "--locked", "-p", "rrtransport", "--", "smoke"],
                    r"rrtransport smoke: sessions=2 groups=1 injected=100 "),
    "clear-f": ([*PY, COMPARE.with_name("check_clear_f.py")],
                r"^Both observers retained A-D at loss and removed it on reconnect before EOR\.$"),
    "everything-on": (["bash", INTEROP / "everything-on/run.sh"],
                      r'^[{]"seed": 1, "steps": 100, '),
    "observer-histories": (["bash", INTEROP / "everything-on/run.sh", "--observers"],
                           r"^PASS observer histories=4 quiet_points=(\d+) lag=1$"),
    "operators-at-once": ([*PY, INTEROP / "operators-at-once/run.py", "--count", "32", "--jobs", "2"],
                          r"^PASS histories=32 "),
    "flowspec-controller": ([*PY, INTEROP / "flowspec-controller/run.py", "--count", "10"],
                            r"^PASS seed=9 steps=[1-9]\d* "),
    "flowspec-histories": ([*PY, INTEROP / "flowspec-histories/run.py", "--short"],
                           r"^PASS histories=3 "),
    "policy-reference": ([*PY, INTEROP / "policy-reference/run.py"],
                         r"^BMP, MRT, rejected routes, events, counters and explanations agree$"),
    "documented-limits": (["bash", INTEROP / "documented-limits/run.sh"], r"^\w+\.py case_\w+$"),
    "reload-matrix": (["bash", INTEROP / "reload-matrix/run.sh"], r"^MATRIX [1-9]\d* settings$"),
    "reflector-features": (["bash", INTEROP / "reflector-features/run.sh", "--count", "1"],
                           r"^PASS; controls rejected: .+"),
    "exchange-filters": (["bash", INTEROP / "exchange-filters/run.sh", "--count", "10"],
                         r"^10 of 10 exchanges passed; failed seeds: \[\]$"),
    "exchange-features": (["bash", INTEROP / "exchange-filters/run.sh", "--features", "--cycles", "2"],
                          r"^([1-9]\d*) of \1 exchanges passed; failed seeds: \[\]$"),
    "session-options": ([*PY, INTEROP / "session-options/run.py", "--all"], r"^[1-9]\d* histories [1-9]\d* steps "),
    "monitoring": ([*PY, INTEROP / "monitoring/monitor.py", "--faults"],
                   r"^Replayed [1-9]\d* alerts with original holds and series expiry$"),
    "host-and-network-trouble": (["bash", INTEROP / "host-and-network-trouble/run.sh"], r"^PASS [1-9]\d*$"),
    "rtr-md5": (["bash", INTEROP / "scripts/test-rtr-tcp-md5.sh"], r"^RTR TCP MD5 receipt: all cases passed$"),
    "library-crates": ([*PY, INTEROP / "library-crates/run.py"], r"^test result: ok\. [1-9]\d* passed;"),
}
# Record the driver pins, not a second set of tags that can drift from them.
MONITORING = runpy.run_path(str(HERE.parent / "interop/monitoring/images.py"))
BIRD_LAB = ("python:3-slim", MONITORING["BIRD"])
SRV6_FRR = (os.getenv("FRR_IMAGE") or
            "quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2")
LAB_IMAGES = {
    "fib-netns": (NETNS_IMAGE,),
    "vrf-neighbors": (SRV6_RUNTIME, os.getenv("VRF_FRR_IMAGE") or "frr-run:trixie-10.7.1",
                      os.getenv("BIRD_IMAGE") or "bird:v3.4.1-m101"),
    "networks-frr": (SRV6_RUNTIME, SRV6_FRR),
    "fib-recursive-next-hops": (SRV6_RUNTIME, SRV6_FRR),
    "srv6-netns": (NETNS_IMAGE,),
    **{name: (SRV6_RUNTIME, SRV6_FRR) if name.endswith("-frr") else (SRV6_RUNTIME,)
       for name in SRV6_LABS},
    "clear-f": ("ubuntu:24.04", "python:3.12-slim"),
    "write-recovery": ("python:3.12-slim",),
    "policy-reference": ("python:3.12-slim",),
    "documented-limits": ("python:3.12-slim",),
    "reload-matrix": ("python:3.12-slim",),
    "monitoring": MONITORING["IMAGES"],
    "session-options": tuple(runpy.run_path(str(HERE.parent / "interop/session-options" / adapter))["IMAGE"]
                             for adapter in ("gopeer.py", "bird.py", "frr.py")),
    "reflector-features": BIRD_LAB,
    "exchange-filters": BIRD_LAB,
    "exchange-features": BIRD_LAB,
    "host-and-network-trouble": (
        "debian:trixie-slim@sha256:"
        "8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0",
    ),
}


def fib_netns(root, binaries, images):
    image(NETNS_IMAGE, images)
    # Use the candidate test executable, not a second build of every daemon
    # integration target. Only the child in the namespace uses pretty output:
    # the parent can report success even when the namespace gate is closed.
    binary = binaries["rustbgpd:bin:rustbgpd"][0]
    text = run(root / "fib-netns.log", [
        "docker", "run", "--rm", "--pull", "never", "--network", "none",
        "--cap-add=NET_ADMIN", "--cap-add=SYS_ADMIN", "--security-opt", "apparmor=unconfined",
        "-e", "EVPN_LINUX_NETNS=1", "-v", f"{binary}:/fib-tests:ro", NETNS_IMAGE,
        "/fib-tests", "--nocapture", "--format", "terse", "--test-threads=1", "--exact", *FIB_TESTS,
    ])
    for test in FIB_TESTS:
        require(text, rf"^test {re.escape(test)} \.\.\. ok$", test)
    return f"{len(FIB_TESTS)} namespace tests"


def lab(root, name, folder, images):
    for ref in LAB_IMAGES.get(name, ()):
        image(ref, images)
    with tempfile.TemporaryDirectory() as tmp:
        env = tool_environment(tmp, "cargo", CARGO)
        env.update(BIN=str(folder), BIN_DIR=str(folder), PROFILE="debug",
                   RUSTBGPD_BIN=str(folder / "rustbgpd"), PYTHONDONTWRITEBYTECODE="1")
        if name in (*SRV6_LABS, "networks-frr", "fib-recursive-next-hops", "vrf-neighbors"):
            env.update(RBGP_BIN=str(folder / "rbgp"), RB_IMAGE=SRV6_RUNTIME, FRR_IMAGE=SRV6_FRR,
                       LAB_MODE="full", KEEP_LAB="0", ARTIFACT_DIR=str(root / name))
        if name == "vrf-neighbors":
            _, frr, bird = LAB_IMAGES[name]
            env.update(FRR_IMAGE=frr, BIRD_IMAGE=bird, WITH_RELOADS="0")
        if name.startswith("exchange-"):
            run(root / f"{name}-build.log", ["cargo", "build", "--locked", "-p", "rs-config-render"])
        command, marker = LABS[name]
        if name in ("flowspec-histories", "flowspec-controller", "operators-at-once", "monitoring"):
            command = [*command, "--bin-dir", str(folder)]
        elif name == "policy-reference":
            command = [*command, "--bin", str(folder)]
        log = root / f"{name}.log"
        if name == "documented-limits":
            # The key-cap case must fill 16,384 leases before the first expires.
            run(root / f"{name}-build.log",
                ["cargo", "build", "--locked", "--profile", "ci", "-p", "rustbgpd", "-p", "rustbgpctl",
                 "--bin", "rustbgpd", "--bin", "rbgp"], seconds=1800)
            env["BIN"] = str(folder.with_name("ci"))
        if name == "srv6-netns":
            env.update(SKIP_BUILD="1", IMAGE_TAG=NETNS_IMAGE)
            # Outer tests can return success without entering a namespace.
            for selector, inners in NETNS_TESTS.items():
                text = run(root / f"{name}-{selector}.log", [*command, selector], env=env, seconds=1800)
                for inner in inners:
                    require(text, marker.format(inner), inner)
            return "completed"
        if name == "clear-f":
            with comparison_work(root, name) as path:
                text = run(log, [*command, path, "--binary", folder / "rustbgpd"], env=env, seconds=480)
        else:
            text = run(log, command, env=env, seconds=1800)
    if name == "observer-histories":
        require_count(text, marker, name, OBSERVER_QUIET_FLOOR)
    else:
        require(text, marker, name)
    if name in ("vrf-neighbors", "networks-frr"):
        minimum = 25 if name == "vrf-neighbors" else 8
        require_count(text, marker, name, minimum)
        passes = re.findall(r"^PASS: (.+)$", text, re.M)
        if len(set(passes)) != len(passes) or re.findall(marker, text, re.M) != [str(len(passes))]:
            raise ValueError(f"incomplete {name}")
    if name == "fib-recursive-next-hops":
        stages = [("initial", "10.99.1.2"), ("moved", "10.99.2.2")]
        if re.findall(marker, text, re.M) != stages:
            raise ValueError(f"incomplete {name}")
        for stage, gateway in stages:
            view = json.loads((root / name / f"{stage}.json").read_text())
            route = view["routes"][0]
            if view["total_count"] != 10000 or route["state"] != "installed" or route["next_hops"] != [gateway]:
                raise ValueError(f"wrong {stage} FIB view")
    if name == "flowspec-histories":
        require_count(text, r"^PREFLIGHT invalid=(\d+) token=ok$", "FlowSpec input checks",
                      FLOW_SPEC_INVALID_FLOOR)
        require(text, r"^PREFLIGHT streams=free$", "FlowSpec capacity checks")
        require_cases(text, "capacity", re.findall(r"^capacity passed: (\S+)$", text, re.M),
                      "FlowSpec capacity checks")
    if name == "documented-limits":
        cases = {f"{path.name} {case}" for path in (INTEROP / name).glob("*.py")
                 for case in re.findall(r"^def (case_\w+)\(", path.read_text(), re.M)}
        if set(re.findall(marker, text, re.M)) != cases:
            raise ValueError("incomplete documented limits")
    if name == "write-recovery":
        require_cases(text, "recovery", re.findall(marker, text, re.M), "write recovery scenarios")
    if name == "session-options":
        require_cases(text, "session", re.findall(r"^passed profile: (\S+)$", text, re.M), name)
    if name == "reload-matrix":
        require_cases(text, "reload", re.findall(r"^PASS (\S+) .+$", text, re.M), name)
    if name in ("host-and-network-trouble", "exchange-features"):
        inventory, success = ("fault", "end") if name == "host-and-network-trouble" else ("exchange", "PASS")
        passed = [f"{seed}:{case}" for seed, case in re.findall(rf"^{success} (\d+) (\S+) ", text, re.M)]
        require_cases(text, inventory, passed, name)
    if name == "library-crates":
        passed = []
        for block in re.split(r"^Testing: ", text, flags=re.M)[1:]:
            require(block, marker, "feature tests")
            passed.append(block.partition("\n")[0])
        require_cases(text, "feature", passed, "feature matrix")
    return "completed"


# The analyzers take these from run.json, so a lighter run would pass its gates.
MANAGEMENT = {"management_metrics_interval_sec": 1, "management_cli_interval_sec": 5,
              "management_doctor_interval_sec": 600, "management_timeout_sec": 5}
SOAKS = {
    "soak-rs-flagship": {"peers": 1000, "routes_per_peer": 400, "warmup_sec": 300, "sample_interval_sec": 30,
                         "reload_interval_sec": 1800, "trip_interval_sec": 14400, "total_prefixes": 400000,
                         "trip_restart_seconds": 120, "max_prefixes": 450, **MANAGEMENT},
    "soak-rr-flagship": {"peers": 1000, "routes_per_peer": 100, "warmup_sec": 300, "sample_interval_sec": 30,
                         "total_prefixes": 100000, "expected_nonself": 99900},
    "soak-evpn-rr": {"peers": 150, "type2_per_client": 200, "type5_per_client": 50, "warmup_sec": 300,
                     "sample_interval_sec": 30, "epoch_sec": 60, "shift2_per_epoch": 20, "shift5_per_epoch": 5,
                     "converge_cap_sec": 60, "reestablish_cap_sec": 120, "churn_sec": 30,
                     "flap_every": 1, "reload_every": 1, "reflector_version": 1, **MANAGEMENT},
    "soak-hot-reload": {"gap_sec": 20, "round_limit_sec": 580, "sample_interval_sec": 60, "driver_args": ""},
}
PACKAGE = "release-install-contract.yml"


def manual_commands(commit, out):
    commands = {"package-install": (
        f'test "$(git rev-parse HEAD)" = {commit} && gh workflow run {PACKAGE} '
        '--ref "$(git symbolic-ref -q --short HEAD || git describe --tags --exact-match HEAD)"'
    )}
    for name in SOAKS:
        commands[name] = (f"RUN_DIR_OVERRIDE={shlex.quote(str(out / name))} SOAK_SECONDS=86400 "
                          f"bash tests/soak/run-{name}.sh")
    return commands


def package_result(commit):
    # A successful workflow can still have skipped the installation jobs.
    try:
        runs = json.loads(output("gh", "run", "list", "--workflow", PACKAGE, "--commit", commit,
                                 "--json", "databaseId,status,event"))
        # A pull request run has this head SHA but tests its merge with main.
        runs = [run for run in runs if run["event"] != "pull_request"]
        if not runs or runs[0]["status"] != "completed":
            return "NOT RUN", "no completed package workflow for candidate"
        receipt = json.loads(output("gh", "run", "view", str(runs[0]["databaseId"]),
                                    "--json", "headSha,status,conclusion,jobs,url"))
    except (OSError, subprocess.SubprocessError) as exc:
        return "NOT RUN", f"could not read package workflow: {exc}"
    if receipt["headSha"] != commit or receipt["status"] != "completed" or receipt["conclusion"] != "success":
        return "FAIL", f"wrong commit or unsuccessful run: {receipt['url']}"
    needed = {"packages": {"Exercise the deb lifecycle under the runner's systemd",
                            "Assert real native package payloads"},
              "runtime-image": {"Assert production image runs the adapter"}}
    for job in receipt["jobs"]:
        passed = {step["name"] for step in job["steps"] if step["conclusion"] == "success"}
        if job["name"] in needed and job["conclusion"] == "success" and needed[job["name"]] <= passed:
            del needed[job["name"]]
    if needed:
        return "FAIL", f"missing successful package checks: {', '.join(needed)}"
    return "PASS", receipt["url"]


def soak_binaries(name, path):
    # sha256sum records absolute paths on the soak host. Check the build
    # profiles, not the host's checkout location or this machine's binaries.
    expected = ["release/rustbgpd", "release/rbgp"]
    if name.endswith("-flagship"):
        expected.append("scale/reloadstall")
    elif name == "soak-evpn-rr":
        expected.append("release/evpn-rr-soak")
    lines = (path / "binaries.sha256").read_text().splitlines()
    if len(lines) != len(expected) or any(
        not re.fullmatch(r"[0-9a-f]{64}  .*/target/" + re.escape(binary), line)
        for line, binary in zip(lines, expected)
    ):
        raise ValueError(f"binaries.sha256: expected {', '.join(expected)}")


def soak_failures(gates):
    failures = []
    for key, gate in gates.items():
        if gate["pass"] is True:
            continue
        value = gate.get("value")
        if isinstance(value, dict) and value.get("observation_gaps"):
            gap = value["observation_gaps"][0]
            key += f" (sample gap {gap['from_sec']}–{gap['to_sec']} s)"
        elif key == "daemon_log" and value.get("examples"):
            key += f" ({value['examples'][0][:160]})"
        elif isinstance(value, (float, int)) and "limit" in gate:
            key += f" (value {value}, limit {gate['limit']})"
        failures.append(key)
    return ", ".join(failures)


def manual_result(name, commit, out):
    if name == "package-install":
        return package_result(commit)
    path = out / name
    if not path.exists():
        return "NOT RUN", f"missing {path}"
    try:
        meta = json.loads((path / "run.json").read_text())
        if meta["git_head"] != commit:
            return "FAIL", f"different commit: {meta['git_head']}"
        seconds = meta["soak_seconds"]
        if type(seconds) is not int or seconds < 86400:
            return "FAIL", "not the full 24-hour scenario: soak_seconds"
        # Historical analyzers also accept runs without live recovery.
        plan = SOAKS[name]
        if name == "soak-rs-flagship":
            reloads = seconds // plan["reload_interval_sec"]
            plan = dict(plan, planned_reloads=reloads, live_rounds=reloads,
                        planned_trips=seconds // plan["trip_interval_sec"])
        elif name == "soak-rr-flagship":
            plan = dict(plan, live_rounds=(seconds + 1799) // 1800, churn_cycle_floor=32 * seconds)
        changed = [key for key, value in plan.items() if meta.get(key) != value]
        if changed:
            return "FAIL", f"wrong {name} scenario: {', '.join(changed)}"
        soak_binaries(name, path)
        # A failed gate makes the runner exit 1 and marks cleanup failed.
        # Recompute first so the reason names the gate, not that side effect.
        result = subprocess.run([*PY, f"tests/soak/analyze-{name}.py", str(path)],
                                capture_output=True, text=True, timeout=30)
        if result.returncode not in (0, 1) or not result.stdout:
            return "FAIL", f"analyzer exit {result.returncode}: {result.stderr.strip()[-500:]}"
        fresh = json.loads(result.stdout)
        if failures := soak_failures(fresh["gates"]):
            return "FAIL", f"failed gates: {failures}"
        if result.returncode or fresh["verdict"] != "pass" or not fresh["gates"]:
            return "FAIL", "missing or failed gates"
        cleanup = (path / "cleanup.complete").read_text().splitlines()
        saved = json.loads((path / "verdict.json").read_text())
        if cleanup != ["status=normal", "exit_status=0"]:
            return "FAIL", "unclean shutdown (cleanup.complete)"
        if fresh != saved:
            return "FAIL", "analyzer and saved verdict disagree"
        return "PASS", f"{len(saved['gates'])} gates on {commit}"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
        return "FAIL", f"invalid soak receipt: {exc}"


def formal_recipes():
    workflow = Path(".github/workflows/formal-models.yml").read_text()
    driver = runpy.run_path("scripts/run-formal-models.py")
    groups = driver["GROUPS"]
    if (f"group: [{', '.join(groups)}]" not in workflow
            or 'python3 scripts/run-formal-models.py --group "$GROUP"' not in workflow):
        raise ValueError("workflow no longer runs the expected formal groups")
    checks = driver["find_checks"](Path("."))
    recipes = re.findall(r"^(check-[\w-]+):\n    (?:bash|python3) (formal/\S+/check\S*)$",
                         Path("justfile").read_text(), re.M)
    if (not checks or {group for group, _ in checks.values()} != set(groups)
            or sorted(Path(path) for _, path in recipes) != sorted(path for _, path in checks.values())
            or {path.parent for _, path in checks.values()} != {d for d in Path("formal").iterdir() if d.is_dir()}):
        raise ValueError("formal workflow, model directories and just recipes disagree")
    code = {path for group, path in checks.values() if group == "code"}
    return {name: Path(path) in code for name, path in recipes}


def tool_environment(tmp, tool, prefix):
    # Recipes invoke the tools themselves. Restore PATH before entering the
    # real command so subprocesses cannot recursively wrap themselves.
    env = os.environ.copy()
    if prefix:
        launcher = Path(tmp) / tool
        launcher.write_text(f"#!/bin/sh\nexport PATH={shlex.quote(env['PATH'])}\n"
                            f'exec {shlex.join([*prefix, tool])} "$@"\n')
        launcher.chmod(0o700)
        env["PATH"] = f"{tmp}:{env['PATH']}"
        if tool == "cargo":
            env["CARGO"] = str(launcher)
    return env


def model(root, name, *, java_only=False):
    log = root / f"{name}.log"
    with tempfile.TemporaryDirectory() as tmp:
        if java_only:
            # One recipe can schedule dozens of independently timed TLC runs.
            # Apply admission to each run and CI's 90-minute limit to the batch.
            text = run(log, ["just", name], env=tool_environment(tmp, "java", PREFIX),
                       prefix=(), seconds=90 * 60)
        else:
            text = run(log, ["just", name], env=tool_environment(tmp, "cargo", CARGO))
    if not any(SHOWS_WORK(line) for line in text.splitlines()):
        raise ValueError(f"{name} ran nothing")
    return "completed"


def load(out, commit, names):
    report = json.loads((out / "summary.json").read_text())
    if report["commit"] != commit:
        raise ValueError(f"{out} belongs to another commit: {report['commit']}")
    if set(report["checks"]) != set(names):
        raise ValueError(f"{out}: wrong check inventory")
    # Check both directions: neither a missing attempt directory nor a
    # summary copied over a later failure may erase that attempt.
    expected = {}
    for name, row in report["checks"].items():
        for attempt in [*row.get("previous", []), row]:
            if attempt["result"] not in ("PASS", "FAIL", "NOT RUN"):
                raise ValueError(f"{out}: invalid result for {name}")
            if attempt["result"] == "NOT RUN" and "logs" not in attempt:
                continue
            expected[attempt["logs"], name] = {k: v for k, v in attempt.items() if k != "previous"}
    for path in out.glob("checks-*/summary.json"):
        snapshot = json.loads(path.read_text())
        if snapshot["commit"] != commit:
            raise ValueError(f"{path}: different commit")
        for name, row in snapshot["checks"].items():
            if row.get("logs") == path.parent.name:
                row.pop("previous", None)
                key = (path.parent.name, name)
                if key in expected:
                    if expected.pop(key) != row:
                        raise ValueError(f"{path}: inconsistent attempt for {name}")
                elif row.get("result") == "NOT RUN" and row.get("reason") == "pending":
                    # A stop between the initial save and summary.json link
                    # leaves a pending snapshot that no completed run references.
                    continue
                else:
                    raise ValueError(f"{path}: inconsistent attempt for {name}")
    if expected:
        raise ValueError(f"{out}: missing evidence for {next(iter(expected))}")
    return report


def verdict(commit, names, reports):
    # Folders are independent, not ordered retries. A pass in one cannot
    # override a failure or interrupted repeat in another.
    totals = defaultdict(int)
    for name in names:
        results = set()
        number = 0
        for out, rows in reports.items():
            row = rows[name]
            if "logs" not in row:
                continue
            for attempt in [*row.get("previous", []), row]:
                number += 1
                print(f"{name} {commit} attempt {number}: {attempt['result']} "
                      f"({attempt['reason']}, {attempt['seconds']}s) {out / attempt['logs']}")
            results.add(row["result"])
        if not results:
            print(f"{name} {commit} attempt 0: NOT RUN (no evidence)")
        status = "FAIL" if "FAIL" in results else "PASS" if results == {"PASS"} else "NOT RUN"
        totals[status] += 1
    print(f"{totals['PASS']} of {len(names)} checks passed for {commit}; "
          f"{totals['FAIL']} failed, {totals['NOT RUN']} incomplete")
    return 1 if totals["FAIL"] else 3 if totals["NOT RUN"] else 0


def main():
    with ExitStack() as stack:
        return dispatch(stack)


def dispatch(stack):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--only", nargs="+", action="extend",
                        help="checks or groups: failed, models, labs, upgrades, tables, sessions, manual, soaks")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true", help="show commands and outstanding receipts; do not run")
    mode.add_argument("--preflight", action="store_true", help="check local prerequisites without downloads")
    mode.add_argument("--resume", action="store_true", help="skip passed checks in this output directory")
    mode.add_argument("--verdict", type=Path, nargs="+", help="combine complete output directories, read only")
    args = parser.parse_args()
    if args.verdict and (args.only or args.out):
        parser.error("--verdict covers all checks; omit --only and --out")
    if not args.out and not args.verdict and not args.preflight:
        parser.error("specify --out")
    out = (args.out or Path(".")).resolve()
    # Cargo can take another checkout's artifacts in a shared directory as fresh.
    os.environ.pop("CARGO_TARGET_DIR", None)
    try:
        clean(args.commit)
        tags = output("git", "tag", "--no-contains", "HEAD", "--sort=-v:refname").splitlines()
        newest = next(tag for tag in tags if re.fullmatch(r"v\d+\.\d+\.\d+", tag))
        if newest[1:] not in OLD:
            raise ValueError(f"add the newest release, {newest}, to OLD")
        tests, count = promises()
        recipes = formal_recipes()
    except (ValueError, OSError, StopIteration, subprocess.SubprocessError) as exc:
        parser.error(str(exc) or "no release tags; fetch them")
    manual = manual_commands(args.commit, out)
    upgrades = {f"upgrade-{v}": v for v in OLD}
    comparisons = {f"{mode}-{role}": (role, mode) for mode in ("tables", "sessions")
                   for role in ("rr", "rs", "add", "vpn", "rpki-rs", "rpki-rr", "pcb", "orr", "mp", "evpn")}
    groups = {"models": ["check-model-functions", *recipes], "manual": list(manual),
              "upgrades": [*upgrades, "upgrade-history"],
              **{mode: [key for key, (_, m) in comparisons.items() if m == mode] for mode in ("tables", "sessions")}}
    groups["labs"] = ["feature-tests", "fib-netns", "histories", *groups["upgrades"], *comparisons, *LABS]
    labs = ["contract", *groups["labs"]]
    names = ["build", *labs, *groups["models"], *manual]
    groups["soaks"] = list(SOAKS)
    summary = out / "summary.json"
    rows = {name: dict(result="NOT RUN", reason="not selected", seconds=0) for name in names}
    images = {}
    try:
        if args.verdict:
            reports = {path: load(path, args.commit, names)["checks"]
                       for path in dict.fromkeys(p.resolve() for p in args.verdict)}
            for path, checks in reports.items():
                for name in SOAKS:
                    if checks[name]["result"] == "PASS":
                        status, reason = manual_result(name, args.commit, path)
                        if status != "PASS":
                            raise ValueError(f"{path}/{name}: {reason}")
            return verdict(args.commit, names, reports)
        if not args.list and not args.preflight:
            if out.is_relative_to(Path.cwd()) and subprocess.run(
                    ["git", "check-ignore", "-q", str(summary)]).returncode:
                parser.error("use an output directory outside the checkout or under target/")
            out.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Hold the directory lock across read, execution and publication.
            lock = stack.enter_context((out / ".lock").open("a"))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.out is not None and summary.exists():
            prior = load(out, args.commit, names)
            rows, images = prior["checks"], prior["images"]
        elif not args.preflight:
            attempts = sorted(out.glob("checks-*/summary.json"))
            if attempts:
                if len(attempts) != 1 or args.list:
                    parser.error("missing summary.json beside existing attempts")
                # A stop between publishing an attempt summary and linking it
                # as summary.json leaves one complete snapshot; adopt it.
                summary.symlink_to(attempts[0].relative_to(out))
                prior = load(out, args.commit, names)
                rows, images = prior["checks"], prior["images"]
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
        parser.error(str(exc))
    groups["failed"] = [key for key in names
                        if rows[key]["result"] == "FAIL" or rows[key]["reason"] == "build failed"]
    requested = {name for item in args.only or names for name in groups.get(item, [item])}
    if not requested or not requested <= set(names):
        parser.error("empty selection or unknown check; use --list")
    if set(requested).intersection(labs):
        if not args.list and not args.preflight and (not __debug__ or os.getenv("PYTHONOPTIMIZE")):
            parser.error("lab assertions require normal Python execution; unset PYTHONOPTIMIZE and remove -O")
        # A lab selection includes its build before resume filters passed labs.
        requested.add("build")
    selected = [name for name in names if name in requested]
    if args.resume:
        # Re-read soak receipts; a copied or edited folder must not keep a pass.
        selected = [name for name in selected
                    if rows[name]["result"] != "PASS" or name in SOAKS]
    refresh_build = False
    if set(selected).intersection(labs):
        # Cargo reports the executable paths for this checkout, even on resume.
        if args.resume and rows["build"]["result"] == "PASS":
            refresh_build = True
        elif "build" not in selected:
            selected.insert(0, "build")
    scope = [name for name in names if name in requested]
    if args.list or args.preflight:
        refs = {ref for name in selected for ref in LAB_IMAGES.get(name, ())}
        roles = {comparisons[name][0] for name in selected if name in comparisons}
        if roles:
            refs.update(ref for peer, (ref, _) in comparison_images().items()
                        if roles != {"vpn"} or not peer.startswith("bird"))
            refs.add("python:3.12-slim")
        versions = {upgrades[name] for name in selected if name in upgrades}
        if "upgrade-history" in selected:
            versions.update((OLD[0], OLD[-1]))
        refs.update(f"ghcr.io/lance0/rustbgpd:{v}" for v in versions)
        if args.preflight:
            from candidate_preflight import problems
            issues = problems(set(selected), refs)
            if "contract" in selected:
                issues.extend(contract_review())
            for issue in issues:
                print(f"Missing or unavailable: {issue}")
            print(f"Preflight: {len(issues)} problems for {len(selected)} checks")
            return 3 if issues else 0
        for name in selected:
            if name in LAB_IMAGES or name in comparisons or name in groups["upgrades"]:
                print("Docker:", name)
        for ref in sorted(refs):
            print("Image:", ref)
        # A live receipt lookup is an attempt: only do it when recording.
        for name in selected:
            if name in manual and rows[name]["result"] != "PASS":
                print(f"{name}: {manual[name]}")
        return verdict(args.commit, scope, {out: rows})

    if not selected:
        return verdict(args.commit, scope, {out: rows})
    binaries = {}
    targets = tests.keys() | FEATURE_TESTS.keys() if "feature-tests" in selected else tests.keys()
    root = Path(tempfile.mkdtemp(prefix="checks-", dir=out))
    for name in selected:
        old = rows[name]
        history = old.pop("previous", [])
        if "logs" in old:
            history.append(old)
        rows[name] = dict(result="NOT RUN", reason="pending", seconds=0, logs=root.name, previous=history)

    saving = threading.Lock()

    def save(name=None, **changes):
        with saving:
            if name:
                rows[name].update(changes)
            report = dict(commit=args.commit, model_checks=len(recipes), images=dict(images), checks=rows)
            (root / "summary.tmp").write_text(json.dumps(report, indent=2) + "\n")
            (root / "summary.tmp").replace(root / "summary.json")

    # Publish once, before starting work. A stop between two independent
    # summary writes could otherwise lose a failure or prevent resume.
    save()
    link = root / "latest"
    link.symlink_to(Path(root.name) / "summary.json")
    link.replace(summary)

    def record(name, fn, *params):
        start = time.monotonic()
        try:
            result = fn(*params)
            status, reason = result if isinstance(result, tuple) else ("PASS", result)
            # Resume can reuse this row even if the final checkout check never runs.
            if status == "PASS":
                clean(args.commit)
        except Exception as exc:
            status, reason = "FAIL", f"{type(exc).__name__}: {exc}".splitlines()[0]
        elapsed = round(time.monotonic() - start, 2)
        row = dict(result=status, reason=reason, seconds=elapsed, logs=root.name)
        if name in manual:
            row["command"] = manual[name]
        save(name, **row)
        print(f"{name}: {status} ({reason}, {elapsed}s)", flush=True)

    def functions():
        text = run(root / "check-model-functions.log", ["just", "check-model-functions"])
        require(text, r"^[1-9]\d* models: no listed function changed$", "model reviews")
        return text.strip().splitlines()[-1]

    # As in CI, Java-only jobs may overlap. All Cargo work stays serial.
    with ThreadPoolExecutor(max_workers=3) as workers:
        java = [key for key in selected if recipes.get(key) is False]
        java.sort(key=lambda key: key not in ("check-kept-routes", "check-update-groups"))
        def tlc(name):
            return model(root, name, java_only=True)

        jobs = [workers.submit(record, key, tlc, key) for key in java]
        if refresh_build:
            # Discover artifacts again without counting a warm Cargo lookup
            # as a second qualification of the already passed build.
            try:
                build(root, targets, binaries)
                clean(args.commit)
            except Exception as exc:
                old = rows["build"].copy()
                history = old.pop("previous", [])
                save("build", result="FAIL", reason=str(exc), seconds=0,
                     logs=root.name, previous=[*history, old])
        elif "build" in selected:
            record("build", build, root, targets, binaries)
        for name in selected:
            if name in labs:
                if rows["build"]["result"] != "PASS":
                    save(name, reason="build failed")
                    continue
                binary = binaries["rustbgpd"][0]
                if name == "contract":
                    record(name, contract, root, tests, count, binaries)
                elif name == "feature-tests":
                    folder = root / name
                    folder.mkdir()
                    record(name, named_tests, folder, FEATURE_TESTS, binaries, [])
                elif name == "fib-netns":
                    record(name, fib_netns, root, binaries, images)
                elif name == "histories":
                    record(name, histories, root, binary.parent)
                elif name == "upgrade-history":
                    record(name, upgrade_history, root, binary.parent, images)
                elif name in LABS:
                    record(name, lab, root, name, binary.parent, images)
                elif name in upgrades:
                    record(name, upgrade, root, binary.parent, upgrades[name], images)
                else:
                    record(name, compare, root, binary, *comparisons[name], images)
            elif name == "check-model-functions":
                record(name, functions)
            elif recipes.get(name):
                record(name, model, root, name)
            elif name in manual:
                record(name, manual_result, name, args.commit, out)
        for job in jobs:
            job.result()
    try:
        clean(args.commit)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(exc)
        for name in selected:
            rows[name].update(result="FAIL", reason=f"checkout changed during the run: {exc}")
    save()
    return verdict(args.commit, scope, {out: rows})


if __name__ == "__main__":
    sys.exit(main())
