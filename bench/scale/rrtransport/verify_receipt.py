#!/usr/bin/env python3
"""Fail-closed classifier and cgroup v2 scope supervisor for rrtransport rr1000 receipts."""

import csv
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time

SCALE_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCALE_DIR) not in sys.path:
    sys.path.insert(0, str(SCALE_DIR))
import recovery_memory  # noqa: E402

PEERS = 1000
PREFIXES = 100_000
SOURCES = 4
WORKERS = 12
TOTAL_NLRI = PEERS * PREFIXES
RSS_LIMIT_KIB = 2 * 1024 * 1024
# Whole-scope charged memory.peak ceiling, separate from the process RSS limit.
CGROUP_PEAK_LIMIT_BYTES = 4 * 1024 * 1024 * 1024
# Scope hard cap (5 GiB) kept strictly above the 4 GiB grade limit so an overshoot is
# observed unclipped in memory.peak instead of clipped at the grade ceiling.
CGROUP_ENFORCEMENT_MAX_BYTES = 5 * 1024 * 1024 * 1024
# Linux documents /proc RSS accounting as asynchronous and imprecise. Keep raw
# checkpoint values, but tolerate only the same 4 MiB VmHWM dip already used by
# the persisted-config receipt verifier: 0.2% of this harness's RSS ceiling.
VMHWM_REGRESSION_TOLERANCE_KIB = 4 * 1024
# Seeded from a three-attempt full campaign on 2026-08-29: staged
# 295/300/307 ms and wire 330/334/329 ms. Each limit is ceil(1.15 * max).
STAGED_MS_LIMIT = 354
WIRE_MS_LIMIT = 385
SHAPE = (
    "rr1000-v1:peers=1000;prefixes=100000;sources=4;workers=12;"
    "afi=ipv4-unicast;role=ibgp-rr"
)
SHAPE_DIGEST = hashlib.sha256(SHAPE.encode()).hexdigest()[:16]
BITMAP_DIGEST = "7c50a897bc4a4e51"

SCOPE_UNIT_RE = re.compile(r"^rrtransport-rr1000-[0-9a-fA-F-]+\.scope$")
BREACH_EVENT_KEYS = ("max", "oom", "oom_kill", "oom_group_kill")
ALL_EVENT_KEYS = ("high", *BREACH_EVENT_KEYS)
STAT_KEYS = ("anon", "file", "file_mapped")
PHASE_RANK = {"before": 0, "active": 1, "after": 2}
SAMPLE_INTERVAL_SECS = 0.2


class ReceiptFailure(ValueError):
    """Genuine semantic, timing, RSS, or cgroup memory ceiling/OOM failure (FAIL, exit 1)."""


class InvalidReceipt(ValueError):
    """Missing, malformed, or tampered measurement instrument evidence (INVALID, exit 2)."""


def fail(message):
    raise ReceiptFailure(message)


def invalid(message):
    raise InvalidReceipt(message)


def load(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def load_v3_json(path, label):
    try:
        with path.open(encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        invalid(f"unreadable or malformed {label}: {err}")
    if not isinstance(data, dict):
        invalid(f"malformed {label}: expected JSON object")
    return data


def compute_vmhwm_dip_check(observer):
    hwms = [observer[name]["direct_pid_vmhwm_kib"] for name in ("established", "staged", "wire")]
    dips = [max(0, previous - current) for previous, current in zip(hwms, hwms[1:])]
    max_dip = max(dips)
    return {
        "status": "PASS" if max_dip <= VMHWM_REGRESSION_TOLERANCE_KIB else "FAIL",
        "tolerance_kib": VMHWM_REGRESSION_TOLERANCE_KIB,
        "max_dip_kib": max_dip,
        "established_to_staged_dip_kib": dips[0],
        "staged_to_wire_dip_kib": dips[1],
        "raw_vmhwm_kib": {
            "established": hwms[0],
            "staged": hwms[1],
            "wire": hwms[2],
        },
    }


def read_scope_memory(scope):
    """Read raw cgroup v2 memory scalars, stat, and pressure/OOM events without aborting on breach."""
    values = {}
    max_text = (scope / "memory.max").read_text(encoding="utf-8").strip()
    if max_text == "max":
        values["memory.max"] = "max"
    elif max_text.isdigit() and int(max_text) > 0:
        values["memory.max"] = int(max_text)
    else:
        invalid(f"invalid memory.max: {max_text!r}")

    # Read current before peak: the supervisor can incur a charge between reads.
    for name in recovery_memory.SCALARS:
        text = (scope / name).read_text(encoding="utf-8").strip()
        if not text.isdigit():
            invalid(f"missing numeric cgroup file {name}: {text!r}")
        values[name] = int(text)

    stat_parsed = recovery_memory.key_values(
        (scope / "memory.stat").read_text(encoding="utf-8"), "memory.stat"
    )
    for key in STAT_KEYS:
        if key not in stat_parsed:
            invalid(f"missing memory.stat {key}")
        values[f"memory.stat.{key}"] = stat_parsed[key]

    events_parsed = recovery_memory.key_values(
        (scope / "memory.events").read_text(encoding="utf-8"), "memory.events"
    )
    for key in ALL_EVENT_KEYS:
        if key not in events_parsed:
            invalid(f"missing memory.events {key}")
        values[f"memory.events.{key}"] = events_parsed[key]

    return values


def read_proc_status_fields(text):
    fields = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("Pid:", "VmRSS:", "VmHWM:") and parts[1].isdigit():
            fields[parts[0][:-1]] = int(parts[1])
        elif len(parts) >= 2 and parts[0] == "State:" and parts[1]:
            fields["State"] = parts[1][0]
    return fields


def _read_proc_start_ticks(pid):
    try:
        stat = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    parts = stat.rsplit(")", 1)
    if len(parts) != 2:
        return None
    fields = parts[1].split()
    if len(fields) <= 19 or not fields[19].isdigit():
        return None
    return int(fields[19])


def _read_live_child_observation(pid):
    start_before = _read_proc_start_ticks(pid)
    try:
        status_text = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    except OSError:
        status_text = None
    parsed = read_proc_status_fields(status_text) if status_text is not None else {}
    start_after = _read_proc_start_ticks(pid)
    return start_before, parsed.get("State"), parsed.get("VmRSS"), start_after


def sample_verified_child_vmrss_kib(pid, expected_start_ticks, *, reader=None, sleep_fn=time.sleep):
    """Bracket a child VmRSS read with start_ticks verification to block PID-reuse samples.

    Returns ("sample", vmrss_kib, None), ("exited", None, None), or ("reject", None, reason).
    Never silently skips an unreadable/malformed VmRSS while the expected process stays alive.
    """
    observe = reader or _read_live_child_observation
    for attempt in range(3):
        start_before, state, vmrss_kib, start_after = observe(pid)
        if start_before is None and start_after is None:
            return "exited", None, None
        if start_before == expected_start_ticks and start_after is None:
            return "exited", None, None
        if start_before != expected_start_ticks or start_after != expected_start_ticks:
            return (
                "reject",
                None,
                f"child start_ticks mismatch during RSS sample "
                f"(expected {expected_start_ticks}, before={start_before}, after={start_after})",
            )
        if state in ("X", "Z"):
            return "exited", None, None
        if type(vmrss_kib) is int and vmrss_kib > 0:
            return "sample", vmrss_kib, None
        if attempt < 2:
            sleep_fn(0.01)
    return "reject", None, "live child lacked readable numeric VmRSS"


def run_scope(
    receipt_dir,
    unit,
    binary,
    child_args,
    *,
    grade_limit_bytes=CGROUP_PEAK_LIMIT_BYTES,
    enforcement_max_bytes=CGROUP_ENFORCEMENT_MAX_BYTES,
    rss_limit_kib=RSS_LIMIT_KIB,
    timeout_secs=300,
):
    """Supervise one rrtransport execution inside a swap-fenced systemd user scope.

    Ownership sampling is periodic and non-exhaustive; it records scope membership before
    launch, during polling, and after exit. Raw cgroup memory snapshots and pressure/OOM
    events are always retained in scope.json even if the child is OOM-killed before writing
    its own receipt files.
    """
    receipt = pathlib.Path(receipt_dir)
    receipt.mkdir(parents=True, exist_ok=True)
    rss_tsv = receipt / "rss.tsv"
    if not rss_tsv.is_file():
        rss_tsv.write_text("observer\trss_kib\n", encoding="utf-8")

    record = {
        "schema": 1,
        "unit": unit,
        "scope_mode": "fenced_cgroup_v2",
        "cgroup_path": None,
        "grade_limit_bytes": int(grade_limit_bytes),
        "enforcement_max_bytes": int(enforcement_max_bytes),
        "ownership_sampling": "periodic_non_exhaustive",
        "scope_process": None,
        "binary_process": None,
        "sampler_max_rss_kib": 0,
        "memory_before": None,
        "memory_after": None,
        "exit": None,
        "timeout": False,
        "error": None,
    }
    scope = None
    child = None
    last_sample = None
    owned = {}
    terminated_by_signal = False

    def _on_sigterm(_signum, _frame):
        nonlocal terminated_by_signal
        terminated_by_signal = True
        if child is not None and child.poll() is None:
            try:
                child.terminate()
            except OSError:
                pass

    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        if int(grade_limit_bytes) <= 0 or int(grade_limit_bytes) > CGROUP_PEAK_LIMIT_BYTES:
            invalid(
                f"grade_limit_bytes ({grade_limit_bytes}) must be in 1..={CGROUP_PEAK_LIMIT_BYTES}"
            )
        if int(enforcement_max_bytes) <= int(grade_limit_bytes):
            invalid(
                f"enforcement_max_bytes ({enforcement_max_bytes}) must exceed "
                f"grade_limit_bytes ({grade_limit_bytes})"
            )
        if int(rss_limit_kib) <= 0 or int(rss_limit_kib) > RSS_LIMIT_KIB:
            invalid(f"rss_limit_kib ({rss_limit_kib}) must be in 1..={RSS_LIMIT_KIB}")

        cg_lines = [
            line[3:]
            for line in pathlib.Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines()
            if line.startswith("0::")
        ]
        if len(cg_lines) != 1:
            invalid("unable to resolve unified cgroup v2 path")
        scope = pathlib.Path("/sys/fs/cgroup") / cg_lines[0].lstrip("/")
        record["cgroup_path"] = str(scope)
        if scope.name != unit or not SCOPE_UNIT_RE.fullmatch(unit):
            invalid(f"unexpected systemd scope {scope} for unit {unit}")

        record["memory_before"] = read_scope_memory(scope)
        sup_identity = recovery_memory.proc_identity(os.getpid())
        record["scope_process"] = sup_identity
        owned = {sup_identity["pid"]: sup_identity}
        last_sample = recovery_memory.capture_ownership(scope, receipt, owned, "before")

        resolved_binary = os.path.realpath(binary)
        deadline = time.monotonic() + float(timeout_secs)
        with (receipt / "harness.log").open("w", encoding="utf-8") as log_stream:
            child = subprocess.Popen(
                [resolved_binary, *child_args],
                stdout=log_stream,
                stderr=subprocess.STDOUT,
            )
            try:
                bin_identity = recovery_memory.proc_identity(child.pid, executable_digest=True)
            except FileNotFoundError:
                record["error"] = "child exited before process identity capture"
                bin_identity = None

            if bin_identity is not None:
                record["binary_process"] = bin_identity
                active_expected = dict(owned)
                active_expected[child.pid] = bin_identity

                while child.poll() is None:
                    try:
                        last_sample = recovery_memory.capture_ownership(
                            scope,
                            receipt,
                            active_expected,
                            "active",
                            workload=child,
                            previous=last_sample,
                        )
                    except (recovery_memory.InvalidReceipt, OSError) as err:
                        if record["error"] is None:
                            record["error"] = str(err)
                        break
                    # capture_ownership may reap an exited child and transition to "after";
                    # never sample /proc/<pid> after exit or reap.
                    if last_sample.get("phase") == "after" or child.poll() is not None:
                        break

                    action, rss_kib, reject_reason = sample_verified_child_vmrss_kib(
                        child.pid, bin_identity["start_ticks"]
                    )
                    if action == "exited":
                        break
                    if action == "reject":
                        if record["error"] is None:
                            record["error"] = reject_reason
                        child.terminate()
                        break

                    if rss_kib > record["sampler_max_rss_kib"]:
                        record["sampler_max_rss_kib"] = rss_kib
                    with rss_tsv.open("a", encoding="utf-8") as stream:
                        stream.write(f"process_tree_target_rss_sample\t{rss_kib}\n")
                    if rss_kib > int(rss_limit_kib):
                        (receipt / "failure.json").write_text(
                            json.dumps(
                                {
                                    "root_failure": "rss_ceiling",
                                    "observed_kib": rss_kib,
                                    "limit_kib": int(rss_limit_kib),
                                }
                            )
                            + "\n",
                            encoding="utf-8",
                        )
                        child.terminate()
                        break

                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        record["timeout"] = True
                        child.terminate()
                        break
                    if terminated_by_signal:
                        break
                    try:
                        child.wait(timeout=min(SAMPLE_INTERVAL_SECS, remaining))
                    except subprocess.TimeoutExpired:
                        continue
    except (InvalidReceipt, ReceiptFailure, recovery_memory.InvalidReceipt, OSError, ValueError) as err:
        record["error"] = str(err)
    finally:
        if child is not None:
            if child.poll() is None:
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            record["exit"] = child.returncode
        # This one-shot CLI owns SIGTERM until process exit. Forward it through
        # the last wait, then ignore delayed OOMPolicy=stop signals even during
        # interpreter shutdown, when Python resets callable signal handlers.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if scope is not None and owned:
            try:
                if last_sample is None or last_sample.get("phase") != "after":
                    recovery_memory.capture_ownership(
                        scope, receipt, owned, "after", previous=last_sample
                    )
            except (recovery_memory.InvalidReceipt, OSError) as err:
                if record["error"] is None:
                    record["error"] = str(err)
        if scope is not None:
            try:
                record["memory_after"] = read_scope_memory(scope)
            except (InvalidReceipt, recovery_memory.InvalidReceipt, OSError, ValueError) as err:
                if record["error"] is None:
                    record["error"] = str(err)
        (receipt / "scope.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def write_rss(directory, sampler_max):
    directory = pathlib.Path(directory)
    phase = load(directory / "phase.json")
    checkpoints = phase.get("resource_observer")
    observer_schema = phase.get("resource_observer_schema")
    if observer_schema not in (1, 2) or not isinstance(checkpoints, dict):
        fail("phase resource observer is missing or invalid")
    with (directory / "rss.tsv").open("r+", encoding="utf-8") as stream:
        if stream.readline() != "observer\trss_kib\n":
            fail("RSS TSV is missing its observer header")
        stream.seek(0, 2)
        for name in ("established", "staged", "wire"):
            stream.write(
                f"direct_pid_{name}_vmrss\t{checkpoints[name]['direct_pid_vmrss_kib']}\n"
            )
    if observer_schema == 1:
        payload = {
            "schema": 2,
            "checkpoints": checkpoints,
            "process_tree_sampler_max_rss_kib": int(sampler_max),
        }
    else:
        cg_peak = None
        scope_path = directory / "scope.json"
        if scope_path.is_file():
            scope = load(scope_path)
            if scope.get("scope_mode") == "fenced_cgroup_v2" and isinstance(
                scope.get("memory_after"), dict
            ):
                cg_peak = scope["memory_after"].get("memory.peak")
        payload = {
            "schema": 3,
            "process_identity": phase.get("process_identity"),
            "checkpoints": checkpoints,
            "process_tree_sampler_max_rss_kib": int(sampler_max),
            "cgroup_scope_memory_peak_bytes": cg_peak,
            "vmhwm_dip_check": compute_vmhwm_dip_check(checkpoints),
        }
    (directory / "rss.json").write_text(json.dumps(payload) + "\n", encoding="utf-8")


def _verify_common_semantics(
    directory, phase, peers, prefixes, shape, shape_digest, bitmap_digest, tiny, *, v3=False
):
    err_fn = invalid if v3 else fail
    expected_phase = dict(
        shape=shape,
        shape_digest=shape_digest,
        sessions=peers,
        established_before=peers,
        established_after=peers,
        prefixes=prefixes,
        sources=SOURCES,
        workers=WORKERS,
        groups=1,
        initial_eors=peers,
        wire_completion="first_exact_bitmap",
    )
    for key, expected in expected_phase.items():
        if phase.get(key) != expected:
            fail(f"phase {key}: expected {expected!r}, got {phase.get(key)!r}")
    for key in ("injection_ms", "staged_ms", "wire_ms"):
        if type(phase.get(key)) is not int or phase[key] < 0:
            fail(f"phase {key} is missing or invalid")
    if phase["injection_ms"] > min(phase["staged_ms"], phase["wire_ms"]):
        fail("injection completion follows a convergence timestamp")
    if not tiny and phase["staged_ms"] > STAGED_MS_LIMIT:
        fail(
            f"staged convergence ceiling exceeded: {phase['staged_ms']} ms > "
            f"{STAGED_MS_LIMIT} ms"
        )
    if not tiny and phase["wire_ms"] > WIRE_MS_LIMIT:
        fail(
            f"wire convergence ceiling exceeded: {phase['wire_ms']} ms > "
            f"{WIRE_MS_LIMIT} ms"
        )

    grouped = (
        load_v3_json(directory / "grouped-commit.json", "grouped-commit.json")
        if v3
        else load(directory / "grouped-commit.json")
    )
    expected_grouped = {
        "schema": 2,
        "timing": "test_profile_untimed_rpol_community_transition",
        "fixture_peers": peers,
        "fixture_prefixes": prefixes,
        "seed": {
            "routes_received_dispatches": 1,
            "routes_received_withdrawals": 0,
            "envelopes": peers,
            "routes_per_envelope": prefixes,
            "shared_group_encode": True,
            "community": "65000:100",
        },
        "transition": {
            "fast_path": True,
            "routes_received_dispatches": 0,
            "routes_received_withdrawals": 0,
            "probe_accounting": "policy_transition_receipt",
            "plan_builds": 1,
            "full_exact_probes": prefixes,
            "route_shell_materializations": prefixes,
            "authoritative_peer_applies": 0,
            "envelopes": peers,
            "routes_per_envelope": prefixes,
            "shared_encode_proof": "collected",
            "snapshot_owner_nonzero": True,
            "snapshot_classification": "concrete_transport_session",
            "snapshot_generation": 0,
            "snapshot_max_message_len": 4096,
            "snapshot_add_path": False,
            "shared_group_encode_classification": "one_arc_all_members",
            "shared_announce_classification": "one_arc_all_members",
            "shared_route_count": prefixes,
            "community": "65000:200",
            # The untimed leg has one empty ingress group beside the exporters.
            "update_groups": 2,
            "grouped_peers": peers + 1,
            "ungrouped_peers": 0,
            "dirty_peers": 0,
            "grouped_unicast_routes": prefixes,
            "private_unicast_routes": 0,
        },
    }
    for key, expected in expected_grouped.items():
        if grouped.get(key) != expected:
            fail(f"grouped commit {key}: expected {expected!r}, got {grouped.get(key)!r}")

    try:
        with (directory / "per-peer.tsv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        err_fn(f"unreadable per-peer.tsv: {error}")
    if len(rows) != peers or len({row.get("peer") for row in rows}) != peers:
        fail(f"fleet cardinality is not exactly {peers}")
    expected_peers = {f"127.{2 + index // 254}.{1 + index % 254}.1" for index in range(peers)}
    if {row["peer"] for row in rows} != expected_peers:
        fail("peer addresses do not match the canonical fixed fleet")
    totals = {
        key: 0
        for key in ("staged", "nlri", "withdrawals", "duplicates", "outside", "decode_failures", "coverage")
    }
    for row in rows:
        for key in totals:
            try:
                totals[key] += int(row[key])
            except (KeyError, TypeError, ValueError) as error:
                err_fn(f"invalid per-peer {key}: {error}")
        if int(row["staged"]) != prefixes or int(row["nlri"]) != prefixes:
            fail(f"peer {row['peer']} lacks exact staged/wire coverage")
        if int(row["messages"]) <= 0:
            fail(f"peer {row['peer']} has no decoded UPDATE messages")
        if int(row["coverage"]) != prefixes or row["initial_eor"] != "true":
            fail(f"peer {row['peer']} lacks bitmap coverage or initial EoR")
        if row["bitmap_digest"] != bitmap_digest:
            fail(f"peer {row['peer']} has wrong expected-set bitmap digest")
        if int(row["wire_ms"]) < 0:
            fail(f"peer {row['peer']} has a negative wire time")
    if max(int(row["wire_ms"]) for row in rows) != phase["wire_ms"]:
        fail("aggregate wire time is not the exact per-peer maximum")
    if totals["staged"] != peers * prefixes or totals["nlri"] != peers * prefixes:
        fail("100,000,000 staged/wire NLRI contract failed")
    for key in ("withdrawals", "duplicates", "outside", "decode_failures"):
        if totals[key] != 0:
            fail(f"{key} must be zero, got {totals[key]}")


def _verify_provenance(directory, *, v3=False):
    err_fn = invalid if v3 else fail
    provenance = (
        load_v3_json(directory / "provenance.json", "provenance.json")
        if v3
        else load(directory / "provenance.json")
    )
    binary_sha256 = provenance.get("rrtransport_binary_sha256")
    if not isinstance(binary_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", binary_sha256):
        err_fn("rrtransport binary digest is missing or malformed")
    for key in ("commit", "governors", "load_before", "load_after"):
        if not provenance.get(key):
            err_fn(f"provenance {key} is missing")
    for key in ("pswpin_before", "pswpin_after", "pswpout_before", "pswpout_after"):
        if key not in provenance:
            err_fn(f"provenance {key} is missing")
    if not provenance.get("rustc") or not provenance.get("host") or provenance.get("competitors") != []:
        err_fn("toolchain, host, or empty competitor provenance is missing")
    if not isinstance(provenance["commit"], str) or not re.fullmatch(
        r"[0-9a-f]{40}", provenance["commit"]
    ):
        err_fn("provenance commit is not an exact lowercase commit SHA")
    if provenance["governors"] != ["performance"]:
        err_fn("not all CPU governors were performance")
    if (provenance["pswpin_before"], provenance["pswpout_before"]) != (
        provenance["pswpin_after"],
        provenance["pswpout_after"],
    ):
        err_fn("kernel swap I/O changed during run")
    return provenance


def _verify_rss_tsv(directory, observer, sampler_max, *, v3=False):
    err_fn = invalid if v3 else fail
    try:
        with (directory / "rss.tsv").open(encoding="utf-8") as stream:
            lines = stream.read().splitlines()
    except (OSError, UnicodeDecodeError) as error:
        err_fn(f"unreadable rss.tsv: {error}")
    if not lines or lines[0] != "observer\trss_kib":
        err_fn("RSS TSV is missing its observer header")
    samples = [line.split("\t") for line in lines[1:]]
    try:
        external = [
            int(value) for kind, value in samples if kind == "process_tree_target_rss_sample"
        ]
        checkpoints = {
            kind: int(value) for kind, value in samples if kind != "process_tree_target_rss_sample"
        }
    except (TypeError, ValueError) as error:
        err_fn(f"invalid RSS TSV value: {error}")
    if not external or max(external) != sampler_max:
        err_fn("process-tree RSS samples are absent or their maximum disagrees")
    expected_checkpoints = {
        f"direct_pid_{name}_vmrss": observer[name]["direct_pid_vmrss_kib"]
        for name in ("established", "staged", "wire")
    }
    if checkpoints != expected_checkpoints:
        err_fn("direct-PID RSS TSV checkpoints disagree")


def verify_v2(directory, tiny=False):
    peers = 4 if tiny else PEERS
    prefixes = 100 if tiny else PREFIXES
    shape = (
        SHAPE.replace("rr1000-v1:peers=1000;prefixes=100000", "rrtiny-v1:peers=4;prefixes=100")
        if tiny
        else SHAPE
    )
    shape_digest = hashlib.sha256(shape.encode()).hexdigest()[:16]
    bitmap_digest = "d4e22dcde16f2746" if tiny else BITMAP_DIGEST
    required = {
        "phase.json",
        "grouped-commit.json",
        "per-peer.tsv",
        "rss.tsv",
        "rss.json",
        "provenance.json",
    }
    missing = sorted(name for name in required if not (directory / name).is_file())
    if missing:
        fail(f"missing evidence: {', '.join(missing)}")

    phase = load(directory / "phase.json")
    if phase.get("schema") != 2:
        fail(f"phase schema: expected 2, got {phase.get('schema')!r}")
    _verify_common_semantics(
        directory, phase, peers, prefixes, shape, shape_digest, bitmap_digest, tiny
    )

    observer = phase.get("resource_observer")
    if phase.get("resource_observer_schema") != 1 or not isinstance(observer, dict):
        fail("phase resource observer is missing or invalid")
    allocator_keys = (
        "jemalloc_allocated_bytes",
        "jemalloc_active_bytes",
        "jemalloc_resident_bytes",
        "jemalloc_mapped_bytes",
    )
    for name in ("established", "staged", "wire"):
        point = observer.get(name)
        if not isinstance(point, dict):
            fail(f"resource checkpoint {name} is missing or invalid")
        for key in ("direct_pid_vmrss_kib", "direct_pid_vmhwm_kib"):
            if type(point.get(key)) is not int or point[key] <= 0:
                fail(f"resource checkpoint {name}.{key} is missing or invalid")
            if point[key] > RSS_LIMIT_KIB:
                fail(f"RSS ceiling exceeded: {name}.{key}={point[key]} KiB")
        for key in allocator_keys:
            if type(point.get(key)) is not int or point[key] <= 0:
                fail(f"resource checkpoint {name}.{key} is missing or invalid")
        if point["jemalloc_allocated_bytes"] > point["jemalloc_active_bytes"]:
            fail(f"resource checkpoint {name} has allocated bytes above active bytes")
    rss = load(directory / "rss.json")
    if rss.get("schema") != 2 or rss.get("checkpoints") != observer:
        fail("phase and RSS JSON resource checkpoints disagree")
    sampler_max = rss.get("process_tree_sampler_max_rss_kib")
    if type(sampler_max) is not int or sampler_max <= 0:
        fail("process-tree RSS maximum is missing or invalid")
    if sampler_max > RSS_LIMIT_KIB:
        fail(f"RSS ceiling exceeded: process_tree_sampler_max_rss_kib={sampler_max} KiB")
    hwms = [observer[name]["direct_pid_vmhwm_kib"] for name in ("established", "staged", "wire")]
    values = [observer[name]["direct_pid_vmrss_kib"] for name in ("established", "staged", "wire")]
    if len(hwms) != len(values):
        fail(f"resource checkpoint sample count mismatch: {len(hwms)} VmHWM vs {len(values)} VmRSS")
    if any(hwm < value for hwm, value in zip(hwms, values)):
        fail("VmHWM is below VmRSS")
    if any(
        current + VMHWM_REGRESSION_TOLERANCE_KIB < previous
        for previous, current in zip(hwms, hwms[1:])
    ):
        fail(
            "VmHWM regression exceeds "
            f"{VMHWM_REGRESSION_TOLERANCE_KIB} KiB accounting tolerance"
        )
    _verify_rss_tsv(directory, observer, sampler_max)
    _verify_provenance(directory)
    return "PASS: fixed rr1000 receipt is complete and exact"


def _validate_scope_ownership(directory, scope):
    ownership_path = directory / "ownership.jsonl"
    if not ownership_path.is_file():
        invalid("missing sampled scope ownership log ownership.jsonl")
    sup = scope.get("scope_process")
    binary = scope.get("binary_process")
    cgroup = scope.get("cgroup_path")
    if not isinstance(sup, dict) or not isinstance(binary, dict) or not isinstance(cgroup, str):
        invalid("missing scope process or binary process identity")
    if binary.get("parent_pid") != sup.get("pid") or binary.get("pid") == sup.get("pid"):
        invalid("invalid scope supervisor/child process relationship")
    for proc in (sup, binary):
        if type(proc.get("pid")) is not int or proc["pid"] <= 0:
            invalid("invalid scoped process pid")
        if type(proc.get("start_ticks")) is not int or proc["start_ticks"] <= 0:
            invalid("invalid scoped process start_ticks")
    owned = {sup["pid"]: sup}
    active = {sup["pid"]: sup, binary["pid"]: binary}
    try:
        lines = ownership_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as err:
        invalid(f"unreadable sampled ownership log: {err}")
    if not lines:
        invalid("empty sampled ownership log")
    try:
        samples = [json.loads(line) for line in lines]
    except json.JSONDecodeError as err:
        invalid(f"malformed sampled ownership log ownership.jsonl: {err}")
    if not all(isinstance(sample, dict) for sample in samples):
        invalid("malformed sampled ownership entry in ownership.jsonl")
    if (
        samples[0].get("phase") != "before"
        or samples[-1].get("phase") != "after"
        or not any(sample.get("phase") == "active" for sample in samples)
    ):
        invalid("incomplete sampled scope ownership phases (need before, active, after)")
    prev_rank = -1
    for sample in samples:
        phase = sample.get("phase")
        rank = PHASE_RANK.get(phase)
        if rank is None:
            invalid(f"unknown sampled ownership phase {phase!r}")
        if rank < prev_rank:
            invalid(f"out-of-order sampled ownership phase {phase!r}")
        prev_rank = rank
        try:
            recovery_memory.check_ownership(sample, active if phase == "active" else owned, cgroup)
        except (recovery_memory.InvalidReceipt, KeyError, TypeError, ValueError) as err:
            invalid(f"sampled scope ownership check failed: {err}")


def _check_outer_scope_oom(directory):
    """Classify an independently recorded systemd oom-kill result as FAIL (never INVALID),
    even when scope.json is missing, truncated, or partial because OOM killed the supervisor."""
    outer_path = directory / "scope-outer.json"
    if not outer_path.is_file():
        return
    outer = load_v3_json(outer_path, "scope-outer.json")
    if outer.get("systemd_result") == "oom-kill":
        fail(
            f"systemd scope OOM-killed (independent scope-outer.json Result=oom-kill; "
            f"unit={outer.get('unit')!r}, scope_rc={outer.get('scope_rc')!r})"
        )


def _check_scope_v3(directory, *, tiny, grade_limit_bytes):
    scope_path = directory / "scope.json"
    if not scope_path.is_file():
        _check_outer_scope_oom(directory)
        invalid("missing scope.json for v3 receipt")
    try:
        scope = load_v3_json(scope_path, "scope.json")
    except InvalidReceipt:
        _check_outer_scope_oom(directory)
        raise
    if scope.get("schema") != 1:
        _check_outer_scope_oom(directory)
        invalid("malformed scope.json schema")

    mode = scope.get("scope_mode")
    if mode == "unavailable_smoke":
        if not tiny:
            invalid("fenced cgroup v2 scope is required for --full receipts")
        return scope, None, None
    if mode != "fenced_cgroup_v2":
        _check_outer_scope_oom(directory)
        invalid(f"unsupported scope_mode {mode!r}")

    before = scope.get("memory_before")
    after = scope.get("memory_after")

    # Compute the strictest applicable peak ceiling for breach precedence so a CLI option
    # or tampered scope field can NEVER turn a real breach green.
    breach_limit = CGROUP_PEAK_LIMIT_BYTES
    if type(grade_limit_bytes) is int and 0 < grade_limit_bytes < breach_limit:
        breach_limit = grade_limit_bytes
    recorded_grade = scope.get("grade_limit_bytes")
    if type(recorded_grade) is int and 0 < recorded_grade < breach_limit:
        breach_limit = recorded_grade

    # Classify actual memory breaches and OOM/pressure events FIRST, even if the child was
    # killed before writing phase.json or the supervisor died mid-write: never downgrade to INVALID.
    if isinstance(after, dict):
        for key in BREACH_EVENT_KEYS:
            val = after.get(f"memory.events.{key}")
            if type(val) is int and val > 0:
                fail(
                    f"cgroup memory pressure/OOM breach: memory.events.{key}={val} "
                    f"(child exit={scope.get('exit')})"
                )
        after_peak = after.get("memory.peak")
        if type(after_peak) is int and after_peak > breach_limit:
            fail(
                f"cgroup peak memory ceiling exceeded: {after_peak} bytes > "
                f"{breach_limit} bytes"
            )

    _check_outer_scope_oom(directory)

    scope_sampler_max = scope.get("sampler_max_rss_kib")
    if type(scope_sampler_max) is int and scope_sampler_max > RSS_LIMIT_KIB:
        fail(
            f"RSS ceiling exceeded in scope supervisor: "
            f"sampler_max_rss_kib={scope_sampler_max} KiB > {RSS_LIMIT_KIB} KiB"
        )

    failure_path = directory / "failure.json"
    if failure_path.is_file():
        try:
            failure_doc = load(failure_path)
        except (OSError, json.JSONDecodeError):
            failure_doc = {}
        if isinstance(failure_doc, dict) and failure_doc.get("root_failure") == "rss_ceiling":
            fail(
                f"RSS ceiling exceeded during run: observed_kib={failure_doc.get('observed_kib')} > "
                f"limit_kib={failure_doc.get('limit_kib')}"
            )

    # Reject any attempt to loosen the frozen 4 GiB ceiling via CLI or scope.json.
    if type(grade_limit_bytes) is not int or grade_limit_bytes <= 0 or grade_limit_bytes > CGROUP_PEAK_LIMIT_BYTES:
        invalid(
            f"--grade-limit-bytes ({grade_limit_bytes}) may only lower the limit for negative "
            f"controls, never exceed the frozen {CGROUP_PEAK_LIMIT_BYTES} byte ceiling"
        )
    if recorded_grade != grade_limit_bytes:
        invalid(
            f"scope.json grade_limit_bytes ({recorded_grade!r}) disagrees with "
            f"expected limit ({grade_limit_bytes})"
        )
    recorded_enforcement = scope.get("enforcement_max_bytes")
    if grade_limit_bytes == CGROUP_PEAK_LIMIT_BYTES:
        if recorded_enforcement != CGROUP_ENFORCEMENT_MAX_BYTES:
            invalid(
                f"scope.json enforcement_max_bytes ({recorded_enforcement!r}) must equal "
                f"approved {CGROUP_ENFORCEMENT_MAX_BYTES} bytes on full runs"
            )
    elif type(recorded_enforcement) is not int or recorded_enforcement <= grade_limit_bytes:
        invalid(
            f"scope.json enforcement_max_bytes ({recorded_enforcement!r}) must exceed "
            f"grade_limit_bytes ({grade_limit_bytes})"
        )

    # Now enforce scope instrument integrity (missing/broken evidence -> INVALID).
    unit = scope.get("unit")
    cgroup_path = scope.get("cgroup_path")
    if not isinstance(unit, str) or not SCOPE_UNIT_RE.fullmatch(unit):
        invalid(f"invalid or missing systemd scope unit {unit!r}")
    if (
        not isinstance(cgroup_path, str)
        or not cgroup_path.startswith("/sys/fs/cgroup/")
        or pathlib.Path(cgroup_path).name != unit
    ):
        invalid(f"scope.json cgroup_path ({cgroup_path!r}) disagrees with unit ({unit!r})")
    if scope.get("ownership_sampling") != "periodic_non_exhaustive":
        invalid("scope.json must declare non-exhaustive periodic ownership sampling")
    if type(scope_sampler_max) is not int or scope_sampler_max <= 0:
        invalid("scope.json sampler_max_rss_kib is missing or invalid")
    if not isinstance(before, dict) or not isinstance(after, dict):
        invalid("missing cgroup memory_before or memory_after snapshot")

    for label, snap in (("memory_before", before), ("memory_after", after)):
        mem_max = snap.get("memory.max")
        if type(mem_max) is not int or mem_max != recorded_enforcement:
            invalid(
                f"{label} memory.max ({mem_max!r}) disagrees with "
                f"scope enforcement_max_bytes ({recorded_enforcement})"
            )
        if mem_max <= grade_limit_bytes:
            invalid(
                f"{label} memory.max ({mem_max} bytes) must exceed grade limit "
                f"({grade_limit_bytes} bytes) so peaks are not clipped at the ceiling"
            )
        for key in recovery_memory.SCALARS:
            if type(snap.get(key)) is not int or snap[key] < 0:
                invalid(f"{label} missing or invalid {key}")
        if snap["memory.swap.max"] != 0:
            invalid(f"{label} missing zero swap fence: memory.swap.max={snap['memory.swap.max']}")
        if snap["memory.swap.current"] != 0 or snap["memory.swap.peak"] != 0:
            invalid(
                f"{label} swap usage invalidates receipt: "
                f"current={snap['memory.swap.current']} peak={snap['memory.swap.peak']}"
            )
        if snap["memory.peak"] < snap["memory.current"] or snap["memory.peak"] <= 0:
            invalid(
                f"{label} inconsistent memory.peak={snap['memory.peak']} vs current={snap['memory.current']}"
            )
        for key in ALL_EVENT_KEYS:
            ev = snap.get(f"memory.events.{key}")
            if type(ev) is not int or ev < 0:
                invalid(f"{label} missing or invalid memory.events.{key}")
        for key in STAT_KEYS:
            sv = snap.get(f"memory.stat.{key}")
            if type(sv) is not int or sv < 0:
                invalid(f"{label} missing or invalid memory.stat.{key}")

    if after["memory.peak"] < before["memory.peak"]:
        invalid(
            f"cgroup memory.peak regressed across scope lifetime: "
            f"before={before['memory.peak']} after={after['memory.peak']}"
        )

    _validate_scope_ownership(directory, scope)

    if scope.get("error"):
        invalid(f"scope supervisor error: {scope['error']}")
    if scope.get("timeout"):
        fail("rrtransport child exceeded timeout")
    if scope.get("exit") != 0:
        fail(f"rrtransport child exited non-zero without memory breach: exit={scope.get('exit')}")

    return scope, before["memory.peak"], after["memory.peak"]


def verify_v3(directory, *, tiny=False, grade_limit_bytes=CGROUP_PEAK_LIMIT_BYTES):
    scope, before_peak, after_peak = _check_scope_v3(
        directory, tiny=tiny, grade_limit_bytes=grade_limit_bytes
    )
    fenced = scope["scope_mode"] == "fenced_cgroup_v2"

    required = {
        "phase.json",
        "grouped-commit.json",
        "per-peer.tsv",
        "rss.tsv",
        "rss.json",
        "provenance.json",
    }
    missing = sorted(name for name in required if not (directory / name).is_file())
    if missing:
        invalid(f"missing evidence: {', '.join(missing)}")

    peers = 4 if tiny else PEERS
    prefixes = 100 if tiny else PREFIXES
    shape = (
        SHAPE.replace("rr1000-v1:peers=1000;prefixes=100000", "rrtiny-v1:peers=4;prefixes=100")
        if tiny
        else SHAPE
    )
    shape_digest = hashlib.sha256(shape.encode()).hexdigest()[:16]
    bitmap_digest = "d4e22dcde16f2746" if tiny else BITMAP_DIGEST

    phase = load_v3_json(directory / "phase.json", "phase.json")
    if phase.get("schema") != 3:
        invalid(f"phase schema: expected 3, got {phase.get('schema')!r}")
    _verify_common_semantics(
        directory, phase, peers, prefixes, shape, shape_digest, bitmap_digest, tiny, v3=True
    )

    identity = phase.get("process_identity")
    if not isinstance(identity, dict):
        invalid("missing phase process_identity")
    id_pid = identity.get("pid")
    id_ticks = identity.get("start_ticks")
    id_exe = identity.get("exe_path")
    id_cg = identity.get("cgroup_path")
    if (
        type(id_pid) is not int
        or id_pid <= 0
        or type(id_ticks) is not int
        or id_ticks <= 0
        or not isinstance(id_exe, str)
        or not id_exe
        or not isinstance(id_cg, str)
        or not id_cg.startswith("/")
    ):
        invalid("malformed phase process_identity")

    if fenced:
        bin_proc = scope["binary_process"]
        expected_rel_cg = scope["cgroup_path"].removeprefix("/sys/fs/cgroup")
        if (id_pid, id_ticks) != (bin_proc["pid"], bin_proc["start_ticks"]):
            invalid("phase process_identity does not match scoped binary process")
        if id_exe != bin_proc.get("executable"):
            invalid(
                f"phase process_identity exe_path ({id_exe!r}) disagrees with "
                f"scoped binary executable ({bin_proc.get('executable')!r})"
            )
        if id_cg != expected_rel_cg:
            invalid(f"phase cgroup_path {id_cg!r} disagrees with scope {expected_rel_cg!r}")

    observer = phase.get("resource_observer")
    if phase.get("resource_observer_schema") != 2 or not isinstance(observer, dict):
        invalid("phase resource observer is missing or invalid for schema 3")

    allocator_keys = (
        "jemalloc_allocated_bytes",
        "jemalloc_active_bytes",
        "jemalloc_resident_bytes",
        "jemalloc_mapped_bytes",
    )
    prev_mono = 0
    prev_cg_peak = before_peak
    for name in ("established", "staged", "wire"):
        point = observer.get(name)
        if not isinstance(point, dict):
            invalid(f"resource checkpoint {name} is missing or invalid")
        mono = point.get("captured_at_mono_ns")
        if type(mono) is not int or mono <= prev_mono:
            invalid(f"checkpoint {name} captured_at_mono_ns={mono!r} is not strictly increasing")
        prev_mono = mono

        if (point.get("pid"), point.get("start_ticks")) != (id_pid, id_ticks):
            invalid(f"checkpoint {name} process identity disagrees with phase process_identity")

        expected_file = f"status-{name}.txt"
        if point.get("raw_status_file") != expected_file:
            invalid(f"checkpoint {name} raw_status_file mismatch")
        status_path = directory / expected_file
        if not status_path.is_file():
            invalid(f"missing archived raw status file {expected_file}")
        try:
            raw_bytes = status_path.read_bytes()
            raw_text = raw_bytes.decode("utf-8")
        except (OSError, UnicodeDecodeError) as err:
            invalid(f"unreadable archived status file {expected_file}: {err}")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if point.get("raw_status_sha256") != digest:
            invalid(f"checkpoint {name} raw_status_sha256 mismatch")
        parsed_status = read_proc_status_fields(raw_text)
        if parsed_status.get("Pid") != id_pid:
            invalid(f"checkpoint {name} archived status Pid mismatch")

        for key, status_key in (
            ("direct_pid_vmrss_kib", "VmRSS"),
            ("direct_pid_vmhwm_kib", "VmHWM"),
        ):
            val = point.get(key)
            if type(val) is not int or val <= 0:
                invalid(f"resource checkpoint {name}.{key} is missing or invalid")
            if parsed_status.get(status_key) != val:
                invalid(
                    f"checkpoint {name}.{key}={val} disagrees with archived "
                    f"{expected_file} {status_key}={parsed_status.get(status_key)}"
                )
            if val > RSS_LIMIT_KIB:
                fail(f"RSS/VmHWM ceiling exceeded: {name}.{key}={val} KiB > {RSS_LIMIT_KIB} KiB")

        if point["direct_pid_vmhwm_kib"] < point["direct_pid_vmrss_kib"]:
            fail(f"VmHWM is below VmRSS at {name}")

        for key in allocator_keys:
            if type(point.get(key)) is not int or point[key] <= 0:
                invalid(f"resource checkpoint {name}.{key} is missing or invalid")
        if point["jemalloc_allocated_bytes"] > point["jemalloc_active_bytes"]:
            fail(f"resource checkpoint {name} has allocated bytes above active bytes")

        cg_cur = point.get("cgroup_scope_memory_current_bytes")
        cg_peak = point.get("cgroup_scope_memory_peak_bytes")
        if fenced:
            if type(cg_cur) is not int or cg_cur <= 0 or type(cg_peak) is not int or cg_peak <= 0:
                invalid(f"checkpoint {name} missing cgroup memory readings in fenced scope")
            if cg_peak < cg_cur:
                invalid(f"checkpoint {name} cgroup peak {cg_peak} < current {cg_cur}")
            if cg_peak > grade_limit_bytes:
                fail(
                    f"cgroup peak memory ceiling exceeded at {name}: "
                    f"{cg_peak} bytes > {grade_limit_bytes} bytes"
                )
            if cg_peak < prev_cg_peak:
                invalid(
                    f"cgroup peak regressed at {name}: {cg_peak} < previous {prev_cg_peak}"
                )
            prev_cg_peak = cg_peak

    if fenced and after_peak < prev_cg_peak:
        invalid(
            f"scope after memory.peak ({after_peak}) regressed below wire checkpoint ({prev_cg_peak})"
        )

    rss = load_v3_json(directory / "rss.json", "rss.json")
    if rss.get("schema") != 3 or rss.get("checkpoints") != observer:
        invalid("phase and RSS JSON v3 resource checkpoints disagree")
    if rss.get("process_identity") != identity:
        invalid("phase and RSS JSON v3 process_identity disagree")
    expected_dip = compute_vmhwm_dip_check(observer)
    if rss.get("vmhwm_dip_check") != expected_dip:
        invalid("RSS JSON v3 vmhwm_dip_check disagrees with raw checkpoint VmHWM values")
    if fenced and rss.get("cgroup_scope_memory_peak_bytes") != after_peak:
        invalid("RSS JSON v3 cgroup_scope_memory_peak_bytes disagrees with scope.json")

    sampler_max = rss.get("process_tree_sampler_max_rss_kib")
    if type(sampler_max) is not int or sampler_max <= 0:
        invalid("process-tree RSS maximum is missing or invalid")
    if sampler_max > RSS_LIMIT_KIB:
        fail(f"RSS ceiling exceeded: process_tree_sampler_max_rss_kib={sampler_max} KiB")
    if fenced and scope["sampler_max_rss_kib"] != sampler_max:
        invalid(
            f"scope.json sampler_max_rss_kib ({scope['sampler_max_rss_kib']}) disagrees with "
            f"rss.json process_tree_sampler_max_rss_kib ({sampler_max})"
        )

    _verify_rss_tsv(directory, observer, sampler_max, v3=True)
    provenance = _verify_provenance(directory, v3=True)
    if fenced:
        if scope["binary_process"].get("exe_sha256") != provenance["rrtransport_binary_sha256"]:
            invalid("scoped binary exe_sha256 disagrees with provenance rrtransport_binary_sha256")

    peak_summary = f"{after_peak} bytes" if fenced else "unavailable_smoke"
    return (
        f"PASS: fixed rr1000 v3 receipt is complete and exact "
        f"(cgroup_peak={peak_summary}; raw_vmhwm_dip_4096kib={expected_dip['status']} "
        f"max_dip={expected_dip['max_dip_kib']} KiB)"
    )


def verify(directory, tiny=False, *, grade_limit_bytes=CGROUP_PEAK_LIMIT_BYTES, require_v3=False):
    directory = pathlib.Path(directory)
    scope_path = directory / "scope.json"
    outer_path = directory / "scope-outer.json"
    phase_path = directory / "phase.json"
    if require_v3 or scope_path.is_file() or outer_path.is_file():
        return verify_v3(directory, tiny=tiny, grade_limit_bytes=grade_limit_bytes)
    if phase_path.is_file():
        phase = load(phase_path)
        if phase.get("schema") == 3:
            invalid("missing scope.json for v3 receipt")
    return verify_v2(directory, tiny=tiny)


def _parse_run_scope_args(argv):
    # --run-scope RECEIPT UNIT BINARY [--grade-limit-bytes N] [--enforcement-max-bytes N]
    #             [--rss-limit-kib N] [--timeout-secs N] -- ARGS...
    if len(argv) < 4:
        invalid("usage: verify_receipt.py --run-scope RECEIPT UNIT BINARY [OPTIONS] -- ARGS...")
    receipt, unit, binary = argv[1], argv[2], argv[3]
    grade_limit = CGROUP_PEAK_LIMIT_BYTES
    enforcement_max = CGROUP_ENFORCEMENT_MAX_BYTES
    rss_limit_kib = RSS_LIMIT_KIB
    timeout_secs = 300
    idx = 4
    while idx < len(argv) and argv[idx] != "--":
        opt = argv[idx]
        if idx + 1 >= len(argv):
            invalid(f"missing value for {opt}")
        val = int(argv[idx + 1])
        if opt == "--grade-limit-bytes":
            grade_limit = val
        elif opt == "--enforcement-max-bytes":
            enforcement_max = val
        elif opt == "--rss-limit-kib":
            rss_limit_kib = val
        elif opt == "--timeout-secs":
            timeout_secs = val
        else:
            invalid(f"unknown option {opt}")
        idx += 2
    if idx >= len(argv) or argv[idx] != "--":
        invalid("missing -- separator before child arguments")
    child_args = argv[idx + 1 :]
    return (
        receipt,
        unit,
        binary,
        child_args,
        grade_limit,
        enforcement_max,
        rss_limit_kib,
        timeout_secs,
    )


def _main(argv):
    if len(argv) >= 2 and argv[1] == "--run-scope":
        (
            receipt,
            unit,
            binary,
            child_args,
            grade_limit,
            enforcement_max,
            rss_limit_kib,
            timeout_secs,
        ) = _parse_run_scope_args(argv[1:])
        run_scope(
            receipt,
            unit,
            binary,
            child_args,
            grade_limit_bytes=grade_limit,
            enforcement_max_bytes=enforcement_max,
            rss_limit_kib=rss_limit_kib,
            timeout_secs=timeout_secs,
        )
        return 0

    if len(argv) == 4 and argv[2] == "--write-rss":
        write_rss(argv[1], argv[3])
        return 0

    if len(argv) < 2:
        fail(
            "usage: verify_receipt.py RECEIPT [--tiny|--full] [--v3] [--grade-limit-bytes N] "
            "| RECEIPT --write-rss SAMPLER_MAX | --run-scope ..."
        )
    receipt = argv[1]
    tiny = False
    require_v3 = False
    grade_limit = CGROUP_PEAK_LIMIT_BYTES
    idx = 2
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--tiny":
            tiny = True
            idx += 1
        elif arg == "--full":
            tiny = False
            idx += 1
        elif arg == "--v3":
            require_v3 = True
            idx += 1
        elif arg == "--grade-limit-bytes" and idx + 1 < len(argv):
            grade_limit = int(argv[idx + 1])
            idx += 2
        else:
            fail(f"unknown argument: {arg}")
    message = verify(
        receipt, tiny=tiny, grade_limit_bytes=grade_limit, require_v3=require_v3
    )
    print(message)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(_main(sys.argv))
    except InvalidReceipt as error:
        print(f"INVALID: {error}")
        sys.exit(2)
    except (OSError, ReceiptFailure, ValueError, json.JSONDecodeError) as error:
        print(f"FAIL: {error}")
        sys.exit(1)
