#!/usr/bin/env python3
"""Bounded management-plane load for the flagship soaks.

Five independent workers exercise the shipped HTTP and ``rbgp`` surfaces.
Only timing, disposition, byte count, and a payload digest are retained; the
potentially large response bodies never enter the JSONL evidence. A non-ok
``rbgp`` result also keeps a bounded excerpt of the CLI's stderr, so a
client-side failure stays attributable without daemon-side evidence. A
``doctor`` run that exits nonzero is the one exception to discarding bodies:
its stdout report is saved, size-capped, next to the JSONL evidence, and the
record names that file plus the red checks that decided the verdict.

``--evpn-peer`` selects the EVPN route-reflector operation set: the unicast
``policy_stats`` and ``rib_prefix`` reads are replaced by the paged EVPN peer
views (``rbgp evpn received|advertised <peer>``) for that never-flapped client.
Each view rotates through Types 1–5. A successful received read also checks
one ``evpn best --neighbor <peer>`` page with the same filter.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import BinaryIO, Callable, Optional


OPERATIONS = ("metrics", "neighbor", "policy_stats", "rib_prefix", "doctor")
EVPN_OPERATIONS = ("metrics", "neighbor", "evpn_received", "evpn_advertised", "doctor")
EVPN_ROUTE_TYPES = (1, 2, 3, 4, 5)
EVPN_VIEWS = {
    "evpn_received": "received",
    "evpn_advertised": "advertised",
    "evpn_best": "best",
}

# `rbgp doctor` exits 2 when it wrote a bundle but at least one check is red;
# that is a report, not a CLI failure, so its JSON is still validated.
DOCTOR_REPORT_EXIT = 2

# Per-peer session/flap checks are excluded from the soak assertion: the
# scenario deliberately trips the designated member, and the run already gates
# session count, flap budget, and the whole trip evidence chain far more
# exactly than doctor's fleet-wide heuristics can. What doctor uniquely adds
# is the host/daemon configuration verdict (rlimits, disk, listener, caches).
DOCTOR_PEER_CHECK_PREFIX = "peer."
MAX_PAYLOAD_BYTES = 16 * 1024 * 1024
MAX_RECORD_BYTES = 4096
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
# Raw stderr bytes kept on a non-ok CLI record. JSON escaping can grow each
# byte to six, so 512 bytes still fits MAX_RECORD_BYTES with every other field.
STDERR_EXCERPT_BYTES = 512
# A nonzero doctor exit keeps at most this much of its stdout report (about
# 270 KB at 1000 peers), in a per-attempt file beside the JSONL evidence.
DOCTOR_OUTPUT_BYTES = 4 * 1024 * 1024
# Failing check names carried in the bounded JSONL record; the saved report
# holds the full list and every check's detail.
DOCTOR_FAILED_CHECKS_MAX = 4
DOCTOR_CHECK_NAME_CHARS = 64
# First schedule of each worker, as a fraction of the metrics interval after
# load start. The CLI reads sit between `/metrics` ticks, apart from each
# other, so they do not systematically land on a scrape's render.
PHASE_FRACTIONS = {
    "metrics": 0.0,
    "neighbor": 0.35,
    "policy_stats": 0.5,
    "rib_prefix": 0.65,
    "doctor": 0.8,
}
# The EVPN views take the slots of the unicast reads they replace.
EVPN_PHASE_FRACTIONS = {
    "metrics": 0.0,
    "neighbor": 0.35,
    "evpn_received": 0.5,
    "evpn_advertised": 0.65,
    "doctor": 0.8,
}


@dataclass(frozen=True)
class ProbeResult:
    exit_code: Optional[int]
    result: str
    byte_count: int
    sha256: str
    stderr_excerpt: Optional[str] = None
    # Doctor only, on a nonzero exit: the capped stdout report and the names
    # of the configuration checks that were red in it.
    doctor_output: Optional[bytes] = None
    failed_checks: tuple[str, ...] = ()
    # CLI only: monotonic spawn and exit of the child, so the recorded
    # duration excludes output validation.
    child_monotonic: Optional[tuple[float, float]] = None


def _stderr_excerpt(stream: BinaryIO) -> str:
    stream.seek(0)
    return stream.read(STDERR_EXCERPT_BYTES).decode("utf-8", "replace")


def _payload_fingerprint(stream: BinaryIO) -> tuple[Optional[bytes], int, str]:
    """Hash a stream while retaining at most MAX_PAYLOAD_BYTES."""
    digest = hashlib.sha256()
    retained = bytearray()
    total = 0
    while True:
        chunk = stream.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        digest.update(chunk)
        if len(retained) < MAX_PAYLOAD_BYTES:
            remaining = MAX_PAYLOAD_BYTES - len(retained)
            retained.extend(chunk[:remaining])
    payload = bytes(retained) if total <= MAX_PAYLOAD_BYTES else None
    return payload, total, digest.hexdigest()


def validate_metrics(status: int, payload: Optional[bytes], byte_count: int) -> str:
    if status != 200:
        return "http_status"
    if byte_count == 0:
        return "empty"
    if payload is None:
        return "payload_too_large"
    return "ok"


def validate_evpn_view(
    operation: str, value: object, peer: str, route_type: Optional[int],
) -> str:
    """Received and source-filtered best rows come from `peer`; advertised rows never do."""
    if type(route_type) is not int or route_type not in EVPN_ROUTE_TYPES:
        return "route"
    if (
        not isinstance(value, dict)
        or value.get("view") != EVPN_VIEWS[operation]
        or value.get("neighbor") != peer
        or not isinstance(value.get("routes"), list)
        or isinstance(value.get("total_count"), bool)
        or not isinstance(value.get("total_count"), int)
    ):
        return "schema"
    routes = value["routes"]
    if not routes:
        # Only the ordinary Type 2 and 5 windows persist between injections.
        if route_type in (2, 5) or value["total_count"] != 0 or value.get("next_page_token") != "":
            return "route"
        return "ok"
    if value["total_count"] < len(routes):
        return "route"
    from_peer = operation != "evpn_advertised"
    for row in routes:
        if (
            not isinstance(row, dict)
            or type(row.get("route_type")) is not int
            or row["route_type"] != route_type
            or not isinstance(row.get("peer_address"), str)
            or not row["peer_address"]
            or (row["peer_address"] == peer) != from_peer
        ):
            return "route"
    return "ok"


def rs_stub_address(index: int) -> str:
    return f"127.1.{index // 200}.{index % 200 + 1}"


def validate_cli_json(
    operation: str,
    payload: Optional[bytes],
    peer_count: int,
    route_prefix: str,
    static_roster: Optional[frozenset[str]] = None,
    *,
    route_type: Optional[int] = None,
) -> str:
    """`route_prefix` is the EVPN peer address for the EVPN view operations."""
    if payload is None:
        return "payload_too_large"
    try:
        value = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "json"
    if operation == "neighbor":
        if not isinstance(value, list):
            return "schema"
        if static_roster is not None:
            # A RIB-only retention row has no inventory entry, so is_dynamic
            # defaults to false. Neither kind of extra may mask a lost member.
            if len(value) not in (peer_count, peer_count + 1):
                return "cardinality"
            static = set()
            extra_seen = False
            for row in value:
                if (not isinstance(row, dict) or not isinstance(row.get("address"), str)
                        or not isinstance(row.get("is_dynamic"), bool)):
                    return "schema"
                if row["is_dynamic"] or row.get("retention_only") is True:
                    if extra_seen or row["address"] != rs_stub_address(peer_count):
                        return "cardinality"
                    extra_seen = True
                else:
                    static.add(row["address"])
            if static != static_roster or len(value) != peer_count + extra_seen:
                return "cardinality"
            return "ok"
        return "ok" if len(value) == peer_count else "cardinality"
    if operation == "policy_stats":
        if not isinstance(value, dict) or not isinstance(value.get("chains"), list):
            return "schema"
        return "ok"
    if operation == "rib_prefix":
        if not isinstance(value, list):
            return "schema"
        if len(value) != 1 or not isinstance(value[0], dict):
            return "route"
        return "ok" if value[0].get("prefix") == route_prefix else "route"
    if operation in EVPN_VIEWS:
        return validate_evpn_view(operation, value, route_prefix, route_type)
    if operation == "doctor":
        return validate_doctor(value)
    raise ValueError(f"unsupported CLI operation: {operation}")


def doctor_failed_checks(value: object) -> Optional[list[str]]:
    """Red configuration check names, or None when the report is malformed."""
    if not isinstance(value, dict) or not isinstance(value.get("bundle"), str):
        return None
    checks = value.get("checks")
    if not isinstance(checks, list) or not checks:
        return None
    for check in checks:
        if not isinstance(check, dict) or not isinstance(check.get("name"), str):
            return None
        if check.get("status") not in ("ok", "warn", "fail"):
            return None
    if not isinstance(value.get("ok"), bool):
        return None
    any_failure = any(check["status"] == "fail" for check in checks)
    if value["ok"] != (not any_failure):
        return None
    return [
        check["name"]
        for check in checks
        if check["status"] == "fail"
        and not check["name"].startswith(DOCTOR_PEER_CHECK_PREFIX)
    ]


def validate_doctor(value: object) -> str:
    """Configuration verdict from one `rbgp doctor --json` report."""
    failed = doctor_failed_checks(value)
    if failed is None:
        return "schema"
    return "doctor_check_failed" if failed else "ok"


def _doctor_evidence(
    stream: BinaryIO, payload: Optional[bytes]
) -> tuple[bytes, tuple[str, ...]]:
    """Capped report bytes plus bounded red check names.

    Names keep only printable ASCII that JSON does not escape, so the record
    stays within MAX_RECORD_BYTES next to a worst-case stderr excerpt.
    """
    stream.seek(0)
    retained = stream.read(DOCTOR_OUTPUT_BYTES)
    try:
        failed = doctor_failed_checks(json.loads(payload)) if payload else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        failed = None
    names = tuple(
        "".join(
            c if " " <= c <= "~" and c not in '"\\' else "?"
            for c in name[:DOCTOR_CHECK_NAME_CHARS]
        )
        for name in (failed or [])[:DOCTOR_FAILED_CHECKS_MAX]
    )
    return retained, names


def probe_metrics(
    url: str,
    timeout_seconds: float,
    opener: Callable[..., object] = urllib.request.urlopen,
) -> ProbeResult:
    status: Optional[int] = None
    try:
        with opener(url, timeout=timeout_seconds) as response:
            status = int(response.status)
            payload, byte_count, digest = _payload_fingerprint(response)
    except urllib.error.HTTPError as error:
        status = int(error.code)
        payload, byte_count, digest = _payload_fingerprint(error)
    except (TimeoutError, socket.timeout):
        return ProbeResult(None, "timeout", 0, EMPTY_SHA256)
    except urllib.error.URLError as error:
        if isinstance(error.reason, (TimeoutError, socket.timeout)):
            return ProbeResult(None, "timeout", 0, EMPTY_SHA256)
        return ProbeResult(None, "http_error", 0, EMPTY_SHA256)
    except OSError:
        return ProbeResult(None, "http_error", 0, EMPTY_SHA256)
    result = validate_metrics(status, payload, byte_count)
    return ProbeResult(status, result, byte_count, digest)


def run_cli_command(
    argv: list[str],
    operation: str,
    timeout_seconds: float,
    peer_count: int,
    route_prefix: str,
    static_roster: Optional[frozenset[str]] = None,
    *,
    route_type: Optional[int] = None,
) -> ProbeResult:
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        # A blocking wait() stamps the exit when waitpid returns. A timed
        # wait (subprocess.run(timeout=)) polls with sleeps of up to 50 ms
        # and rounds every duration up to its next poll point, so the
        # deadline is a watchdog that kills the child instead.
        expired = threading.Event()
        started = time.monotonic()
        child = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr
        )

        def expire() -> None:
            expired.set()
            child.kill()

        watchdog = threading.Timer(timeout_seconds, expire)
        watchdog.start()
        try:
            returncode = child.wait()
        finally:
            watchdog.cancel()
        child_monotonic = (started, time.monotonic())
        if expired.is_set():
            stdout.seek(0)
            _, byte_count, digest = _payload_fingerprint(stdout)
            return ProbeResult(
                None, "timeout", byte_count, digest, _stderr_excerpt(stderr),
                child_monotonic=child_monotonic,
            )
        stdout.seek(0)
        payload, byte_count, digest = _payload_fingerprint(stdout)
        reported = operation == "doctor" and returncode == DOCTOR_REPORT_EXIT
        if returncode != 0 and not reported:
            result = "cli_exit"
        else:
            result = validate_cli_json(
                operation, payload, peer_count, route_prefix, static_roster,
                route_type=route_type,
            )
        excerpt = None if result == "ok" else _stderr_excerpt(stderr)
        doctor_output, failed_checks = None, ()
        if operation == "doctor" and returncode != 0:
            doctor_output, failed_checks = _doctor_evidence(stdout, payload)
            # A hard error can still print red JSON; only a validated report
            # names checks, or the analyzer rejects the record.
            if result != "doctor_check_failed":
                failed_checks = ()
    return ProbeResult(
        returncode, result, byte_count, digest, excerpt,
        doctor_output, failed_checks, child_monotonic,
    )


def cli_commands(
    rbgp: str, uds: str, route_prefix: str, doctor_bundle: str,
    evpn_peer: Optional[str] = None,
) -> dict[str, list[str]]:
    base = [rbgp, "-s", uds, "--json"]
    commands = {
        "neighbor": [*base, "neighbor"],
        # One fixed bundle path, rewritten in place: a defaulted output name
        # is timestamped and would accumulate a tarball per attempt.
        "doctor": [*base, "doctor", "--output", doctor_bundle],
    }
    if evpn_peer is None:
        commands["policy_stats"] = [*base, "policy", "stats", "--direction", "both"]
        commands["rib_prefix"] = [*base, "rib", "--prefix", route_prefix]
    else:
        # The worker appends the same --route-type it passes to validation.
        commands["evpn_received"] = [*base, "evpn", "received", evpn_peer]
        commands["evpn_advertised"] = [*base, "evpn", "advertised", evpn_peer]
        commands["evpn_best"] = [*base, "evpn", "best", "--neighbor", evpn_peer]
    return commands


class JsonlSink:
    """One bounded append per record; the terminal summary is fsynced."""

    def __init__(self, path: str) -> None:
        self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        self._lock = threading.Lock()
        self._closed = False

    def write(self, record: dict, *, terminal: bool = False) -> None:
        encoded = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if len(encoded) > MAX_RECORD_BYTES:
            raise RuntimeError(f"management-plane JSONL record exceeds {MAX_RECORD_BYTES} bytes")
        with self._lock:
            if self._closed:
                raise RuntimeError("management-plane JSONL sink is closed")
            view = memoryview(encoded)
            while view:
                written = os.write(self._fd, view)
                if written <= 0:
                    raise RuntimeError("management-plane JSONL append made no progress")
                view = view[written:]
            if terminal:
                os.fsync(self._fd)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            os.close(self._fd)


class ManagementPlaneLoad:
    def __init__(
        self,
        *,
        output: str,
        metrics_url: str,
        rbgp: str,
        uds: str,
        peer_count: int,
        route_prefix: str,
        doctor_bundle: str,
        metrics_interval_seconds: float,
        cli_interval_seconds: float,
        doctor_interval_seconds: float,
        timeout_seconds: float,
        evpn_peer: Optional[str] = None,
        rs_neighbor_churn: bool = False,
    ) -> None:
        self.sink = JsonlSink(output)
        self.operations = OPERATIONS if evpn_peer is None else EVPN_OPERATIONS
        # The identity the analyzer matches: the unicast route the RIB read
        # asks for, or the EVPN client whose peer views are read.
        self.identity = (
            {"route_prefix": route_prefix} if evpn_peer is None
            else {"evpn_peer": evpn_peer}
        )
        self.static_roster = None
        if rs_neighbor_churn:
            self.static_roster = frozenset(map(rs_stub_address, range(peer_count)))
            self.identity["neighbor_churn"] = True
        self.subject = route_prefix if evpn_peer is None else evpn_peer
        self.evidence_dir = os.path.dirname(os.path.abspath(output))
        self.metrics_url = metrics_url
        self.peer_count = peer_count
        self.route_prefix = route_prefix
        self.timeout_seconds = timeout_seconds
        self.intervals = {
            operation: metrics_interval_seconds if operation == "metrics"
            else doctor_interval_seconds if operation == "doctor"
            else cli_interval_seconds
            for operation in self.operations
        }
        # Wrapped into each operation's own interval: the knobs are independent.
        fractions = PHASE_FRACTIONS if evpn_peer is None else EVPN_PHASE_FRACTIONS
        self.phase_offsets = {
            operation: round(
                fractions[operation] * metrics_interval_seconds
                % self.intervals[operation], 6,
            )
            for operation in self.operations
        }
        self.commands = cli_commands(rbgp, uds, route_prefix, doctor_bundle, evpn_peer)
        self.stop = threading.Event()
        self.counter_lock = threading.Lock()
        self.counts = {
            operation: {"scheduled": 0, "completed": 0, "missed": 0}
            for operation in self.operations
        }
        self.started_monotonic = time.monotonic()
        self.stop_requested_monotonic: Optional[float] = None
        self.worker_error: Optional[str] = None

    def _mark(self, operation: str, field: str, amount: int = 1) -> None:
        with self.counter_lock:
            self.counts[operation][field] += amount

    def _record_worker_error(self, error: str) -> None:
        with self.counter_lock:
            if self.worker_error is None:
                self.worker_error = error

    def _worker_error(self) -> Optional[str]:
        with self.counter_lock:
            return self.worker_error

    def _save_doctor_output(self, attempt: int, report: bytes) -> str:
        """Write one nonzero-exit doctor report; return its file name."""
        name = f"doctor-report-{attempt:04d}.json"
        fd = os.open(
            os.path.join(self.evidence_dir, name),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644,
        )
        with os.fdopen(fd, "wb") as f:
            f.write(report)
        return name

    def _probe(self, operation: str, route_type: Optional[int] = None) -> ProbeResult:
        if operation == "metrics":
            return probe_metrics(self.metrics_url, self.timeout_seconds)
        argv = self.commands[operation]
        if operation in EVPN_VIEWS:
            argv = [*argv, "--route-type", str(route_type)]
        return run_cli_command(
            argv, operation, self.timeout_seconds, self.peer_count, self.subject,
            self.static_roster, route_type=route_type,
        )

    def _probe_record(self, operation: str, route_type: Optional[int] = None) -> dict:
        started = time.monotonic()
        result = self._probe(operation) if route_type is None else self._probe(operation, route_type)
        completed = time.monotonic()
        if result.child_monotonic is not None:
            started, completed = result.child_monotonic
        record = {
            "started_monotonic": round(started, 6),
            "completed_monotonic": round(completed, 6),
            "duration_ms": round((completed - started) * 1000, 3),
            "exit": result.exit_code,
            "result": result.result,
            "bytes": result.byte_count,
            "sha256": result.sha256,
        }
        if route_type is not None:
            record["route_type"] = route_type
        if result.stderr_excerpt is not None:
            record["stderr_excerpt"] = result.stderr_excerpt
        if result.doctor_output is not None:
            with self.counter_lock:
                attempt = self.counts[operation]["completed"] + 1
            record["doctor_output"] = self._save_doctor_output(attempt, result.doctor_output)
        if result.failed_checks:
            record["failed_checks"] = list(result.failed_checks)
        return record

    def _evpn_record(self, operation: str, attempt: int) -> dict:
        route_type = EVPN_ROUTE_TYPES[attempt % len(EVPN_ROUTE_TYPES)]
        record = self._probe_record(operation, route_type)
        if operation == "evpn_received" and record["result"] == "ok" and not self.stop.is_set():
            # Keep the peer read's own timing and digest. The analyzer gates
            # the parent result, so a failed best read must fail it too.
            best = self._probe_record("evpn_best", route_type)
            record["best"] = best
            if best["result"] != "ok":
                record["result"] = "best_" + best["result"]
        return record

    def request_stop(self) -> None:
        with self.counter_lock:
            if self.stop_requested_monotonic is None:
                self.stop_requested_monotonic = time.monotonic()
        self.stop.set()

    def _worker(self, operation: str) -> None:
        interval = self.intervals[operation]
        due = self.started_monotonic + self.phase_offsets[operation]
        attempt = 0
        try:
            while not self.stop.is_set():
                delay = due - time.monotonic()
                if delay > 0 and self.stop.wait(delay):
                    break
                if self.stop.is_set():
                    break
                self._mark(operation, "scheduled")
                if operation in EVPN_VIEWS:
                    record = self._evpn_record(operation, attempt)
                    attempt += 1
                else:
                    record = self._probe_record(operation)
                self._mark(operation, "completed")
                record["record"] = "operation"
                record["scheduled_monotonic"] = round(due, 6)
                record["operation"] = operation
                self.sink.write(record)
                due += interval
                if self.stop.is_set():
                    break
                now = time.monotonic()
                if due <= now:
                    missed = math.floor((now - due) / interval) + 1
                    self._mark(operation, "scheduled", missed)
                    self._mark(operation, "missed", missed)
                    due += missed * interval
        except Exception as error:  # evidence and parent lifecycle handle failure
            self._record_worker_error(f"{operation}:{type(error).__name__}")
            self.stop.set()

    def run(self) -> int:
        self.sink.write({
            "record": "start",
            "started_monotonic": round(self.started_monotonic, 6),
            "operations": list(self.operations),
            "interval_seconds": self.intervals,
            "phase_offset_seconds": self.phase_offsets,
            "timeout_seconds": self.timeout_seconds,
            "peer_count": self.peer_count,
            **self.identity,
        })
        workers = [
            threading.Thread(
                target=self._worker,
                args=(operation,),
                name=operation,
                daemon=True,
            )
            for operation in self.operations
        ]
        for worker in workers:
            worker.start()
        while not self.stop.wait(1.0):
            if self._worker_error() is not None:
                break
        for worker in workers:
            worker.join(self.timeout_seconds + 1.0)
        if self._worker_error() is not None or any(worker.is_alive() for worker in workers):
            self.sink.close()
            return 1
        completed_monotonic = time.monotonic()
        completed_unix = time.time()
        if self.stop_requested_monotonic is None:
            self.sink.close()
            return 1
        scheduled = {op: self.counts[op]["scheduled"] for op in self.operations}
        completed = {op: self.counts[op]["completed"] for op in self.operations}
        missed = {op: self.counts[op]["missed"] for op in self.operations}
        self.sink.write({
            "record": "summary",
            "started_monotonic": round(self.started_monotonic, 6),
            "stop_requested_monotonic": round(self.stop_requested_monotonic, 6),
            "completed_monotonic": round(completed_monotonic, 6),
            "completed_unix": completed_unix,
            "operation": "summary",
            "duration_ms": round(
                (completed_monotonic - self.started_monotonic) * 1000, 3
            ),
            "exit": 0,
            "result": "clean_sigterm",
            "bytes": 0,
            "sha256": EMPTY_SHA256,
            "signal": "SIGTERM",
            "scheduled": scheduled,
            "completed": completed,
            "missed": missed,
            "interval_seconds": self.intervals,
            "timeout_seconds": self.timeout_seconds,
            "peer_count": self.peer_count,
            **self.identity,
        }, terminal=True)
        self.sink.close()
        return 0


def positive_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return parsed


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--metrics-url", required=True)
    parser.add_argument("--rbgp", required=True)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--peers", required=True, type=positive_int)
    parser.add_argument("--rs-neighbor-churn", action="store_true")
    parser.add_argument("--route-prefix", default="20.0.0.0/24")
    parser.add_argument("--evpn-peer", default=None,
                        help="EVPN RR mode: read this client's EVPN peer views")
    parser.add_argument("--doctor-bundle", required=True)
    parser.add_argument("--metrics-interval", type=positive_float, default=1.0)
    parser.add_argument("--cli-interval", type=positive_float, default=5.0)
    parser.add_argument("--doctor-interval", type=positive_float, default=600.0)
    parser.add_argument("--timeout", type=positive_float, default=5.0)
    args = parser.parse_args()

    load = ManagementPlaneLoad(
        output=args.output,
        metrics_url=args.metrics_url,
        rbgp=args.rbgp,
        uds=args.socket,
        peer_count=args.peers,
        route_prefix=args.route_prefix,
        doctor_bundle=args.doctor_bundle,
        metrics_interval_seconds=args.metrics_interval,
        cli_interval_seconds=args.cli_interval,
        doctor_interval_seconds=args.doctor_interval,
        timeout_seconds=args.timeout,
        evpn_peer=args.evpn_peer,
        rs_neighbor_churn=args.rs_neighbor_churn,
    )

    def stop_on_sigterm(_signum: int, _frame: object) -> None:
        load.request_stop()

    signal.signal(signal.SIGTERM, stop_on_sigterm)
    return load.run()


if __name__ == "__main__":
    raise SystemExit(main())
