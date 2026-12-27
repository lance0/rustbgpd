"""Operator CLI operations owned by the misc driver.

Every operation is one repeatable cycle of a real `rbgp` command against the
lab daemon.  Commands that need a disposable file (a snapshot comparison, a
doctor bundle) create and remove it within the cycle.  Streaming commands
(`watch`, `events watch`, `top`) are started under a bounded close and must
leave their daemon-side subscriber released.  Commands whose precondition the
base lab does not supply (no RPKI cache snapshot, no startup FIB table) assert
the exact CLI failure instead of pretending they succeeded.
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import select
import selectors
import signal
import struct
import subprocess
import tempfile
import termios
import time
from pathlib import Path

import rustbgpd_pb2 as pb

ROOT = Path(__file__).resolve().parents[3]
IMPORT_FIXTURES = ROOT / "crates/cli/tests/fixtures/import"
RIBSNAP_FIXTURES = ROOT / "crates/cli/tests/fixtures/ribsnap"
MRT_SEED = ROOT / "crates/cli/fuzz/seeds/ribsnap_convert/mrt_sample_dump"
BMP_SEED = ROOT / "crates/cli/fuzz/seeds/ribsnap_convert/bmp_golden_capture"

# Unique prefix for the watch/events-watch trigger route.  The route exists
# only for the duration of one cycle and is always withdrawn in a finally.
TRIGGER_PREFIX = "198.19.255.250"
TRIGGER_PREFIX_LEN = 32
TRIGGER_PREFIX_TEXT = f"{TRIGGER_PREFIX}/{TRIGGER_PREFIX_LEN}"

CLI_ENV = {
    **os.environ,
    "TOKIO_WORKER_THREADS": "2",
    "NO_COLOR": "1",
}


def _run_cli(lab, *args: str, ok: tuple[int, ...] = (0,), timeout: float = 10):
    result = subprocess.run(
        [*lab.rbgp, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, "TOKIO_WORKER_THREADS": "2"},
    )
    if result.returncode not in ok:
        raise RuntimeError(
            f"rbgp {' '.join(args)}: exit {result.returncode} "
            f"(expected {ok}): {result.stderr} {result.stdout[:500]}"
        )
    return result


def _expect_cli_failure(lab, args: list[str], expected_stderr: str) -> None:
    result = _run_cli(lab, *args, ok=(1,))
    if expected_stderr not in result.stderr:
        raise RuntimeError(
            f"rbgp {' '.join(args)}: stderr {result.stderr!r} "
            f"does not contain {expected_stderr!r}"
        )


def _ndjson_records(stdout: str) -> list[dict]:
    records = []
    for line in stdout.splitlines():
        if line.strip():
            records.append(json.loads(line))
    if not records:
        raise RuntimeError("snapshot command emitted no NDJSON records")
    return records


def _assert_complete_snapshot(
    stdout: str,
    *,
    source: str,
    generation: int,
) -> list[dict]:
    records = _ndjson_records(stdout)
    header = records[0]
    if header.get("record") != "header" or header.get("schema") != "rbgp-ribsnap/2":
        raise RuntimeError(f"unexpected snapshot header: {header!r}")
    if header.get("source") != source or header.get("generation") != generation:
        raise RuntimeError(
            f"unexpected snapshot header source/generation: {header!r}, "
            f"expected {source!r} generation {generation}"
        )
    trailer = records[-1]
    route_count = len(records) - 2
    if (
        trailer.get("record") != "trailer"
        or trailer.get("routes") != route_count
        or route_count <= 0
    ):
        raise RuntimeError(
            f"unexpected snapshot trailer: {trailer!r} for {route_count} routes"
        )
    return records


def _op_config_import(lab):
    source = IMPORT_FIXTURES / "bird.conf"
    expected = (IMPORT_FIXTURES / "expected-bird.toml").read_text()
    out = lab.cli("config", "import", str(source), ok=(2,), timeout=10)
    if out != expected:
        raise RuntimeError(
            f"config import output differs from expected-bird.toml "
            f"({len(out)} vs {len(expected)} bytes)"
        )


def _op_diff_advertised(lab):
    # Only the incumbent has this route. A completed comparison exits 1.
    peer_asn = 65001 if lab.shape == "reflector" else 65002
    with tempfile.TemporaryDirectory(prefix="diff-advertised-", dir=lab.root) as tmp:
        snapshot = Path(tmp) / "incumbent.ndjson"
        lines = [
            json.dumps(
                {
                    "record": "header",
                    "schema": "rbgp-ribsnap/2",
                    "source": "repeat-everything",
                    "generation": 1,
                }
            ),
            json.dumps(
                {
                    "record": "route",
                    "peer": lab.peer,
                    "peer_asn": peer_asn,
                    "prefix": "203.0.113.0/24",
                    "origin": 0,
                    "as_path": [peer_asn],
                    "next_hop": "192.0.2.1",
                }
            ),
            json.dumps({"record": "trailer", "routes": 1}),
        ]
        snapshot.write_text("\n".join(lines) + "\n")
        out = lab.cli(
            "diff",
            "advertised",
            "--against",
            str(snapshot),
            "--json",
            ok=(1,),
            timeout=10,
        )
    report = json.loads(out)
    assert report["verdict"] == "divergent" and report["entries"][0]["class"] == "incumbent_only", report


def _op_diff_snapshots(lab):
    snapshot = RIBSNAP_FIXTURES / "rr-from-bmp.expected.ndjson"
    out = lab.cli("diff", "snapshots", str(snapshot), str(snapshot), "--json", timeout=10)
    report = json.loads(out)
    if report.get("schema") != "rbgp-ribdiff/1" or report.get("verdict") != "in_sync":
        raise RuntimeError(f"unexpected diff snapshots report: {report!r}")


def _op_diff_from_mrt(lab):
    out = lab.cli(
        "diff",
        "snapshot",
        "from-mrt",
        str(MRT_SEED),
        "--view",
        "adj-rib-out-capture",
        "--neighbor",
        "192.0.2.9",
        "--neighbor-asn",
        "64501",
        "--source",
        "m83-capture",
        "--generation",
        "3",
        timeout=10,
    )
    records = _assert_complete_snapshot(
        out,
        source="from-mrt/1 view=adj-rib-out-capture m83-capture",
        generation=3,
    )
    if not all(record.get("peer") == "192.0.2.9" for record in records[1:-1]):
        raise RuntimeError("from-mrt snapshot did not stamp the requested peer")


def _op_diff_from_bmp(lab):
    out = lab.cli(
        "diff",
        "snapshot",
        "from-bmp",
        str(BMP_SEED),
        "--source",
        "synthetic-lab",
        "--generation",
        "3",
        timeout=10,
    )
    records = _assert_complete_snapshot(
        out,
        source="from-bmp/1 view=adj-rib-out-post-policy synthetic-lab",
        generation=3,
    )
    if not all(record.get("record") == "route" for record in records[1:-1]):
        raise RuntimeError("from-bmp snapshot contains a non-route interior record")


def _op_global(lab):
    out = lab.cli("global")
    if "ASN:" not in out or "65001" not in out or "Router ID:" not in out:
        raise RuntimeError(f"unexpected global output: {out!r}")


def _op_summary(lab):
    out = lab.cli("summary")
    if lab.peer not in out:
        raise RuntimeError(f"summary does not list {lab.peer}: {out!r}")


def _op_health(lab):
    out = lab.cli("health")
    if "Status:" not in out or "Routes:" not in out:
        raise RuntimeError(f"unexpected health output: {out!r}")


def _op_health_liveness(lab):
    liveness = lab.cli("health", "--liveness")
    if liveness.strip() != "alive":
        raise RuntimeError(f"unexpected health --liveness output: {liveness!r}")


def _op_doctor(lab):
    # Exit 2 still means the bundle was written; checks turn red once a
    # configured peer has been non-Established past the stuck threshold.
    with tempfile.TemporaryDirectory(prefix="doctor-", dir=lab.root) as tmp:
        bundle = Path(tmp) / "repeat-doctor.tar.gz"
        out = lab.cli(
            "doctor",
            "--output",
            str(bundle),
            ok=(0, 2),
            timeout=30,
        )
        if "Support bundle written:" not in out or str(bundle) not in out:
            raise RuntimeError(f"unexpected doctor output: {out!r}")
        try:
            size = bundle.stat().st_size
            with bundle.open("rb") as handle:
                magic = handle.read(2)
        except OSError as error:
            raise RuntimeError(f"doctor did not write {bundle}: {error}") from error
        if size <= 0 or magic != b"\x1f\x8b":
            raise RuntimeError(
                f"doctor bundle is not a gzip file (size {size}, magic {magic!r})"
            )


def _op_metrics(lab):
    out = lab.cli("metrics")
    if (
        "# HELP" not in out
        or "process_start_time_seconds" not in out
        or "jemalloc_allocated_bytes" not in out
    ):
        raise RuntimeError("metrics output is not the expected Prometheus text")


def _op_events(lab):
    out = lab.cli("events", "--limit", "1")
    if not out.strip():
        raise RuntimeError("events produced no output")


def _op_events_sessions(lab):
    out = lab.cli("events", "sessions", "--limit", "1")
    if not out.strip():
        raise RuntimeError("events sessions produced no output")


def _op_events_policy(lab):
    out = lab.cli("events", "policy", "--limit", "1")
    if not out.strip():
        raise RuntimeError("events policy produced no output")


def _op_events_evpn(lab):
    out = lab.cli("events", "evpn", "--limit", "1")
    if not out.strip():
        raise RuntimeError("events evpn produced no output")


def _spawn_stream(lab, args: list[str]):
    return subprocess.Popen(
        [*lab.rbgp, "--no-color", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=CLI_ENV,
        bufsize=0,
    )


def _route_event_subscribers(lab) -> int:
    text = lab.rpc("GetMetrics").prometheus_text
    match = re.search(
        r'bgp_event_stream_subscribers\{service="watch_events",source="route"\} (\d+)',
        text,
    )
    return int(match.group(1)) if match else 0


def _wait_stream_started(lab, proc, baseline: int):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode(errors="replace")
            raise RuntimeError(
                f"stream command exited before subscribing: {proc.returncode}: {stderr}"
            )
        if _route_event_subscribers(lab) > baseline:
            return
        time.sleep(0.01)
    raise RuntimeError("WatchEvents route subscriber did not appear")


def _wait_stream_released(lab, baseline: int):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if _route_event_subscribers(lab) <= baseline:
            return
        time.sleep(0.01)
    raise RuntimeError("WatchEvents route subscriber did not return to zero")


def _read_until(proc, predicate, timeout: float = 5) -> str:
    deadline = time.monotonic() + timeout
    pending = b""
    selector = selectors.DefaultSelector()
    selector.register(proc.stdout, selectors.EVENT_READ)
    try:
        while time.monotonic() < deadline:
            events = selector.select(max(0.0, deadline - time.monotonic()))
            if not events:
                break
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                break
            pending += chunk
            while b"\n" in pending:
                raw_line, pending = pending.split(b"\n", 1)
                line = raw_line.decode(errors="replace").rstrip("\r")
                if predicate(line):
                    return line
    finally:
        selector.close()
    stderr = b""
    if proc.poll() is not None:
        try:
            stderr = proc.stderr.read()
        except OSError:
            pass
    raise RuntimeError(
        f"stream did not emit the expected line; rc={proc.poll()} "
        f"stderr={stderr[:1000]!r} pending={pending[:500]!r}"
    )


def _stop_stream(proc) -> None:
    early = proc.poll()
    code = early
    if early is None:
        proc.terminate()
        try:
            code = proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
            raise RuntimeError("stream command did not close after SIGTERM")
    stderr = b""
    if proc.stderr is not None:
        try:
            stderr = proc.stderr.read()
        except OSError:
            pass
        proc.stderr.close()
    if proc.stdout is not None:
        proc.stdout.close()
    allowed = (0, -signal.SIGINT, -signal.SIGTERM)
    if code not in allowed:
        raise RuntimeError(
            f"stream command exited {code}: {stderr.decode(errors='replace')[:1000]}"
        )


def _stream_cycle(lab, args: list[str], predicate) -> str:
    baseline = _route_event_subscribers(lab)
    proc = _spawn_stream(lab, args)
    added = False
    try:
        _wait_stream_started(lab, proc, baseline)
        response = lab.rpc(
            "AddPath",
            prefix=TRIGGER_PREFIX,
            prefix_length=TRIGGER_PREFIX_LEN,
            next_hop="192.0.2.1",
            as_path=[65002],
            origin=0,
        )
        if response.outcome != pb.PATH_INJECT_OUTCOME_CREATED:
            raise RuntimeError(f"trigger route was not created: {response!r}")
        added = True
        line = _read_until(proc, predicate, timeout=5)
    finally:
        try:
            if added:
                response = lab.rpc(
                    "DeletePath",
                    prefix=TRIGGER_PREFIX,
                    prefix_length=TRIGGER_PREFIX_LEN,
                    path_id=0,
                    allow_missing=True,
                )
                if response.outcome != pb.PATH_DELETE_OUTCOME_DELETED:
                    raise RuntimeError(
                        f"trigger route was not deleted: {response!r}"
                    )
        finally:
            _stop_stream(proc)
            _wait_stream_released(lab, baseline)
    return line


def _op_watch(lab):
    def matches(line: str) -> bool:
        return TRIGGER_PREFIX_TEXT in line

    line = _stream_cycle(lab, ["watch", "-a", "ipv4_unicast"], matches)
    if "added" not in line and "best_changed" not in line:
        raise RuntimeError(f"unexpected watch event line: {line!r}")


def _op_events_watch(lab):
    def matches(line: str) -> bool:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return False
        return event.get("prefix") == TRIGGER_PREFIX_TEXT

    line = _stream_cycle(
        lab,
        [
            "events",
            "watch",
            "--category",
            "route",
            "--prefix",
            TRIGGER_PREFIX_TEXT,
            "--json",
        ],
        matches,
    )
    event = json.loads(line)
    if event.get("prefix") != TRIGGER_PREFIX_TEXT:
        raise RuntimeError(f"unexpected events watch line: {line!r}")


def _op_top(lab):
    master, slave = pty.openpty()
    proc = None
    try:
        fcntl.ioctl(
            master,
            termios.TIOCSWINSZ,
            struct.pack("HHHH", 40, 120, 0, 0),
        )
        proc = subprocess.Popen(
            ["setsid", "--ctty", *lab.rbgp, "--no-color", "top", "-i", "1"],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env={**CLI_ENV, "TERM": "xterm-256color"},
            close_fds=True,
        )
        os.close(slave)
        slave = None
        data = b""
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            ready, _, _ = select.select([master], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(master, 8192)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
                # A bare PTY has no emulator to answer the cursor position query.
                if b"\x1b[6n" in data:
                    os.write(master, b"\x1b[1;1R")
                    data = data.replace(b"\x1b[6n", b"")
                if b"rustbgpd" in data:
                    break
        if proc.poll() is not None:
            raise RuntimeError(f"top exited before drawing: {proc.returncode} {data[:500]!r}")
        if b"rustbgpd" not in data:
            raise RuntimeError(f"top drew no frame: {data[:500]!r}")
        os.write(master, b"q")
        try:
            code = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
            raise RuntimeError("top did not close after q") from None
        if code != 0:
            raise RuntimeError(f"top exited {code}")
    finally:
        if slave is not None:
            try:
                os.close(slave)
            except OSError:
                pass
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)
        try:
            os.close(master)
        except OSError:
            pass


def _op_completions(lab):
    out = lab.cli("completions", "bash")
    if "_rbgp()" not in out or "complete -F" not in out:
        raise RuntimeError("bash completions output is not the rbgp script")


def _op_man(lab):
    out = lab.cli("man")
    if ".TH rbgp 1" not in out:
        raise RuntimeError("man output has no rbgp roff header")


def _op_bfd(lab):
    out = lab.cli("bfd")
    if "No BFD sessions" not in out:
        raise RuntimeError(f"unexpected bfd output: {out!r}")


def _op_bfd_show(lab):
    out = lab.cli("bfd", "show", lab.peer)
    if "No BFD sessions" not in out:
        raise RuntimeError(f"unexpected bfd show output: {out!r}")


def _op_rpki_caches(lab):
    out = lab.cli("--json", "rpki", "caches")
    report = json.loads(out)
    caches = report.get("caches")
    if report.get("complete") is not True or not isinstance(caches, list):
        raise RuntimeError(f"unexpected rpki caches report: {report!r}")
    for cache in caches:
        if not isinstance(cache.get("address"), str) or not isinstance(
            cache.get("connected"), bool
        ):
            raise RuntimeError(f"unexpected rpki cache row: {cache!r}")


def _rpki_cli(lab, args: list[str], error_message: str):
    result = _run_cli(lab, *args, ok=(0, 1))
    if result.returncode == 1:
        if error_message not in result.stderr:
            raise RuntimeError(
                f"rpki {' '.join(args)}: unexpected stderr {result.stderr!r}"
            )
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"rpki {' '.join(args)} did not print JSON: {result.stdout!r}"
        ) from error


def _op_rpki_validate(lab):
    report = _rpki_cli(
        lab,
        ["--json", "rpki", "validate", "203.0.113.0/24", "65002"],
        "precondition failed: no authoritative VRP snapshot is available yet",
    )
    if report is not None:
        if (
            report.get("prefix") != "203.0.113.0/24"
            or report.get("origin_asn") != 65002
            or report.get("validation")
            not in ("valid", "invalid", "not_found", "unspecified")
        ):
            raise RuntimeError(f"unexpected rpki validate report: {report!r}")


def _op_rpki_aspa(lab):
    report = _rpki_cli(
        lab,
        ["--json", "rpki", "aspa", "65002"],
        "precondition failed: no authoritative ASPA snapshot is available yet",
    )
    if report is not None:
        if (
            report.get("customer_asn") != 65002
            or not isinstance(report.get("found"), bool)
            or not isinstance(report.get("provider_asns"), list)
            or not isinstance(report.get("complete"), bool)
        ):
            raise RuntimeError(f"unexpected rpki aspa report: {report!r}")


def _op_rpki_verify_path(lab):
    report = _rpki_cli(
        lab,
        [
            "--json",
            "rpki",
            "verify-path",
            "65002 65003",
            "--neighbor-asn",
            "65002",
            "--role",
            "none",
        ],
        "precondition failed: no authoritative ASPA snapshot is available yet",
    )
    if report is not None:
        if report.get("validation") not in (
            "valid",
            "invalid",
            "unknown",
            "unspecified",
        ):
            raise RuntimeError(f"unexpected rpki verify-path report: {report!r}")


def _op_fib_table_list(lab):
    out = lab.cli("fib-table", "list")
    if "FIB reconciler not running" not in out or "No FIB tables configured" not in out:
        raise RuntimeError(f"unexpected fib-table list output: {out!r}")


FIB_DISABLED_ERROR = (
    "precondition failed: no [[fib_tables]] were present at startup, so the FIB "
    "reconciler is not running; add a table to the config and restart rustbgpd to "
    "start it"
)


def _op_fib_table_set(lab):
    _expect_cli_failure(
        lab,
        [
            "fib-table",
            "set",
            "repeat-everything",
            "--table-id",
            "4242",
            "--metric",
            "100",
            "--families",
            "ipv4_unicast",
        ],
        FIB_DISABLED_ERROR,
    )


def _op_fib_table_delete(lab):
    _expect_cli_failure(
        lab,
        ["fib-table", "delete", "repeat-everything"],
        FIB_DISABLED_ERROR,
    )


def operations(lab):
    return {
        "cli:config import": lambda: _op_config_import(lab),
        "cli:diff advertised": lambda: _op_diff_advertised(lab),
        "cli:diff snapshots": lambda: _op_diff_snapshots(lab),
        "cli:diff snapshot from-mrt": lambda: _op_diff_from_mrt(lab),
        "cli:diff snapshot from-bmp": lambda: _op_diff_from_bmp(lab),
        "cli:global": lambda: _op_global(lab),
        "cli:summary": lambda: _op_summary(lab),
        "cli:health": lambda: _op_health(lab),
        "cli:health --liveness": lambda: _op_health_liveness(lab),
        "cli:doctor": lambda: _op_doctor(lab),
        "cli:metrics": lambda: _op_metrics(lab),
        "cli:events": lambda: _op_events(lab),
        "cli:events sessions": lambda: _op_events_sessions(lab),
        "cli:events policy": lambda: _op_events_policy(lab),
        "cli:events evpn": lambda: _op_events_evpn(lab),
        "cli:events watch": lambda: _op_events_watch(lab),
        "cli:watch": lambda: _op_watch(lab),
        "cli:top": lambda: _op_top(lab),
        "cli:completions": lambda: _op_completions(lab),
        "cli:man": lambda: _op_man(lab),
        "cli:bfd": lambda: _op_bfd(lab),
        "cli:bfd show": lambda: _op_bfd_show(lab),
        "cli:rpki caches": lambda: _op_rpki_caches(lab),
        "cli:rpki validate": lambda: _op_rpki_validate(lab),
        "cli:rpki aspa": lambda: _op_rpki_aspa(lab),
        "cli:rpki verify-path": lambda: _op_rpki_verify_path(lab),
        "cli:fib-table list": lambda: _op_fib_table_list(lab),
        "cli:fib-table set": lambda: _op_fib_table_set(lab),
        "cli:fib-table delete": lambda: _op_fib_table_delete(lab),
    }
