#!/usr/bin/env python3
"""Exercise SIGHUP settlement with tiny real daemon/reloadstall sessions.

The update-wait cases run the unrelated-UPDATE wait probe (with its 20 ms
train) in a reload that changes every member and in flapstorm mode, and check
its summary line. The reload case also runs the opt-in quiet probe and checks
its summary separately. Probe-off twins (native-success, flap) use the same
table, large enough for the daemon's paced jobs. Every pair must record the
same complete paced-fallback and policy-transition counter set, including
zero series, and each standard reload pair must record the same export-policy
path: the positive daemon batch acknowledgement kinds for each reload, with
process-local IDs excluded. The probe must never change an eligibility
decision. `--only-quiet-pair` runs just the probe-off and quiet reload pair.
The last case injects metrics:
pending until the engine observes receiver barriers, then rejected_no_effect.
It tests harness sequencing, NOT a real runtime rollback. Logs and generated
inputs are retained in --artifact-dir.
"""

import argparse
import hashlib
import http.server
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

REPO = Path(__file__).resolve().parents[2]
BARRIER = "reload 1 receiver_barriers_complete awaiting_daemon_settlement"
ATTEMPTS = 3
# Above the daemon's 10,000-route threshold for paced reload and join builds.
PACED_PREFIXES = "12000"
PEERS = 12
QUIET_GAP_MS = 75
DECISIONS = ("bgp_rib_paced_fallback_total{", "bgp_rib_policy_transition_total{")
DECISION = re.compile(r'^(bgp_rib_\w+_total)\{([^}]*)\} (\d+)$')
BATCH_ACK = "reload policy batch acknowledged"


class PortCollision(Exception):
    """The daemon exited at startup because a probed port was taken meanwhile."""


def wait_ready(process, address, log):
    for _ in range(200):
        if process.poll() is not None and "Address already in use" in log.read_text():
            raise PortCollision(f"daemon could not bind a probed port; see {log}")
        assert process.poll() is None, "daemon exited during startup; see daemon.log"
        try:
            with urllib.request.urlopen(f"http://{address}/readyz", timeout=0.5) as reply:
                if reply.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.1)
    raise AssertionError("daemon readiness deadline; see daemon.log")


def run_case(args, name, **kind):
    # Ports are probed by bind-and-close, so another socket can take one before the
    # daemon binds it. Only that startup collision is retried, with fresh ports.
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return run_attempt(args, name, attempt, **kind)
        except PortCollision as collision:
            print(f"{name}: attempt {attempt}/{ATTEMPTS}: {collision}", flush=True)
    raise AssertionError(f"{name}: probed ports were taken on all {ATTEMPTS} attempts")


def check_update_wait(text, phase, *, quiet=False):
    label = "quiet_wait_summary " if quiet else "update_wait_summary "
    lines = [line for line in text.splitlines() if line.startswith(label)]
    assert len(lines) == 1, text
    summary = json.loads(lines[0].removeprefix(label))
    assert summary["source"] == PEERS + (2 if quiet else 0), summary
    assert summary["witness"] == PEERS + 1, summary
    assert summary["interval_ms"] == (QUIET_GAP_MS if quiet else 20), summary
    if quiet:
        assert summary["coalesced"] == 0, summary
        # Check the real writer, not just the configured gap in its summary.
        # This functional leg does not grade scheduling delays on a CI runner.
        samples = [json.loads(line.split(" ", 1)[1]) for line in text.splitlines()
                   if line.startswith("pacing_quiet_sample ")]
        assert len(samples) == summary["sent"], summary
        for previous, current in zip(samples, samples[1:]):
            assert current["sent_us"] - previous["arrived_us"] >= QUIET_GAP_MS * 1000, (
                previous, current)
    assert summary["sent"] > 0 and summary["arrived"] == summary["sent"], summary
    assert summary["unarrived"] == 0 and summary["invalid"] == 0, summary
    assert summary["witness_other_updates"] == 0, summary
    assert summary["member_probe_updates"] > 0, summary
    assert summary["max_us"] > 0 and summary["max_us"] >= summary["p99_us"], summary
    phases = {row["phase"]: row for row in summary["phases"]}
    assert {"control", phase} <= phases.keys(), summary
    assert sum(row["n"] for row in summary["phases"]) == summary["arrived"], summary
    return {key: summary[key] for key in ("sent", "max_us", "p99_us", "phases")}


def capture_terminal_metrics(address, dest):
    """Save the engine's last pre-teardown scrape for the probe comparison."""
    with urllib.request.urlopen(f"http://{address}/metrics", timeout=5) as response:
        body = response.read()
    (dest / "terminal-metrics.prom").write_bytes(body)
    return body


def pacing_decisions(text):
    """Every paced-fallback (job, cause) and policy-transition outcome counter."""
    counts = {}
    seen = set()
    for line in text.splitlines():
        if line.startswith(DECISIONS):
            match = DECISION.match(line)
            assert match, line
            seen.add(match[1] + "{")
            counts[f"{match[1]}{{{match[2]}}}"] = int(match[3])
    assert seen == set(DECISIONS), f"incomplete terminal metrics: {seen}"
    return counts


def policy_paths(dest):
    """Per-reload policy batch kinds from the daemon log, process IDs excluded."""
    groups = []
    operation = None
    path = dest / "daemon.log"
    for line in path.read_text().splitlines():
        if BATCH_ACK not in line:
            continue
        fields = json.loads(line)["fields"]
        if fields.get("message") != BATCH_ACK:
            continue
        kind = fields.get("kind")
        ordinal = fields.get("ordinal")
        assert kind in ("clean", "authoritative", "restore"), line
        assert isinstance(ordinal, int) and ordinal >= 1, line
        op = fields["operation_id"]
        assert type(op) is int and op > 0, line
        if op != operation:
            operation = op
            groups.append([])
        groups[-1].append((ordinal, kind))
    paths = []
    for group in groups:
        group.sort()
        assert [ordinal for ordinal, _ in group] == list(range(1, len(group) + 1)), group
        paths.append([kind for _, kind in group])
    return paths


def assert_decision_parity(off, on):
    assert off["pacing_decisions"] == on["pacing_decisions"], (
        f"the probe changed an eligibility decision: {off['case']} "
        f"{off['pacing_decisions']} != {on['case']} {on['pacing_decisions']}")


def assert_reload_policy_parity(off, on):
    for summary in (off, on):
        paths = summary["reload_policy"]
        assert len(paths) == 2 and all(paths), paths
    assert off["reload_policy"] == on["reload_policy"], (
        f"the quiet probe changed the export-policy path: {off['case']} "
        f"{off['reload_policy']} != {on['case']} {on['reload_policy']}")


def run_attempt(args, name, attempt, *, dualstack=False, rejected=False, injected=False,
                mode="reload", wait=False, quiet=False):
    flap = mode == "flap"
    probe = mode if wait else None
    assert not quiet or probe, "the quiet probe case needs the wait-probe mode"
    prefixes = "600" if dualstack or rejected or injected else PACED_PREFIXES
    dest = args.artifact_dir / name / f"attempt-{attempt}"
    dest.mkdir(parents=True)
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GEN_", "RELOADSTALL_"))}
    env.update(GEN_DUALSTACK=str(int(dualstack)), GEN_FILTER_COUNT="4" if dualstack else "0",
               GEN_UPDATE_WAIT="1" if probe else "0",
               GEN_QUIET_PROBE="1" if quiet else "0")
    # Keep the generated UDS path below sun_path's limit, even in deep CI checkouts.
    with tempfile.TemporaryDirectory(prefix="rls-", dir="/tmp") as temporary:
        scenario = Path(temporary)
        with socket.socket() as bgp, socket.socket() as metrics:
            bgp.bind(("127.0.0.1", 0))
            metrics.bind(("127.0.0.1", 0))
            bgp_port = str(bgp.getsockname()[1])
            metrics_address = f"127.0.0.1:{metrics.getsockname()[1]}"
        with (dest / "generator.log").open("w") as log:
            subprocess.run([sys.executable, str(REPO / "bench/scale/reloadstall/gen-scenario.py"),
                            str(PEERS), str(scenario), bgp_port, str(PEERS)], env=env, check=True,
                           stdout=log, stderr=subprocess.STDOUT)
        config = scenario / "config.toml"
        rendered = config.read_text().replace("127.0.0.1:9179", metrics_address)
        # One explicit IPv4 endpoint binds atomically: a taken port stops the daemon at
        # startup instead of leaving it bound on [::] only, unreachable to IPv4 stubs.
        pinned = rendered.replace(f"\nlisten_port = {bgp_port}\n",
                                  f'\nlisten_port = {bgp_port}\nlisten_addresses = ["127.0.0.1"]\n')
        assert pinned != rendered, "generated config has no listen_port line to pin"
        config.write_text(pinned)
        with (dest / "check.log").open("w") as log:
            subprocess.run([str(args.daemon), "--check", str(config)], check=True,
                           stdout=log, stderr=subprocess.STDOUT, timeout=30)
        with (dest / "daemon.log").open("w") as daemon_log:
            daemon = subprocess.Popen([str(args.daemon), str(config)], stdout=daemon_log,
                                      stderr=subprocess.STDOUT)
            fixture = None
            try:
                wait_ready(daemon, metrics_address, dest / "daemon.log")
                env.update(RELOADSTALL_DUALSTACK=str(int(dualstack)),
                           RELOADSTALL_FILTER_COUNT="4" if dualstack else "0",
                           RELOADSTALL_CYCLE_QUIESCE_SECS="1",
                           RELOADSTALL_UPDATE_WAIT="1" if probe else "0")
                if quiet:
                    env.update(RELOADSTALL_QUIET_PROBE="1",
                               RELOADSTALL_QUIET_GAP_MS=str(QUIET_GAP_MS))
                if not flap:
                    env["RELOADSTALL_RELOAD_METRICS_ADDR"] = metrics_address
                if rejected:
                    env["RELOADSTALL_STAGE_CMD"] = shlex.join([
                        sys.executable, "-c",
                        'from pathlib import Path; import sys; '
                        'Path(sys.argv[1]).write_text("invalid policy input\\n")',
                        str(scenario / "member.rpol")])
                engine_log = dest / "reloadstall.log"
                engine_log.touch()
                if not rejected or injected:
                    class MetricsFixture(http.server.BaseHTTPRequestHandler):
                        def log_message(self, *unused):
                            pass

                        def do_GET(self):
                            if injected:
                                # Synchronize on the actual barrier, never an elapsed-time guess.
                                barrier_seen = BARRIER in engine_log.read_text()
                                outcomes = dict(complete=0, known_partial=0,
                                                rejected_no_effect=int(barrier_seen),
                                                task_failed=0)
                                body = "".join(
                                    f'bgp_sighup_reload_outcomes_total{{outcome="{key}"}} {value}\n'
                                    for key, value in outcomes.items()).encode()
                                body += b"bgp_sighup_signals_coalesced_total 0\n"
                                with (dest / "injected-metrics.jsonl").open("a") as log:
                                    log.write(json.dumps({"receiver_barriers_complete": barrier_seen,
                                                          "outcomes": {**outcomes, "coalesced": 0}}) + "\n")
                            else:
                                # Both engines scrape after receiver settlement with the fleet
                                # still connected. Probe teardown is outside the compared work.
                                body = capture_terminal_metrics(metrics_address, dest)
                            self.send_response(200)
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)

                    fixture = http.server.HTTPServer(("127.0.0.1", 0), MetricsFixture)
                    thread = threading.Thread(target=fixture.serve_forever)
                    thread.start()
                    endpoint = "RELOADSTALL_HEAP_METRICS_ADDR" if flap else "RELOADSTALL_RELOAD_METRICS_ADDR"
                    env[endpoint] = f"127.0.0.1:{fixture.server_port}"
                engine_mode = ["0", "1", str(PEERS), "--flapstorm", "1", "--flap-rounds", "1"] if flap \
                    else ["2", "1", str(PEERS)]
                with engine_log.open("w") as log:
                    result = subprocess.run([
                        str(args.harness), str(PEERS), prefixes, bgp_port, str(daemon.pid),
                        str(scenario / "member.rpol"), str(scenario / "gen-a.rpol"),
                        str(scenario / "gen-b.rpol"), *engine_mode], env=env,
                        # Above the engine's 120 s connect window, so its own error surfaces.
                        stdout=log, stderr=subprocess.STDOUT, timeout=180)
                (dest / "engine.exit").write_text(f"{result.returncode}\n")
                text = engine_log.read_text()
                if not quiet:
                    assert "quiet_wait_summary " not in text, text
                if rejected or injected:
                    assert result.returncode == 1, text
                    assert "reload 1 daemon SIGHUP outcome rejected_no_effect" in text, text
                    assert "reloadstall_csv," not in text, text
                    assert "reload 2 " not in text, text
                    assert (scenario / "member.rpol").read_bytes() != (
                        scenario / "gen-a.rpol").read_bytes(), "next A policy was staged"
                    if rejected:
                        assert "SIGHUP reload rejected without runtime effect" in (
                            dest / "daemon.log").read_text()
                    if injected:
                        assert BARRIER in text, text
                        assert (scenario / "member.rpol").read_bytes() == (
                            scenario / "gen-b.rpol").read_bytes()
                        samples = [json.loads(line) for line in
                                   (dest / "injected-metrics.jsonl").read_text().splitlines()]
                        assert not samples[0]["receiver_barriers_complete"], samples
                        assert samples[-1]["receiver_barriers_complete"], samples
                elif flap:
                    assert result.returncode == 0, text
                    assert "flapstorm_csv,1," in text, text
                else:
                    assert result.returncode == 0, text
                    for reload in (1, 2):
                        assert text.index(f"reload {reload} daemon_applied") < text.index(
                            f"reloadstall_csv,{reload},"), text
                phase = "flap1_rejoin" if flap else "reload1"
                summary = {"case": name, "attempts": attempt,
                           "engine_exit": result.returncode, "assertions": "pass",
                           "metrics_injected_not_runtime_rollback": injected}
                if not (rejected or injected):
                    summary["pacing_decisions"] = pacing_decisions(
                        (dest / "terminal-metrics.prom").read_text(encoding="utf-8"))
                    if not flap:
                        summary["reload_policy"] = policy_paths(dest)
                if probe:
                    summary["update_wait"] = check_update_wait(text, phase)
                if quiet:
                    summary["quiet_wait"] = check_update_wait(text, phase, quiet=True)
                if flap:
                    (dest / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
                    print(json.dumps(summary), flush=True)
                    return summary
                # Use the runner's actual marker translation to check the soak receipt too.
                shell = ('source "$1"; CYCLES_LOG="$2"; '
                         'while IFS= read -r line; do handle_line "$line"; done < "$3"')
                with (dest / "runner.log").open("w") as log:
                    runner = subprocess.run([
                        "bash", "-c", shell, "settlement-test",
                        str(REPO / "tests/soak/run-soak-rs-flagship.sh"),
                        str(dest / "cycles.log"), str(engine_log)],
                        stdout=log, stderr=subprocess.STDOUT, timeout=15)
                cycles = (dest / "cycles.log").read_text()
                assert ("reload 1 complete" in cycles) == (not rejected and not injected), cycles
                assert runner.returncode == (1 if rejected or injected else 0), cycles
                if rejected or injected:
                    assert "ABORT: reload 1 failed: daemon SIGHUP outcome rejected_no_effect" in cycles
                (dest / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
                print(json.dumps(summary), flush=True)
                return summary
            finally:
                if fixture:
                    fixture.shutdown()
                    thread.join()
                    fixture.server_close()
                daemon.terminate()
                try:
                    daemon.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()
                (dest / "daemon.exit").write_text(f"{daemon.returncode}\n")
                for path in [config, *scenario.glob("*.rpol")]:
                    shutil.copy2(path, dest / path.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--harness", type=Path, required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True,
                        help="new directory; retained on success and failure")
    parser.add_argument("--only-quiet-pair", action="store_true",
                        help="run only the probe-off and quiet-probe standard reload pair")
    args = parser.parse_args()
    args.daemon = args.daemon.resolve(strict=True)
    args.harness = args.harness.resolve(strict=True)
    args.artifact_dir = args.artifact_dir.resolve()
    os.umask(0o077)
    args.artifact_dir.mkdir(parents=True)
    print(f"artifacts: {args.artifact_dir}", flush=True)
    with (args.artifact_dir / "binaries.sha256").open("w") as log:
        for binary in (args.daemon, args.harness):
            with binary.open("rb") as source:
                log.write(f"{hashlib.file_digest(source, 'sha256').hexdigest()}  {binary}\n")
    if args.only_quiet_pair:
        off = run_case(args, "native-success")
        on = run_case(args, "update-wait-quiet-reload", wait=True, quiet=True)
        assert_decision_parity(off, on)
        assert_reload_policy_parity(off, on)
        return
    native = run_case(args, "native-success")
    pairs = [
        (native, run_case(args, "update-wait-reload", wait=True)),
        (run_case(args, "flap", mode="flap"),
         run_case(args, "update-wait-flap", mode="flap", wait=True)),
        (native, run_case(args, "update-wait-quiet-reload", wait=True, quiet=True)),
    ]
    for off, on in pairs:
        assert_decision_parity(off, on)
        if "reload_policy" in off:
            assert_reload_policy_parity(off, on)
    run_case(args, "dualstack-filter-success", dualstack=True)
    run_case(args, "native-rejection", rejected=True)
    run_case(args, "receiver-complete-then-rejected", injected=True)


if __name__ == "__main__":
    main()
