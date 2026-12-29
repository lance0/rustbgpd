#!/usr/bin/env python3
"""Run a daemon with an RTR cache and check which of two paths it selects.

Two raw eBGP members announce one prefix: 127.0.0.2 with the shorter AS_PATH,
127.0.0.3 with the origin that the cache's VRP authorizes. Without
``rank_by_validation`` the shorter path stays best when the VRP arrives; with
it the Valid path takes over, and loses again when the VRP is withdrawn.

``--mode reload`` and ``--mode transaction`` add the restart-only evidence:
reload pins ``[rpki]`` fields until a restart, and a transaction mixing a
policy definition with an ``[rpki]`` change is rejected whole.
"""

import argparse
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import time

from rs_config_render_rpki_export import RtrCache, bound_bgp_port, raw

PREFIX = "198.51.100.0/24"
SHORTER, VALID = "127.0.0.2", "127.0.0.3"
AS_PATHS = {SHORTER: [65002], VALID: [65003, 65010]}
ROA = ("198.51.100.0", 24, 24, 65010)
UNRELATED = ("203.0.113.0", 24, 24, 65010)
IGNORED = "Validation: paths differ in RPKI or ASPA state; selection ignores it"


def member(address, as_path, port):
    """Establish a session, announce PREFIX and keep the session up."""
    stream = socket.create_connection(("127.0.0.1", port), timeout=20, source_address=(address, 0))
    caps = raw.capability(1, struct.pack("!HBB", 1, 0, 1)) + raw.capability(65, struct.pack("!I", as_path[0]))
    optional = bytes([2, len(caps)]) + caps
    stream.sendall(raw.message(1, struct.pack("!BHH", 4, as_path[0], 0) + socket.inet_aton(address)
                               + bytes([len(optional)]) + optional))
    assert raw.read_message(stream)[0] == 1
    stream.sendall(raw.message(4))
    assert raw.read_message(stream)[0] == 4
    path = struct.pack(f"!BB{len(as_path)}I", 2, len(as_path), *as_path)
    attrs = raw.attribute(0x40, 1, b"\0") + raw.attribute(0x40, 2, path)
    attrs += raw.attribute(0x40, 3, socket.inet_aton("192.0.2.2"))
    stream.sendall(raw.message(2, b"\0\0" + struct.pack("!H", len(attrs)) + attrs + raw.nlri(PREFIX)))
    stream.settimeout(None)
    # Hold time 0 needs no keepalives; the daemon's few updates fit the socket buffer.
    return stream


def stop_daemon(daemon, members):
    for stream in members:
        try:
            stream.close()
        except OSError:
            pass
    if daemon.poll() is None:
        daemon.terminate()
        try:
            daemon.wait(timeout=20)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait(timeout=10)


class Lab:
    def __init__(self, args):
        self.args = args
        self.out = args.out
        self.grpc = args.out / "grpc.sock"
        self.config = args.out / "config.toml"
        self.cache = RtrCache([UNRELATED])

    def config_text(self, rank, sibling=False, definition=False):
        rpki_flags = ""
        if rank:
            rpki_flags += "rank_by_validation = true\n"
        if sibling:
            rpki_flags += "local_revalidation = true\n"
        definition_block = (
            '\n[policy.definitions.permit-all]\ndefault_action = "permit"\nstatements = []\n'
            if definition else ""
        )
        return f"""
[global]
asn = 65001
router_id = "192.0.2.1"
listen_port = 0
listen_addresses = ["127.0.0.1"]
runtime_state_dir = "{self.out}"
ebgp_requires_policy = false
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_uds]
path = "{self.grpc}"
[rpki]
{rpki_flags}
[[rpki.cache_servers]]
address = "127.0.0.1:{self.cache.port}"
{definition_block}
""" + "".join(f"""
[[neighbors]]
address = "{address}"
remote_asn = {path[0]}
hold_time = 0
""" for address, path in AS_PATHS.items())

    def explain(self, *flags):
        command = [str(self.args.rbgp), "--addr", f"unix://{self.grpc}", *flags, "rib", "--prefix", PREFIX, "--explain"]
        return subprocess.run(command, capture_output=True, text=True, timeout=20)

    def rbgp_json(self, command, expect=(0,)):
        args = [str(self.args.rbgp), "--addr", f"unix://{self.grpc}", "--json", *command]
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        assert result.returncode in expect, (
            f"rbgp {' '.join(command)} exited {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
        return json.loads(result.stdout)

    def effective(self):
        return self.rbgp_json(["config", "effective"])

    def last_reload(self):
        return self.rbgp_json(["config", "last-reload"])

    def unrelated_valid(self):
        try:
            result = subprocess.run(
                [str(self.args.rbgp), "--addr", f"unix://{self.grpc}", "--json",
                 "rpki", "validate", f"{UNRELATED[0]}/{UNRELATED[1]}", str(UNRELATED[3])],
                capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            return False
        if result.returncode != 0:
            return False
        try:
            return json.loads(result.stdout).get("validation") == "valid"
        except ValueError:
            return False

    def start(self, generation):
        log_path = self.out / ("daemon.log" if generation == 1 else f"daemon-{generation}.log")
        log = log_path.open("w")
        daemon = subprocess.Popen([str(self.args.binary), str(self.config)], stdout=log, stderr=log)
        log.close()
        try:
            port = bound_bgp_port(log_path, daemon)
            deadline = time.monotonic() + 30
            while not self.unrelated_valid():
                assert daemon.poll() is None, "daemon exited before RPKI cache data"
                assert time.monotonic() < deadline, "RPKI cache data did not load"
                time.sleep(.05)
        except BaseException:
            stop_daemon(daemon, [])
            raise
        return daemon, log_path, port

    def connect(self, port, daemon):
        members = []
        for address, path in AS_PATHS.items():
            deadline = time.monotonic() + 30
            while len(members) == 0 or members[-1].getsockname()[0] != address:
                try:
                    members.append(member(address, path, port))
                except (ConnectionError, EOFError):  # the peer is not registered yet
                    assert time.monotonic() < deadline, f"{address} did not connect"
                    time.sleep(.1)
        return members

    def expect(self, daemon, states, best, rank):
        """The paths reach these states, and then `best` is selected."""
        deadline = time.monotonic() + 30
        while True:
            assert daemon.poll() is None, "daemon exited"
            result = self.explain("--json")
            if result.returncode == 0:
                document = json.loads(result.stdout)
                rows = [document["best_route"], *(row["route"] for row in document["candidates"])]
                seen = {row["peer_address"]: row["validation_state"] for row in rows if row}
                if seen == states:
                    break
            assert time.monotonic() < deadline, (states, result.stdout, result.stderr)
            time.sleep(.1)
        assert document["best_route"]["peer_address"] == best, document
        assert document["rank_by_validation"] == rank, document
        ignored = len(set(states.values())) > 1 and not rank
        text = self.explain().stdout
        assert (IGNORED in text) == ignored, text

    def wait_reload(self, daemon, previous):
        before = (previous or {}).get("started_unix_millis")
        os.kill(daemon.pid, signal.SIGHUP)
        deadline = time.monotonic() + 30
        while True:
            assert daemon.poll() is None, "daemon exited during reload"
            record = self.last_reload().get("record")
            if record and record.get("started_unix_millis") != before:
                return record
            assert time.monotonic() < deadline, record
            time.sleep(.05)


def run_select(lab, rank):
    lab.config.write_text(lab.config_text(rank))
    daemon, log_path, port = lab.start(1)
    members = []
    try:
        members = lab.connect(port, daemon)
        lab.expect(daemon, {SHORTER: "not_found", VALID: "not_found"}, SHORTER, rank)
        lab.cache.publish([UNRELATED, ROA])
        lab.expect(daemon, {SHORTER: "invalid", VALID: "valid"}, VALID if rank else SHORTER, rank)
        lab.cache.publish([UNRELATED])
        lab.expect(daemon, {SHORTER: "not_found", VALID: "not_found"}, SHORTER, rank)
        noticed = "rank_by_validation is off" in log_path.read_text()
        assert noticed != rank, "the startup log names validation state that nothing uses"
    finally:
        stop_daemon(daemon, members)


def run_reload(lab, rank, sibling):
    lab.config.write_text(lab.config_text(rank))
    daemon, _log_path, port = lab.start(1)
    members = []
    try:
        members = lab.connect(port, daemon)
        lab.expect(daemon, {SHORTER: "not_found", VALID: "not_found"}, SHORTER, rank)
        lab.cache.publish([UNRELATED, ROA])
        best = VALID if rank else SHORTER
        lab.expect(daemon, {SHORTER: "invalid", VALID: "valid"}, best, rank)
        effective = lab.effective()
        assert bool(effective.get("rpki", {}).get("rank_by_validation", False)) == rank, effective
        assert bool(effective.get("rpki", {}).get("local_revalidation", False)) is False, effective

        lab.config.write_text(lab.config_text(not rank, sibling=sibling))
        record = lab.wait_reload(daemon, lab.last_reload().get("record"))
        pending = set(record["pending_restart_required_fields"])
        expected = {"[rpki].rank_by_validation"}
        if sibling:
            expected.add("[rpki].local_revalidation")
        assert expected <= pending, record

        effective = lab.effective()
        assert bool(effective.get("rpki", {}).get("rank_by_validation", False)) == rank, effective
        assert bool(effective.get("rpki", {}).get("local_revalidation", False)) is False, effective
        lab.expect(daemon, {SHORTER: "invalid", VALID: "valid"}, best, rank)

        stop_daemon(daemon, members)
        members = []
        daemon, _log_path, port = lab.start(2)
        members = lab.connect(port, daemon)
        new_rank = not rank
        new_best = VALID if new_rank else SHORTER
        lab.expect(daemon, {SHORTER: "invalid", VALID: "valid"}, new_best, new_rank)
        effective = lab.effective()
        assert bool(effective.get("rpki", {}).get("rank_by_validation", False)) == new_rank, effective
        assert bool(effective.get("rpki", {}).get("local_revalidation", False)) == sibling, effective
    finally:
        stop_daemon(daemon, members)


def run_transaction(lab, rank):
    lab.config.write_text(lab.config_text(rank))
    daemon, _log_path, port = lab.start(1)
    members = []
    try:
        members = lab.connect(port, daemon)
        lab.expect(daemon, {SHORTER: "not_found", VALID: "not_found"}, SHORTER, rank)
        lab.cache.publish([UNRELATED, ROA])
        best = VALID if rank else SHORTER
        lab.expect(daemon, {SHORTER: "invalid", VALID: "valid"}, best, rank)
        baseline = lab.effective()

        candidate = lab.out / "candidate.toml"
        candidate.write_text(lab.config_text(not rank, definition=True))
        plan = lab.rbgp_json(["config", "plan", str(candidate)], expect=(3,))
        assert plan["status"] == "rejected", plan
        assert "[rpki].rank_by_validation" in plan["restart_required_sections"], plan
        assert "[policy] definitions" in plan["supported_sections"], plan
        applied = lab.rbgp_json(
            ["config", "apply", str(candidate), "--expected-runtime-snapshot-token",
             plan["runtime_snapshot_token"]],
            expect=(3,),
        )
        assert applied["status"] == "rejected", applied
        effective = lab.effective()
        assert effective == baseline, "a rejected mixed transaction changed the effective config"
        lab.expect(daemon, {SHORTER: "invalid", VALID: "valid"}, best, rank)
    finally:
        stop_daemon(daemon, members)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("--binary", "--rbgp", "--out"):
        parser.add_argument(name, required=True, type=Path)
    parser.add_argument("--rank", action="store_true")
    parser.add_argument("--sibling", action="store_true",
                        help="toggle local_revalidation with the ranking change on reload")
    parser.add_argument("--mode", choices=("select", "reload", "transaction"), default="select")
    args = parser.parse_args()
    args.out.chmod(0o700)
    lab = Lab(args)
    if args.mode == "select":
        run_select(lab, args.rank)
    elif args.mode == "reload":
        run_reload(lab, args.rank, args.sibling)
    else:
        run_transaction(lab, args.rank)


if __name__ == "__main__":
    main()
