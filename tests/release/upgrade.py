#!/usr/bin/env python3
"""Round-trip two routes and an operator edit made on each release across three boots."""

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path.cwd() / "tests/support"))
from config_histories import Daemon, Peer  # noqa: E402

SOURCE, CLIENT = "127.0.20.11", "127.0.20.12"
ROUTES = {"198.51.100.0/24": {"comm": [(65001, 1)]}, "203.0.113.0/24": {"med": 10}}


def config(work, port):
    return f'''config_epoch = 1
[global]
asn = 65000
router_id = "127.0.20.1"
listen_port = {port}
listen_addresses = ["127.0.0.1"]
runtime_state_dir = "{work / 'state'}"
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:0"
log_format = "json"

[policy]
import_chain = ["lab"]
export_chain = ["lab"]

[policy.definitions.lab]
default_action = "permit"

[[neighbors]]
address = "{SOURCE}"
remote_asn = 64511
description = "original"
families = ["ipv4_unicast"]

[[neighbors]]
address = "{CLIENT}"
remote_asn = 64512
families = ["ipv4_unicast"]
'''


def cli(daemon, *args, expected=0):
    rc, out, err = daemon.rbgp(*args, timeout=20)
    if rc != expected:
        raise RuntimeError(f"{args}: exit {rc}: {err or out}")
    return json.loads(out)


def edit(daemon, before, after):
    candidate = daemon.root / "edit.toml"
    candidate.write_text(daemon.config.read_text().replace(before, after))
    plan = cli(daemon, "config", "plan", candidate, expected=2)
    if plan["status"] != "committable":
        raise RuntimeError(plan)
    cli(daemon, "config", "apply", candidate, "--expected-runtime-snapshot-token",
        plan["runtime_snapshot_token"], "--confirm-id", after, "--confirm-timeout", "300")
    result = cli(daemon, "config", "confirm", after)
    if result["confirmation"]["status"] != "confirmed" or after not in daemon.config.read_text():
        raise RuntimeError(f"edit did not persist: {result}")


def routes(daemon, source, client, description):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        if not daemon.alive():
            raise RuntimeError(f"daemon exited {daemon.proc.returncode}")
        if source.up and client.up and client.view.keys() == ROUTES.keys():
            break
        time.sleep(0.1)
    else:
        raise RuntimeError(f"sessions: {source.up}, {client.up}; exports: {client.view}")
    neighbors = {row["address"]: row for row in cli(daemon, "neighbor")}
    if (neighbors[SOURCE]["description"] != description
            or any(neighbors[ip]["state"].lower() != "established" for ip in (SOURCE, CLIENT))):
        raise RuntimeError(neighbors)
    for prefix in ROUTES:
        rows = cli(daemon, "rib", "-p", prefix)
        if not any(row["prefix"] == prefix and row["peer_address"] == SOURCE for row in rows):
            raise RuntimeError(f"missing {prefix} from {SOURCE}: {rows}")
    print(f"{description}: two Established sessions, learned and exported {list(ROUTES)}", flush=True)


def preflight(daemon):
    subprocess.run([daemon.binary / "rustbgpd", "--check", "--strict", daemon.config],
                   cwd=daemon.root, timeout=30, check=True)


def boot(daemon, port, phase, old):
    preflight(daemon)
    print(phase, flush=True)
    # New observers on every boot: a stale table cannot satisfy the export check.
    traits = {"gr": None, "refresh": False}
    with (daemon.root / f"{phase}.log").open("w") as log:
        daemon.proc = subprocess.Popen([daemon.binary / "rustbgpd", daemon.config], cwd=daemon.root,
                                       stdout=log, stderr=subprocess.STDOUT)
        source = Peer(SOURCE, 64511, port, traits, ROUTES)
        client = Peer(CLIENT, 64512, port, traits, {})
        for peer in (source, client):
            peer.passwords = [None]
        try:
            # The rollback must keep the edit of the candidate, not only its own.
            before, after = {"old": ("original", "edited-on-old"),
                             "candidate": ("edited-on-old", "edited-on-candidate"),
                             "rollback": ("edited-on-candidate", None)}[phase]
            routes(daemon, source, client, before)
            if after:
                edit(daemon, before, after)
                routes(daemon, source, client, after)
            if phase != "rollback" and not cli(daemon, "config", "history")["entries"]:
                raise RuntimeError("missing history after confirmed edit")
            if phase == "candidate":
                preflight(old)
                status = cli(daemon, "config", "status")["confirmation"]["status"]
                if status not in ("none", "confirmed"):
                    raise RuntimeError(f"unsafe rollback: {status}")
        finally:
            rc = daemon.stop(timeout=30)
            for peer in (source, client):
                peer.stop = True
                peer.join(timeout=5)
            if rc:
                raise RuntimeError(f"{phase} shutdown: {rc}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--old", "--bin", "--work"):
        parser.add_argument(option, required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    work = args.work.resolve()
    state = work / "state"
    work.mkdir()
    state.mkdir()
    old, candidate = (Daemon(work, directory.resolve()) for directory in (args.old, args.bin))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    old.config.write_text(config(work, port))
    boot(old, port, "old", old)
    boot(candidate, port, "candidate", old)
    if list(work.glob("*.commit-confirm-locator.json")) or (state / "commit-confirm-journal.json").exists():
        raise RuntimeError("unsettled transaction after candidate stop")
    # Preserve the history offline before rollback. Older readers cannot
    # necessarily read the candidate's newest row format.
    (state / "config-history").rename(work / "history-before-rollback")
    boot(old, port, "rollback", old)
    print("PASS old -> candidate -> old")


if __name__ == "__main__":
    main()
