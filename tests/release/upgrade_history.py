#!/usr/bin/env python3
"""Compare a jump and a staged upgrade from one stopped installation.

Run from the repository root with --old, --middle and --bin directories
containing rustbgpd and rbgp. Use a fresh, short --work path for Unix sockets.
The seed chooses 20–40 edits and is sufficient to repeat the operation order.
"""

import argparse
import copy
from contextlib import contextmanager
import json
import os
from pathlib import Path
import random
import shutil
import signal
import socket
import subprocess
import time

from upgrade import CLIENT, ROUTES, SOURCE, cli, config, edit, preflight, routes
from config_histories import Daemon, Peer

API_PEER = "127.0.20.13"


@contextmanager
def running(d, port, label):
    preflight(d)
    with (d.root / f"{label}.log").open("w") as log:
        d.proc = subprocess.Popen(
            [d.binary / "rustbgpd", d.config], cwd=d.root, stdout=log, stderr=subprocess.STDOUT
        )
        peers = []
        try:
            for addr, asn, table in [
                (SOURCE, 64511, ROUTES),
                (CLIENT, 64512, {}),
                (API_PEER, 64513, {}),
            ]:
                dial = 0 if label == "origin" and addr == API_PEER else port
                peer = Peer(addr, asn, dial, {"gr": None, "refresh": True}, table)
                peer.passwords = [None]
                peers.append(peer)
            yield peers
        finally:
            for peer in peers:
                peer.stop = True
            rc = d.stop(timeout=30)
            for peer in peers:
                peer.join(timeout=5)
            if rc:
                raise RuntimeError(f"{label} shutdown: {rc}")
    if (
        list(d.root.glob("*.commit-confirm-locator.json"))
        or (d.root / "state/commit-confirm-journal.json").exists()
    ):
        raise RuntimeError(f"{label}: unresolved transaction after stop")


def mutate(d, *args):
    rc, out, err = d.rbgp(*args)
    if rc:
        raise RuntimeError(f"{args}: {rc}: {out} {err}")


def wait_exports(peers, marked):
    # Community 65001:700 proves the daemon actually loaded the new dataset.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if all(
            p.up
            and p.view.keys() == ROUTES.keys()
            and all(
                any(a.startswith("8:") and "fde902bc" in a for a in attrs) == marked
                for attrs in p.view.copy().values()
            )
            for p in peers[1:]
        ):
            return
        time.sleep(0.05)
    raise RuntimeError(f"expected dataset match={marked}: {[p.view for p in peers]}")


def history(d, peers, rng):
    routes(d, peers[0], peers[1], "original")
    description = "original"
    operations = ["policy", "set", "transaction"] * 5
    operations.extend(rng.choices(["policy", "set", "transaction"], k=rng.randint(0, 20)))
    rng.shuffle(operations)
    body = d.root / "body.json"
    for i, op in enumerate(operations, 1):
        if op == "transaction":
            new = f"revision-{i:03}"
            edit(d, description, new)
            description = new
            # Older versions reset the peer on a description edit. A session
            # transition between plan and apply invalidates the next token.
            routes(d, peers[0], peers[1], description)
        elif op == "set":
            body.write_text(
                json.dumps(
                    {
                        "addresses": [rng.choice([CLIENT, SOURCE])],
                        "remote_asns": [64500 + i],
                        "peer_groups": [],
                    }
                )
            )
            mutate(d, "neighbor-set", "set", "members", "--from-file", body)
        else:
            body.write_text(
                json.dumps(
                    {
                        "default_action": "permit",
                        "statements": [{"action": "permit", "prefix": f"10.{i}.0.0/16", "le": 32}],
                    }
                )
            )
            mutate(d, "policy", "set", "filters", "--from-file", body)
    mutate(d, "neighbor", API_PEER, "add", "--remote-asn", 64513, "--families", "ipv4_unicast")
    peers[2].port = peers[0].port
    wait_exports(peers, False)
    # Introduce external sources after the transactions. Their contents are
    # not part of a TOML rollback, so keep them alongside the saved file.
    (d.root / "edge.rpol").write_text("""dataset asn-set customers
policy edge {
  term known { if route.origin-as in customers { add community 65001:700; accept } }
  term rest { accept }
}
""")
    text = d.config.read_text().replace('export_chain = ["lab"]', 'export_chain = ["edge"]')
    if "rpol_files = []" in text:
        text = text.replace("rpol_files = []", 'rpol_files = ["edge.rpol"]')
    else:
        text = text.replace("[policy]\n", '[policy]\nrpol_files = ["edge.rpol"]\n')
    d.config.write_text(text + '\n[policy.datasets.customers]\npath = "customers.list"\n')
    started = None
    for marked in (True, False, True, False):
        (d.root / "customers.list").write_text("64511\n" if marked else "64512\n")
        d.proc.send_signal(signal.SIGHUP)
        # The wire change can precede publication of the history row. Early
        # daemons drop a second signal while that publication is in flight.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            receipt = cli(d, "config", "last-reload").get("record") or {}
            if receipt.get("started_unix_millis") not in (None, started):
                if receipt["outcome"] != "complete":
                    raise RuntimeError(receipt)
                started = receipt["started_unix_millis"]
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("no completion receipt for dataset reload")
        wait_exports(peers, marked)
    print(f"{len(operations) + 5} edits: {operations}, add, four dataset reloads")
    return description


def learned(d, *args):
    rows = cli(d, "rib", *args)
    if len(rows) != len(ROUTES) or {row["prefix"] for row in rows} != ROUTES.keys():
        raise RuntimeError(f"unexpected rib {args}: {rows}")
    for row in rows:
        row.pop("received_at_epoch_seconds", None)
    return sorted(rows, key=lambda row: row["prefix"])


def observe(d, peers, description, label):
    routes(d, peers[0], peers[1], description)
    wait_exports(peers, False)
    effective = cli(d, "config", "effective")
    effective["neighbors"].sort(key=lambda n: n["address"])
    entries = cli(d, "config", "history")["entries"]
    if len(entries) != 20 or cli(d, "config", "status")["confirmation"]["status"] not in (
        "none",
        "confirmed",
    ):
        raise RuntimeError(f"{label}: missing history or unfinished transaction")
    version = subprocess.check_output([d.binary / "rustbgpd", "--version"], text=True).split()[1]
    snap = {
        "version": version,
        "effective": effective,
        "history": entries,
        "files": {
            name: (d.root / name).read_bytes().hex()
            for name in ("c.toml", "edge.rpol", "customers.list")
        },
        "best": learned(d),
        "received": learned(d, "received", SOURCE),
        "exports": [peer.view.copy() for peer in peers],
    }
    (d.root / f"{label}.json").write_text(json.dumps(snap, indent=2, sort_keys=True))
    return snap


def compare(old, new):
    expected = copy.deepcopy(old)
    start, end = [tuple(map(int, snap["version"].split(".")[:2])) for snap in (old, new)]
    if start < (0, 84) <= end:
        # Since 0.84 an ordinary eBGP export drops learned MED unless set
        # by export policy. Require that exact change on both receivers.
        for table in expected["exports"][1:]:
            table["203.0.113.0/24"].remove("4:0000000a")
    if start < (0, 88) <= end:
        for row in expected["history"]:
            row["principal"] = None
        for peer in expected["effective"]["neighbors"]:
            peer["accept_origin_validation_state"] = False
    if start < (0, 90) <= end:
        for peer in expected["effective"]["neighbors"]:
            peer["retain_pre_policy"] = False
    for key in ("files", "exports", "history", "effective", "best", "received"):
        if expected[key] != new[key]:
            raise RuntimeError(f"{key} changed across switch; compare the saved snapshots")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--old", "--middle", "--bin", "--work"):
        parser.add_argument(option, type=Path, required=True)
    parser.add_argument("--seed", type=int, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    work = args.work.resolve()
    work.mkdir()
    (work / "state").mkdir()
    old, middle, candidate = [
        Daemon(work, path.resolve()) for path in (args.old, args.middle, args.bin)
    ]
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    old.config.write_text(config(work, port))
    with running(old, port, "origin") as peers:
        description = history(old, peers, random.Random(args.seed))
        origin = observe(old, peers, description, "origin")
        mutate(candidate, "doctor", "--pre-upgrade", old.config)
        preflight(middle)
        preflight(candidate)
    saved = work / "saved"
    shutil.copytree(work / "state", saved)
    results = {}
    for track in ("jump", "staged"):
        if track == "staged":
            (work / "state").rename(work / "after-jump")
            shutil.copytree(saved, work / "state")
            with running(middle, port, "middle") as peers:
                compare(origin, observe(middle, peers, description, "middle"))
                preflight(candidate)
        with running(candidate, port, track) as peers:
            current = observe(candidate, peers, description, track)
            compare(origin, current)
            results[track] = current
            if track == "staged":
                compare(results["jump"], current)
            preflight(old)
            mutate(candidate, "doctor", "--pre-upgrade", old.config)
        # No new rows were written. The oldest reader owns all these rows.
        with running(old, port, f"back-{track}") as peers:
            compare(origin, observe(old, peers, description, f"back-{track}"))
    print(f"PASS seed={args.seed} rows={len(origin['history'])}")


if __name__ == "__main__":
    main()
