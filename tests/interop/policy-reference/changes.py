"""Flip admitted and rejected paths without sending another announcement."""

import importlib
import json
import select
import socket
import subprocess
import time
from ipaddress import ip_network
from struct import pack

from lab import SOURCE, announce, attributes, check, frame, pair, route, settle, wire


def decisions(cli, rows, wanted, states=None):
    rejected = json.loads(cli("rib", "received", SOURCE, "--rejected"))["rejected_routes"]
    check(
        {r["prefix"]: r["reason"] for r in rejected},
        {p: "policy_reject" for p in rows.keys() - wanted.keys()},
        "retained rejects",
    )
    for p in rows:
        (result,) = json.loads(
            cli("policy", "explain", "--direction", "import", "--neighbor", SOURCE, "--prefix", p)
        )["matches"]
        check(result["outcome"], "permit" if p in wanted else "deny", p)
        if states:
            check((result["rpki_validation"], result["aspa_validation"]), states[p], p)


def validation(*, export_only=False):
    record = importlib.import_module("validation")._record
    config = """[rpki]
local_revalidation = true
[[rpki.cache_servers]]
address = "127.0.0.5:3323"
refresh_interval = 30
retry_interval = 1
expire_interval = 600
"""
    rules = """policy validated {
term origin { if route.rpki == invalid { reject } }
term path { if route.aspa == invalid { reject } }
term ok { set med 99; accept }
}"""
    incoming, outgoing = "validated", "pass"
    if export_only:
        rules += "\npolicy prefer { term all { set local-pref 170; accept } }"
        incoming, outgoing = "prefer", "validated"
    rows = {route(i): attributes(i) for i in range(1, 5)}
    with (
        socket.create_server(("127.0.0.5", 3323)) as listener,
        pair(config, rules, incoming, outgoing, retain=False) as (_, cli, source, sink),
    ):
        listener.settimeout(5)
        cache, _ = listener.accept()
        table, previous = {}, set()
        with cache:
            cache.settimeout(5)
            for serial, flip in enumerate([False, True, False], 1):
                start = time.monotonic()
                if serial == 1:
                    check(wire.exact(cache, 8), pack("!BBHI", 2, 2, 0, 8), "reset query")
                else:
                    cache.sendall(pack("!BBHII", 2, 0, 1, 12, serial))
                    check(
                        wire.exact(cache, 12),
                        pack("!BBHII", 2, 1, 1, 12, serial - 1),
                        "serial query",
                    )
                good = {2, 4} if flip else {1, 3}
                vrps = {
                    (ip_network(route(i)), 24, 64500 + i if i in good else 64599) for i in (1, 2)
                }
                records = [("vrp", *v, False) for v in previous - vrps] + [
                    ("vrp", *v, True) for v in vrps - previous
                ]
                records += [("aspa", 64500 + i, [65101 if i in good else 64599]) for i in (3, 4)]
                previous = vrps
                cache.sendall(
                    pack("!BBHI", 2, 3, 1, 8)
                    + b"".join(record(2, r) for r in records)
                    + pack("!BBHIIIII", 2, 7, 1, 24, serial, 30, 1, 600)
                )
                if serial == 1:
                    # EOD and BGP use separate sockets. Establish the initial
                    # validation epoch before presenting any routes.
                    while True:
                        (cache_info,) = json.loads(cli("rpki", "caches"))["caches"]
                        accepted = cache_info.get("accepted") or {}
                        if accepted.get("serial") == 1:
                            check(
                                (accepted["vrp_v4_count"], accepted["aspa_count"]),
                                (2, 2),
                                "RTR snapshot",
                            )
                            break
                        if time.monotonic() - start > 5:
                            raise AssertionError(cache_info)
                        time.sleep(0.03)
                    announce(source, rows)
                expected = {route(i): rows[route(i)] | {"med": 99} for i in good}
                states = {}
                for i in range(1, 5):
                    status = "valid" if i in good else "invalid"
                    states[route(i)] = (status, "unknown") if i <= 2 else ("not_found", status)
                settle([sink], [table], [expected], timeout=5 - (time.monotonic() - start))
                while select.select([source], [], [], 0)[0]:
                    kind, body = frame(source)
                    if kind != 4:
                        check(
                            (kind, body),
                            wire.parse_msg(wire.eor("v4")),
                            "unexpected inbound refresh",
                        )
                if export_only:
                    # Each invalid path is still selected. Only the export
                    # policy can account for its absence on the other wire.
                    for prefix in rows:
                        result = json.loads(cli("rib", "--prefix", prefix, "--explain"))
                        best = result["best_route"]
                        check((best["peer_address"], best["local_pref"]), (SOURCE, 170), prefix)
                else:
                    decisions(cli, rows, expected, states)
                print(
                    "export" if export_only else "import",
                    "RTR serial",
                    serial,
                    "verified in",
                    round(time.monotonic() - start, 3),
                    "s including CLI checks",
                    flush=True,
                )


def plan_status(cli, candidate, expected, code):
    try:
        cli("config", "plan", candidate)
    except subprocess.CalledProcessError as e:
        check(e.returncode, code, "config plan")
        plan = json.loads(e.output)
        check(plan["status"], expected, "dataset drift")
        return plan["unsupported_sections"]
    raise AssertionError("expected a changed candidate")


def datasets():
    for kind, field, values in [
        ("prefix", "prefix", [route(1), route(2)]),
        ("asn", "origin-as", ["64501", "64502"]),
        ("community", "communities", ["64500:1", "64500:2"]),
    ]:
        sections = "".join(
            f'[policy.datasets.{key}]\npath = "{key}.list"\n' for key in ("active", "other")
        )
        rules = "".join(
            f"""dataset {kind}-set {key}
policy {name} {{
    term selected {{ if route.{field} in {key} {{ set med 77; accept }} }}
    term rest {{ reject }}
}}
"""
            for key, name in [("active", "ingress"), ("other", "alternate")]
        )
        files = {k + ".list": values[0] + "\n" for k in ("active", "other")}
        with pair(sections, rules, files=files) as (root, cli, source, sink):
            table = {}
            rows = {route(i): attributes(i) for i in (1, 2)}
            announce(source, rows)
            for step, selected in enumerate([1, 2, 1, 2]):
                if step == 1:
                    (root / "active.list").write_text(values[1] + "\n")
                    # Even a description-only edit must refuse external content drift.
                    candidate = root / "candidate.toml"
                    candidate.write_text(
                        (root / "lab.toml")
                        .read_text()
                        .replace(
                            "remote_asn = 65101", 'remote_asn = 65101\ndescription = "changed"'
                        )
                    )
                    (reason,) = plan_status(cli, candidate, "rejected", 3)
                    if "external inputs" not in reason or "datasets" not in reason:
                        raise AssertionError(reason)
                    cli("reload")
                    check(plan_status(cli, candidate, "committable", 2), [], "after reload")
                elif step > 1:
                    cli(
                        "policy",
                        "chain",
                        "set-import",
                        "--neighbor",
                        SOURCE,
                        "alternate" if step == 2 else "ingress",
                    )
                expected = {route(selected): attributes(selected) | {"med": 77}}
                settle([sink], [table], [expected])
                decisions(cli, rows, expected)
            print(kind, "dataset reload and API binding passed", flush=True)


def neighbors():
    sections = """[policy.neighbor_sets.selected]
remote_asns = [65101]
[[policy.definitions.ingress.statements]]
match_neighbor_set = "selected"
prefix = "10.1.1.0/24"
action = "deny"
"""
    with pair(sections) as (root, cli, source, sink):
        rows = {route(i): attributes(i) for i in (1, 2)}
        announce(source, rows)
        table = {}
        for step, asn in enumerate((65101, 65102, 65101, 65102)):
            if step == 1:
                path = root / "lab.toml"
                path.write_text(
                    path.read_text().replace("remote_asns = [65101]", "remote_asns = [65102]")
                )
                cli("reload")
            elif step > 1:
                path = root / "set.json"
                path.write_text(json.dumps({"remote_asns": [asn]}))
                cli("neighbor-set", "set", "selected", "--from-file", path)
            expected = rows if asn == 65102 else {route(2): attributes(2)}
            settle([sink], [table], [expected])
            decisions(cli, rows, expected)
        print("neighbor set reload and API passed", flush=True)
