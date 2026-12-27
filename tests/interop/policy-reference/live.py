"""Run inside a networkless container. Two transparent clients, two routes per block."""

import importlib
import json
import random
import re
import select
import socket
import struct
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from cases import policy
from reference import Walk

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "daemon-comparison"))
wire = importlib.import_module("wire")

SOURCE, SINK = "127.0.0.2", "127.0.0.3"
CLI = "/lab/rbgp"
DIRS = ("import", "export")
MATCHES = [
    (("peer.asn", "in", "clients"), 'match_neighbor_set = "clients"'),
    (("route-type", "==", "external"), 'match_route_type = "external"'),
    (("next-hop", "==", "192.0.2.1"), 'match_next_hop = "192.0.2.1"'),
    (("rpki", "==", "not-found"), 'match_rpki_validation = "not_found"'),
    (("aspa", "==", "unknown"), 'match_aspa_validation = "unknown"'),
    (("as-path", "matches", "_64500_"), 'match_as_path = "_64500_"'),
    (("as-path.len", ">=", 2), "match_as_path_length_ge = 2"),
    (("med", "<=", 10), "match_med_le = 10"),
    (("local-pref", ">=", 100), "match_local_pref_ge = 100"),
    (("as-path.len", "<=", 1), "match_as_path_length_le = 1"),
    (("local-pref", "<=", 100), "match_local_pref_le = 100"),
    (("med", ">=", 10), "match_med_ge = 10"),
    (
        ("", "or", (("communities", "has", "64500:1"), ("large-communities", "has", "64500:1:2"))),
        'match_community = ["64500:1", "LC:64500:1:2"]',
    ),
    (("ext-communities", "has", "RT:64500:1"), 'match_community = ["RT:64500:1"]'),
]
EDITS = [
    ("set next-hop 192.0.2.9", 'set_next_hop = "192.0.2.9"'),
    ("set local-pref 200", "set_local_pref = 200"),
    ("prepend as 4200000000 1", "set_as_path_prepend = { asn = 4200000000, count = 1 }"),
    ("add community 64500:9", 'set_community_add = ["64500:9"]'),
    ("remove community 64500:1", 'set_community_remove = ["64500:1"]'),
    ("add large-community 64500:1:2", 'set_community_add = ["LC:64500:1:2"]'),
    ("add ext-community RT:64500:1", 'set_community_add = ["RT:64500:1"]'),
]


def generate(seed, size):
    rng = random.Random(seed)
    policies, routes, toml = {}, {}, []
    for i in range(size):
        block = f"10.{i // 128}.{i % 128 * 2}.0"
        prefix = block + "/24"
        for j in range(2):
            p = f"10.{i // 128}.{i % 128 * 2 + j}.0/24"
            route = {
                "prefix": p,
                "as-path": rng.choice(["65101", "65101 64500"]),
                "next-hop": rng.choice(["192.0.2.1", "192.0.2.2"]),
                "route-type": "external",
                "communities": rng.choice([[], ["64500:1"]]),
                "large-communities": rng.choice([[], ["64500:1:2"]]),
                "ext-communities": rng.choice([[], ["RT:64500:1"]]),
            }
            if rng.randrange(2):
                route["med"] = rng.choice([0, 10, 11])
            routes[p] = route
        for d in DIRS:
            name = f"{d[0]}{i}"
            guard, match = rng.choice(MATCHES)
            terms = []
            for j in range(2):
                toml.append(f"[[policy.definitions.{name}.statements]]")
                if j:
                    check = ("prefix", "in", f"block{i}")
                    toml.append(f'prefix = "{block}/23"\nge = 24\nle = 24')
                else:
                    check = ("", "and", (("prefix", "==", prefix), guard))
                    toml.extend([f'prefix = "{prefix}"', match])
                if (not j or d == "export") and rng.randrange(5) == 0:
                    terms.append((check, ["reject"]))
                    toml.append('action = "deny"')
                else:
                    action, setting = rng.choice(EDITS)
                    metric = rng.randrange(10000, 60000)
                    terms.append((check, [action, f"set med {metric}", "accept"]))
                    toml.extend(['action = "permit"', setting, f"set_med = {metric}"])
            policies[name] = terms, None
    return routes, policies, "\n".join(toml)


def sets(size):
    return {f"block{i}": [f"10.{i // 128}.{i % 128 * 2}.0/23 ge 24 le 24"] for i in range(size)}


def config(root, policies, toml, metric):
    if not toml:
        blocks = "".join(
            f"prefix-set {k} {{ {v} }}\n" for k, (v,) in sets(len(policies) // 2).items()
        )
        (root / "rules.rpol").write_text(
            "asn-set clients { 65101 }\n" + blocks + "".join(policy(*p) for p in policies.items())
        )
    text = f'''[global]
asn = 65000
router_id = "192.0.2.254"
listen_addresses = ["127.0.0.1"]
listen_port = 1179
runtime_state_dir = "{root}"
fast_external_failover = false
[global.telemetry]
log_format = "text"
[policy]
rpol_files = {json.dumps([] if toml else ["rules.rpol"])}
[policy.explain]
enabled = true
[policy.neighbor_sets.clients]
remote_asns = [65101]
[policy.definitions.pass]
default_action = "permit"
[[policy.definitions.patch.statements]]
prefix = "10.0.0.0/8"
le = 32
action = "permit"
set_med = {metric}
{toml}
'''
    for d, addr, asn in zip(DIRS, (SOURCE, SINK), (65101, 65102)):
        chain = [k for k in policies if k[0] == d[0]]
        if d == "export" and metric:
            chain.append("patch")
        text += f'''[[neighbors]]
address = "{addr}"
remote_asn = {asn}
route_server_client = true
rs_control_communities = false
graceful_restart = false
families = ["ipv4_unicast"]
import_policy_chain = {json.dumps(chain if d == "import" else ["pass"])}
export_policy_chain = {json.dumps(chain if d == "export" else ["pass"])}
'''
    path = root / "lab.toml"
    path.write_text(text)
    return path


def target(value):
    a, b = map(int, value.removeprefix("RT:").split(":"))
    return struct.pack("!HHI", 2, a, b).hex()


def attrs(route):
    result = {
        "path": list(map(int, route["as-path"].split())),
        "origin": 0,
        "nh": route["next-hop"],
    }
    if "med" in route:
        result["med"] = route["med"]
    for key, field, encode in [
        ("comm", "communities", lambda a, b: a * 65536 + b),
        ("large", "large-communities", lambda *v: list(v)),
    ]:
        if route.get(field):
            result[key] = sorted(encode(*map(int, v.split(":"))) for v in route[field])
    if route.get("ext-communities"):
        result["ext"] = sorted(map(target, route["ext-communities"]))
    return result


def predict(routes, policies):
    table, decisions = {}, {}
    groups = sets(len(policies) // 2) | {"clients": ["65101"]}
    for i, (prefix, original) in enumerate(routes.items()):
        route = original.copy()
        for d, asn in zip(DIRS, (65101, 65102)):
            # Every other member has a disjoint prefix range.
            name = f"{d[0]}{i // 2}"
            route["peer.asn"] = asn
            result = Walk(route, policies, groups).run([name])
            decisions[d, prefix] = result
            if result.verdict == "reject":
                break
            route.update(result.changes)
            route["as-path"] = " ".join([*map(str, result.prepend), route["as-path"]])
            for (kind, value), add in result.tags.items():
                field = kind.replace("community", "communities")
                tags = set(route.get(field, []))
                (tags.add if add else tags.discard)(value)
                route[field] = list(tags)
        else:
            table[prefix] = attrs(route)
    return table, decisions


def frame(sock):
    def read(size):
        buf = bytearray()
        while len(buf) < size:
            chunk = sock.recv(size - len(buf))
            if not chunk:
                raise EOFError("session closed mid-frame")
            buf.extend(chunk)
        return bytes(buf)

    head = read(19)
    return wire.parse_msg(head + read(int.from_bytes(head[16:18], "big") - 19))


def connect(stack, daemon, addr, asn, families=("v4",), extra=b""):
    deadline = time.monotonic() + 8
    while True:
        try:
            s = socket.create_connection(("127.0.0.1", 1179), 5, (addr, 0))
            break
        except ConnectionRefusedError:
            if daemon.poll() is not None or time.monotonic() > deadline:
                raise
            time.sleep(0.03)
    stack.enter_context(s)
    rid = "192.0.2." + addr.split(".")[-1]
    message = wire.open_msg(asn, rid, families, False)
    if extra:
        body = message[19:]
        message = wire.msg(1, body[:9] + wire._block(body[10:] + b"\x02" + wire._block(extra)))
    s.sendall(message)
    kind, body = frame(s)
    if kind != 1:
        raise AssertionError((kind, body))
    s.sendall(wire.msg(4))
    if frame(s) != (4, b""):
        raise AssertionError("missing KEEPALIVE")
    return s


def receive(sock, table, expected):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], 0.2)[0]:
            if table == expected:
                return
            continue
        kind, body = frame(sock)
        if kind == 2:
            for _, prefix, _, values in wire.parse_update(body):
                if not prefix:
                    continue
                if values is None or values != expected.get(prefix):
                    raise AssertionError((prefix, expected.get(prefix), values))
                table[prefix] = values
        elif kind != 4:
            raise AssertionError((kind, body))
    raise AssertionError(
        [
            (p, expected.get(p), table.get(p))
            for p in table.keys() | expected.keys()
            if expected.get(p) != table.get(p)
        ][:4]
    )


def counters(cli, decisions, policies, patched=False):
    for d, addr in zip(DIRS, (SOURCE, SINK)):
        results = [r for (direction, _), r in decisions.items() if direction == d]
        expected = Counter(
            {(name, j): 0 for name in policies if name.startswith(d[0]) for j in range(2)}
        )
        for result in results:
            expected.update(result.hits)
        if patched and d == "export":
            expected["patch", 0] = sum(r.verdict == "accept" for r in results)
        deadline = time.monotonic() + 5
        while True:
            (stats,) = json.loads(cli("policy", "stats", "--direction", d, "--neighbor", addr))[
                "chains"
            ]
            if stats["routes_evaluated"] >= len(results) or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        actual = {(t["policy"], t["term_index"]): t["hits"] for t in stats["terms"]}
        if len(actual) != len(stats["terms"]):
            raise AssertionError("duplicate statement counters")
        if (
            stats["routes_evaluated"] != len(results)
            or stats["eval_errors"]
            or actual != dict(expected)
        ):
            raise AssertionError(
                (
                    d,
                    stats["routes_evaluated"],
                    len(results),
                    [(k, actual.get(k), v) for k, v in expected.items() if actual.get(k) != v][:5],
                )
            )


def inspect_routes(cli, decisions, toml):
    def explain(item):
        (d, prefix), result = item
        addr = SOURCE if d == "import" else SINK
        doc = json.loads(
            cli("policy", "explain", "--neighbor", addr, "--direction", d, "--prefix", prefix)
        )
        reason = result.reason.split(":")[0] if toml else result.reason
        denied = result.verdict == "reject"
        if d == "import":
            (row,) = doc["matches"]
            ((name, index),) = result.hits
            (step,) = [s for s in row["statements"] if s["policy_name"] == name]
            ok = (
                row["outcome"] == ("deny" if denied else "permit")
                and row.get("matched_policy") == (name if denied else reason)
                and not step["default_action"]
                and step["statement_index"] == index
                and (toml or step["term"] == f"t{index}")
            )
        else:
            ok = doc["decision"] == ("deny" if denied else "advertise") and any(
                re.search(rf"\b{re.escape(reason)}\b", item["message"]) for item in doc["reasons"]
            )
        if not denied:
            mods = row["modifications"] if d == "import" else doc["modifications"]
            for key in ("med", "local-pref", "next-hop"):
                ok &= mods.get("set_" + key.replace("-", "_")) == result.changes.get(key)
            ok &= mods.get("as_path_prepend", []) == result.prepend
            for kind, key in [
                ("community", "communities"),
                ("large-community", "large_communities"),
                ("ext-community", "extended_communities"),
            ]:
                for add, suffix in [(True, "_add"), (False, "_remove")]:
                    values = [
                        v for (k, v), flag in result.tags.items() if k == kind and flag == add
                    ]
                    ok &= mods[key + suffix] == values
        if not ok:
            raise AssertionError((d, prefix, reason, str(doc)[:900]))

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(explain, decisions.items()))


@contextmanager
def running(root, path):

    def cli(*args, **options):
        return subprocess.check_output(
            [CLI, "-s", f"unix://{root}/grpc.sock", "-j", *args], timeout=15, **options
        )

    with ExitStack() as stack:
        log = stack.enter_context((root / "daemon.log").open("w+"))
        daemon = stack.enter_context(
            subprocess.Popen(["/lab/rustbgpd", path], stdout=log, stderr=subprocess.STDOUT)
        )
        try:
            yield stack, daemon, cli
        except Exception:
            log.seek(0)
            print(log.read()[-1800:], file=sys.stderr)
            raise
        finally:
            daemon.terminate()
            try:
                daemon.wait(5)
            except subprocess.TimeoutExpired:
                daemon.kill()


def exercise(root, routes, policies, toml, expected, decisions):
    path = config(root, policies, toml, 0)
    with running(root, path) as (stack, daemon, cli):
        sink = connect(stack, daemon, SINK, 65102)
        source = connect(stack, daemon, SOURCE, 65101)
        source.sendall(
            b"".join(wire.update("v4", [(p, 0)], [], attrs(r)) for p, r in routes.items())
        )
        table = {}
        receive(sink, table, expected)
        counters(cli, decisions, policies)
        inspect_routes(cli, decisions, bool(toml))
        config(root, policies, toml, 65000)
        cli("reload")
        receive(sink, table, {p: a | {"med": 65000} for p, a in expected.items()})
        counters(cli, decisions, policies, patched=True)
        cli(
            "policy",
            "chain",
            "set-export",
            "--neighbor",
            SINK,
            *[k for k in policies if k.startswith("e")],
        )
        receive(sink, table, expected)
        counters(cli, decisions, policies)
        print(
            "TOML" if toml else "rpol",
            len(decisions),
            "explanations, reload and API passed",
            flush=True,
        )


if __name__ == "__main__":
    routes, policies, config_text = generate(int(sys.argv[1]), int(sys.argv[2]))
    expected, decisions = predict(routes, policies)
    if not expected:
        raise ValueError("no permitted routes for replacement checks; increase --live")
    for direction in DIRS:
        results = [r for (d, _), r in decisions.items() if d == direction]
        hits = {name for r in results for name, _ in r.hits}
        denied = sum(r.verdict == "reject" for r in results)
        print(
            direction,
            len(hits),
            "policies matched,",
            len(results),
            "routes,",
            denied,
            "denied",
            flush=True,
        )
        if len(hits) != len(policies) // 2:
            raise AssertionError("a policy never matched")
    for text in ("", config_text):
        with TemporaryDirectory() as folder:
            exercise(Path(folder), routes, policies, text, expected, decisions)

    import changes
    import families
    import members
    import observations

    families.run()
    changes.validation()
    changes.validation(export_only=True)
    changes.datasets()
    changes.neighbors()
    members.run(int(sys.argv[1]))
    observations.run()
