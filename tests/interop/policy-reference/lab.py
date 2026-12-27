"""Small isolated sessions; compare the complete table after each transition."""

import json
import select
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from live import SINK, SOURCE, connect, frame, running, wire


def config(root, sections, rules=""):
    (root / "rules.rpol").write_text(rules)
    path = root / "lab.toml"
    path.write_text(f'''[global]
asn = 65000
router_id = "192.0.2.254"
listen_addresses = ["127.0.0.1"]
listen_port = 1179
runtime_state_dir = "{root}"
fast_external_failover = false
[global.telemetry]
log_format = "text"
[policy]
rpol_files = {json.dumps(["rules.rpol"] if rules else [])}
[policy.explain]
enabled = true
[policy.definitions.pass]
default_action = "permit"
{sections}
''')
    return path


def neighbor(addr, asn, incoming="pass", outgoing="pass", options=""):
    role = (
        "route_reflector_client = true"
        if asn == 65000
        else "route_server_client = true\nrs_control_communities = false"
    )
    return f'''
[[neighbors]]
address = "{addr}"
remote_asn = {asn}
graceful_restart = false
{role}
import_policy_chain = ["{incoming}"]
export_policy_chain = ["{outgoing}"]
{options}
'''


@contextmanager
def pair(sections, rules="", incoming="ingress", outgoing="pass", files=None, retain=True):
    with TemporaryDirectory() as folder:
        root = Path(folder)
        for name, content in (files or {}).items():
            (root / name).write_text(content)
        peers = neighbor(
            SOURCE, 65101, incoming, options="retain_pre_policy = true" if retain else ""
        )
        peers += neighbor(SINK, 65102, outgoing=outgoing)
        with running(root, config(root, sections + peers, rules)) as (stack, daemon, cli):
            sink = connect(stack, daemon, SINK, 65102)
            source = connect(stack, daemon, SOURCE, 65101)
            yield root, cli, source, sink


def route(i):
    return f"10.1.{i}.0/24"


def attributes(i, asn=65101) -> dict:
    return dict(nh=f"192.0.2.{i}", origin=0, path=[asn, 64500 + i], comm=[64500 * 65536 + i], med=i)


def announce(sock, rows):
    sock.sendall(
        b"".join(wire.update("v4", [(p, 0)], [], a) for p, a in rows.items()) + wire.eor("v4")
    )


def check(actual, expected, label):
    if actual != expected:
        raise AssertionError((label, actual, expected))


def settle(sockets, tables, expected, decode=wire.parse_update, timeout=8, family="v4"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        readable = select.select(sockets, [], [], 0.15)[0]
        if not readable and tables == expected:
            return
        for sock in readable:
            kind, data = frame(sock)
            if kind == 4:
                continue
            check(kind, 2, data.hex())
            table = tables[sockets.index(sock)]
            for afi, key, path_id, attrs in decode(data):
                if not key:
                    continue
                check((afi, path_id), (family, 0), "wire family and path ID")
                if attrs is None:
                    table.pop(key, None)
                else:
                    table[key] = attrs
    for index, (got, want) in enumerate(zip(tables, expected, strict=True)):
        for key in got.keys() | want.keys():
            check(got.get(key), want.get(key), (index, key))
    raise TimeoutError("continuous UPDATEs")


def stats(cli, direction, addr):
    (row,) = json.loads(cli("policy", "stats", "--direction", direction, "--neighbor", addr))[
        "chains"
    ]
    check(row["eval_errors"], 0, direction)
    return row["routes_evaluated"], [term["hits"] for term in row["terms"]]
