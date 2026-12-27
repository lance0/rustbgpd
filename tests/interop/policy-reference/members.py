"""Every member originates one route and receives a private filtered view."""

from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from lab import announce, attributes, config, connect, route, running, settle

MEMBERS = range(1, 21)


def address(i):
    return f"127.0.1.{i}"


def render(root, blocked, cuts, mark):
    groups = """[peer_groups.exchange]
route_server_client = true
rs_control_communities = false
retain_pre_policy = true
graceful_restart = false
import_policy_chain = ["shared-in"]
export_policy_chain = ["shared-out"]
"""
    rules = f"""policy shared-in {{
term deny {{ if peer.asn == {65200 + blocked} {{ reject }} }}
term mark {{ add community 64501:{mark}; accept }}
}}
policy shared-out {{ term tag {{ set med {mark}; accept }} }}
"""
    for i in MEMBERS:
        groups += f'''[[neighbors]]
address = "{address(i)}"
remote_asn = {65200 + i}
peer_group = "exchange"
'''
        if i % 2 == 0:
            groups += f'import_policy_chain = ["shared-in", "in{i}"]\n'
            rules += f"policy in{i} {{ term own {{ add large-community 64502:{i}:1; accept }} }}\n"
        if i % 3:
            groups += f'export_policy_chain = ["shared-out", "out{i}"]\n'
            rules += f"""policy out{i} {{
term hide {{ if route.prefix == {route(cuts[i])} {{ reject }} }}
term own {{ add community 64503:{i}; accept }}
}}
"""
    return config(root, groups, rules)


def run(seed):
    rng = Random(seed)
    blocked = rng.choice(MEMBERS)
    cuts = {i: rng.choice(MEMBERS) for i in MEMBERS}
    mark = 100
    sockets, tables = {}, {}

    def join(i):
        sock = connect(stack, daemon, address(i), 65200 + i)
        sockets[i], tables[i] = sock, {}
        announce(sock, {route(i): attributes(i, 65200 + i)})

    def compare():
        views = []
        for dst in sockets:
            table = {}
            for src in sockets:
                if src in (dst, blocked) or (dst % 3 and cuts[dst] == src):
                    continue
                row = attributes(src, 65200 + src)
                row["med"] = mark
                row["comm"].append(64501 * 65536 + mark)
                if src % 2 == 0:
                    row["large"] = [[64502, src, 1]]
                if dst % 3:
                    row["comm"].append(64503 * 65536 + dst)
                table[route(src)] = row
            views.append(table)
        settle(list(sockets.values()), [tables[i] for i in sockets], views)

    with TemporaryDirectory() as folder:
        root = Path(folder)
        with running(root, render(root, blocked, cuts, mark)) as (stack, daemon, cli):
            for i in MEMBERS:
                join(i)
            compare()
            steps = ["reload", "restart"] * 4
            rng.shuffle(steps)
            for step in steps:
                if step == "reload":
                    mark += 1
                    blocked = rng.choice([i for i in MEMBERS if i != blocked])
                    cuts = {i: rng.choice(MEMBERS) for i in MEMBERS}
                    render(root, blocked, cuts, mark)
                    cli("reload")
                else:
                    member = rng.choice([i for i in MEMBERS if i != blocked])
                    sockets.pop(member).close()
                    compare()
                    join(member)
                compare()
            print("20 members, four reloads and four down/up cycles passed", flush=True)
