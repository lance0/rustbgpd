"""Catalog, chain, and local policy commands."""

from functools import partial

from sessions import _static_session


def operations(lab):
    source = lab.root / "permit.rpol"
    source.write_text("policy permit-all {\n    term all { accept }\n}\n")
    cli = lab.cli

    def compare():
        with _static_session(lab):
            cli("policy", "compare", source, "--policy", "permit-all", "--neighbor", lab.peer)

    def explain():
        with _static_session(lab) as peer:
            peer.send_update("192.0.2.0/24", "192.0.2.2", peer.local_asn)
            lab.wait(lambda: lab.rpc("GetNeighborState", address=lab.peer).prefixes_received)
            cli("policy", "explain", "--direction", "import", "--neighbor", lab.peer,
                "--prefix", "192.0.2.0/24")

    def definition(kind, path):
        cli(kind, "set", "repeat-cli", "--from-file", path)
        try:
            cli(kind, "get", "repeat-cli")
        finally:
            cli(kind, "delete", "repeat-cli")

    def attach():
        cli("peer-group", "attach", lab.peer, "--group", "members")
        cli("peer-group", "detach", lab.peer)

    def chain(direction):
        cli("policy", "chain", f"set-{direction}", "--global", "allow", "--yes")
        cli("policy", "chain", f"clear-{direction}", "--global", "--yes")

    ops = {
        "cli:policy check": partial(cli, "policy", "check", source),
        "cli:policy fmt": partial(cli, "policy", "fmt", source),
        "cli:policy test": partial(cli, "policy", "test", source, "--policy", "permit-all", "--direction", "import"),
        "cli:policy compare": compare,
        "cli:policy chain show": partial(cli, "policy", "chain", "show"),
        "cli:policy stats": partial(cli, "policy", "stats", "--direction", "both"),
        "cli:policy conditional-advertisements": partial(cli, "policy", "conditional-advertisements"),
        "cli:policy explain": explain,
        "cli:peer-group attach+cli:peer-group detach": attach,
    }
    for direction in ("import", "export"):
        ops[f"cli:policy chain set-{direction}+cli:policy chain clear-{direction}"] = partial(chain, direction)
    for kind, contents in (
        ("policy", '{"default_action":"permit"}'),
        ("neighbor-set", '{"remote_asns":[65002]}'),
        ("peer-group", '{"hold_time":30}'),
    ):
        path = lab.root / f"{kind}.json"
        path.write_text(contents)
        ops[f"cli:{kind} list"] = partial(cli, kind, "list")
        ops[f"cli:{kind} set+cli:{kind} get+cli:{kind} delete"] = partial(definition, kind, path)
    return ops
