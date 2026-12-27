"""Small policy trees and their .rpol spelling."""

import json
from reference import MAX, KINDS

SETS = {
    "nets": ("prefix", ["10.0.0.0/8 ge 16 le 24", "2001:db8::/32 ge 48"]),
    "hosts": ("prefix", ["192.0.2.0/24 le 32"]),
    "customers": ("asn", ["64500..64502", "4200000000"]),
    "paths": ("as-path", ["_64500_", "^4200000000_"]),
    "tags": ("community", ["64500:1..3"]),
    "big": ("community", ["64500:*:*"]),
    "targets": ("community", ["RT:64500:*"]),
    "mixed": ("community", ["64500:1", "64500:1:2", "RT:64500:1"]),
    "feed": ("prefix", ["10.0.0.0/8 le 24"]),
    "members": ("asn", ["64500", "4294967295"]),
    "labels": ("community", ["64500:1"]),
    "alternate": ("asn", []),
}
DATA = ("feed", "members", "labels", "alternate")
VALUES = {k: v for k, (_, v) in SETS.items()}
TAGS = {"community": "64500:1", "large-community": "64500:1:2", "ext-community": "RT:64500:1"}
GUARDS = [
    ("prefix", "==", "10.0.0.0/16"),
    ("prefix", "in", "nets"),
    ("prefix", "in", "feed"),
    ("origin-as", "in", "members"),
    ("origin-as", "in", "alternate"),
    ("origin-as", "!=", 64500),
    ("origin-as", "in", "customers"),
    ("as-path.len", ">=", 2),
    ("as-path.unique-len", "<=", 1),
    ("as-path.len", "<=", 1),
    ("origin-as", "==", 64500),
    ("med", ">=", 1),
    ("local-pref", "<=", 100),
    ("peer.asn", ">=", 65536),
    ("as-path.first", "==", 64500),
    ("", "and", (("med", "==", 0), ("local-pref", ">=", 100))),
    ("as-path.first", "in", "customers"),
    ("as-path", "contains", 64500),
    ("as-path", "matches", "^64500_"),
    ("as-path", "in", "paths"),
    ("peer.asn", "in", "customers"),
    ("peer.asn", "==", 64500),
    ("peer.group", "==", "leaf"),
    ("peer.address", "==", "192.0.2.1"),
    ("peer.address", "in", "hosts"),
    ("next-hop", "in", "hosts"),
    ("next-hop", "==", "peer.address"),
    ("next-hop", "==", "192.0.2.1"),
    ("rpki", "==", "invalid"),
    ("aspa", "==", "unknown"),
    ("route-type", "==", "external"),
    ("evpn-route-type", "==", 2),
    ("family", "==", "ipv4-unicast"),
    ("local-pref", ">=", 100),
    ("med", "<=", 0),
    ("med + 1", "==", MAX),
    ("communities", "in", "labels"),
    ("any-community", "in", "mixed"),
    ("", "apply", "pred"),
    ("", "not", ("peer.group", "==", "leaf")),
    ("", "or", (("med", "==", 0), ("local-pref", "==", 1))),
    *[
        (field, "exists", None)
        for field in (
            "med",
            "local-pref",
            "origin-as",
            "as-path.first",
            "as-path.unique-len",
            "peer.asn",
            "next-hop",
        )
    ],
    *[(field, "in", name) for field, name in zip(KINDS.values(), ("tags", "big", "targets"))],
    *[(field, "has", TAGS[k]) for k, field in KINDS.items()],
    *[(field + ".len", ">=", 2) for field in KINDS.values()],
]
ACTIONS = [
    "set med 0",
    f"set local-pref {MAX}",
    "set next-hop self",
    "set next-hop 192.0.2.5",
    "set med route.med + 1",
    "set local-pref route.local-pref - 1",
    "set med route.origin-as",
    "set med route.as-path.len * 20",
    "set med route.med / 2",
    "set med route.med % 3",
    "set med min(route.med, 20)",
    "set local-pref max(route.local-pref, 80)",
    "set med clamp(route.med, 1, 10)",
    "apply child",
    "remove community *",
    "remove large-community *:*:*",
    "remove community in labels",
    "remove community not in labels",
    "remove large-community 64500:*:*",
    "remove ext-community *",
    "remove any-community in mixed",
    *[f"prepend as {x} 2" for x in ("self", "peer", "origin", "path-first", MAX)],
    *[f"{verb} {k} {v}" for k, v in TAGS.items() for verb in ("add", "remove")],
    *[
        f"remove {k} {op} {name}"
        for k, name in zip(KINDS, ("tags", "big", "targets"))
        for op in ("in", "not in")
    ],
]
COMMON = {
    "pred": ([(("med", "==", 0), ["set med 9", "accept"])], "reject"),
    "child": (
        [
            (("local-pref", "==", 100), ["set med 7", "done"]),
            (("med", "==", 1), ["reject"]),
            (None, ["set med 8", "accept"]),
        ],
        None,
    ),
    "tail": (
        [
            (("med", "==", 0), ["set local-pref 201", "accept"]),
            (("aspa", "==", "invalid"), ["reject"]),
        ],
        None,
    ),
}


def generate(rng, n):
    pick = rng.choice
    route = {
        "prefix": pick(
            [
                "10.0.0.0/16",
                "10.0.0.0/15",
                "10.0.1.0/24",
                "10.0.0.0/25",
                "2001:db8::/48",
                "0.0.0.0/0",
            ]
        ),
        "as-path": pick(
            [
                "",
                "64500",
                "164500",
                "64500 64500",
                "4200000000 4294967295",
                "{64500 64501}",
                "64502 {64500 64501}",
                "{64500 64501} 64500",
            ]
        ),
        "peer.local-as": 65000,
    }
    for key, choices in [
        ("med", [0, 1, MAX - 1, MAX]),
        ("local-pref", [0, 1, 100, MAX]),
        ("peer.asn", [64500, 65536]),
        ("peer.group", ["leaf", "spine"]),
        ("peer.address", ["192.0.2.1", "198.51.100.1"]),
        ("next-hop", ["192.0.2.1", "198.51.100.1"]),
        ("aspa", ["valid", "invalid", "unknown"]),
        ("rpki", ["valid", "invalid", "not-found"]),
        ("family", ["ipv4-unicast", "ipv6-unicast", "evpn"]),
        ("evpn-route-type", [1, 2, 6]),
        ("route-type", ["external", "internal", "local"]),
    ]:
        if rng.randrange(4):
            route[key] = pick(choices)
    for kind, other in zip(KINDS, ("65535:7", "4294967295:0:0", "RO:64500:1")):
        tag = TAGS[kind]
        tags = pick([[], [tag], [other], [tag, tag, other]])
        if tags:
            route[KINDS[kind]] = tags
    terms = []
    for _ in range(rng.randint(2, 4)):
        guard = pick(GUARDS)
        actions = [pick(ACTIONS)]
        if rng.randrange(3) == 0:
            actions.append(pick(ACTIONS))
        if rng.randrange(10) == 0:
            actions = pick(
                [
                    ["remove community *", "add community 64500:1"],
                    ["add community 64500:1", "remove community 64500:1"],
                    ["remove community 64500:1", "add community 64500:1"],
                    ["prepend as 64500 1", "prepend as path-first 2"],
                    ["set med route.origin-as", "set med 0"],
                ]
            )
        if rng.randrange(2):
            verdict = pick(["accept", "reject"])
            # Missing operands before explicit reject have their own diagnostic probes.
            if verdict == "reject" and any(
                a.startswith("prepend") or "origin-as" in a for a in actions
            ):
                actions = ["reject"]
            else:
                actions.append(verdict)
        terms.append((guard, actions))
    name = f"p{n}"
    policies = {"pred": COMMON["pred"], name: (terms, pick([None, "accept", "reject"]))}
    for _, actions in terms:
        for i, action in enumerate(actions):
            if action == "apply child":
                policies[f"child{n}"] = COMMON["child"]
                actions[i] = f"apply child{n}"
    chain = [name]
    if rng.randrange(2):
        policies[f"tail{n}"] = COMMON["tail"]
        chain.append(f"tail{n}")
    return route, policies, chain


def condition(guard):
    key, op, arg = guard
    if op in ("and", "or"):
        return (" && " if op == "and" else " || ").join(f"({condition(g)})" for g in arg)
    if op == "not":
        return f"!({condition(arg)})"
    if op == "apply":
        return f"apply({arg})"
    field = key if key.startswith("peer.") else "route." + key
    if op == "exists":
        return "exists " + field
    if key == "peer.group" or op == "matches":
        arg = json.dumps(arg)
    return f"{field} {op} {arg}"


def policy(name, spec):
    terms, default = spec
    lines = [f"policy {name} {{"]
    if default:
        lines.append("default-action " + default)
    for i, (guard, actions) in enumerate(terms):
        body = "; ".join(actions)
        if guard:
            body = f"if {condition(guard)} {{ {body} }}"
        lines.append(f"term t{i} {{ {body} }}")
    return "\n".join(lines) + "\n}\n"


def preamble():
    lines = []
    for key, (kind, members) in SETS.items():
        label = f"{kind}-set {key}"
        if kind == "as-path":
            members = list(map(json.dumps, members))
        lines.append(f"dataset {label}" if key in DATA else f"{label} {{ {', '.join(members)} }}")
    return "\n".join(lines) + "\n" + policy("pred", COMMON["pred"])


def fixture(name, route, chain, expected, sets=VALUES):
    fields, peer = [], []
    for key, value in route.items():
        if key in ("as-path", "peer.group"):
            value = json.dumps(value)
        elif isinstance(value, list):
            value = "[" + ", ".join(value) + "]"
        items = peer if key.startswith("peer.") else fields
        items.append(f"{key.removeprefix('peer.')} {value}")
    datasets = " ".join(f"dataset {key} {{ {', '.join(sets[key])} }}" for key in DATA)
    target = chain[0] if len(chain) == 1 else "chain [" + ", ".join(chain) + "]"
    return (
        f"test case-{name} {{ {datasets}\nroute {{ {'; '.join(fields)} }}\n"
        f"peer {{ {'; '.join(peer)} }}\nexpect {target} == {expected}\n}}\n"
    )


def expect(result):
    if result.verdict != "accept":
        return result.verdict
    changes = [f"{k} {v}" for k, v in result.changes.items()]
    if result.prepend:
        changes.append('prepend "' + " ".join(map(str, result.prepend)) + '"')
    changes.extend(("" if add else "removes ") + k + " " + v for (k, v), add in result.tags.items())
    return "accept with only " + (", ".join(changes) or "without local-pref")
