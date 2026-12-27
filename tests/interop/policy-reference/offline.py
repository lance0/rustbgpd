"""One generated policy per fixture keeps coverage unambiguous even on deny."""

import json
import random
import subprocess
from collections import Counter

from cases import ACTIONS, GUARDS, VALUES, condition, expect, fixture, generate, policy, preamble
from reference import Walk


def check(cli, path, totals, pairs):
    proc = subprocess.run(
        [cli, "-j", "policy", "check", path, "--coverage"], capture_output=True, text=True
    )
    if not proc.stdout:
        raise RuntimeError(proc.stderr)
    doc = json.loads(proc.stdout)
    if proc.returncode or doc["tests_passed"] != pairs:
        raise AssertionError((path, doc["failures"][:5], doc["findings"][:3]))
    seen = {}
    for member in doc["coverage"]["policies"]:
        for term in member["terms"]:
            key = member["name"], int(term["name"][1:])
            seen[key] = term["evaluated"], term["matched"]
    if seen != totals:
        raise AssertionError(
            [
                (k, totals.get(k), seen.get(k))
                for k in totals.keys() | seen.keys()
                if totals.get(k) != seen.get(k)
            ][:10]
        )


def batch(cli, path, rng, size, counts):
    text = [preamble()]
    totals = {}
    for n in range(size):
        route, policies, chain = generate(rng, n)
        name = chain[0]
        sets = (
            VALUES
            if n % 2
            else VALUES
            | {
                "feed": ["2001:db8::/32 le 64"],
                "members": ["64502"],
                "labels": ["65535:7"],
                "alternate": ["64500"],
            }
        )
        result = Walk(route, policies, sets, counts).run(chain)
        for member, spec in policies.items():
            if member != "pred":
                text.append(policy(member, spec))
            # Coverage counts each source term once per walk, including repeated calls.
            for i in range(len(spec[0])):
                key = member, i
                totals[key] = int(key in result.visits), int(key in result.hits)
        text.append(fixture(name, route, chain, expect(result), sets))
    path.write_text("".join(text))
    check(cli, path, totals, size)
    subprocess.run([cli, "policy", "fmt", path], check=True)
    check(cli, path, totals, size)


def mutations(cli, path):
    route = {
        "prefix": "10.0.0.0/24",
        "as-path": "{164500 64501}",
        "communities": ["65535:7"],
        "peer.local-as": 65000,
    }
    cases = {
        "exclusive": (("prefix", "in", "nets"), []),
        "substring": (("as-path", "contains", 64500), []),
        "missing-ne": (("origin-as", "!=", 1), []),
        "missing-med": (("med", "==", 0), []),
        "set-length": (("as-path.len", "==", 1), []),
        "strip-known": (None, ["remove community *"]),
        "wrap": (None, ["set med route.med - 1"]),
        "prepend-order": (None, ["prepend as 1 1", "prepend as 2 1"]),
    }
    for fault, (guard, actions) in cases.items():
        spec = ([(guard, actions + ["accept"])], "reject")
        for mutation in ("", fault):
            result = Walk(route, {"probe": spec}, VALUES, fault=mutation).run(["probe"])
            path.write_text(
                preamble()
                + policy("probe", spec)
                + fixture("probe", route, ["probe"], expect(result))
            )
            p = subprocess.run([cli, "-j", "policy", "check", path], capture_output=True, text=True)
            if p.returncode != (2 if mutation else 0) or len(
                json.loads(p.stdout)["failures"]
            ) != bool(mutation):
                raise AssertionError((fault, p.stdout[:1000], p.stderr))
        print("detected", fault, flush=True)


def boundaries(cli, path):
    for body in (
        "set med 4294967296",
        "set med 4294967295 + 1",
        "set med 0 - 1",
        "set med route.med / 0",
        "prepend as 0 1",
        "prepend as 1 0",
        "prepend as 1 256",
        "prepend as 1 255; prepend as 2 1",
    ):
        path.write_text(f"policy probe {{ term limit {{ {body}; accept }} }}")
        proc = subprocess.run([cli, "-j", "policy", "check", path], capture_output=True)
        if proc.returncode != 1 or not json.loads(proc.stdout)["findings"]:
            raise AssertionError(body)
    path.write_text(
        """policy limit { term t { prepend as 4294967295 255; accept } }
policy scrub { term t { for c in route.communities { remove community c } } }
test high { route { med 0 } expect limit == accept with only prepend as 4294967295 255 }
"""
        + "".join(
            f"test loop{n} {{ route {{ communities [{', '.join(['64500:1'] * n)}] }} "
            f"expect scrub == {expected} }}\n"
            for n, expected in [
                (4096, "accept with only removes community 64500:1"),
                (4097, "error loop-limit-exceeded"),
            ]
        )
    )
    subprocess.run([cli, "policy", "check", path], check=True)

    path.write_text("""
policy discard { term t { prepend as origin 2; reject } }
policy scan { term t { prepend as origin 2; remove community *; reject } }
policy two { term t { set med route.origin-as; prepend as origin 2; accept } }
test missing {
    route { as-path "" }
    expect discard == reject
    expect scan == error absent-prepend-operand
    expect two == error
}
""")
    subprocess.run([cli, "policy", "check", path], check=True)


def run(cli, root, seed, pairs):
    rng = random.Random(seed)
    counts = Counter()
    boundaries(cli, root / "bounds.rpol")
    mutations(cli, root / "probe.rpol")
    for start in range(0, pairs, 500):
        try:
            batch(cli, root / "batch.rpol", rng, min(500, pairs - start), counts)
        except (AssertionError, subprocess.CalledProcessError) as error:
            raise AssertionError(f"seed {seed}, batch starting at pair {start}") from error
    print(f"seed {seed}: {pairs} pairs before and after formatting", flush=True)
    return counts


def report(counts, pairs):
    low = []
    for key in GUARDS + ACTIONS:
        yes, no = counts[key, True], counts[key, False]
        print(condition(key) if isinstance(key, tuple) else key, yes, no)
        if min(yes, no) < 100:
            low.append(key)
    print(f"{pairs} pairs: {len(low)} templates below 100 hits or misses", low)
    if pairs >= 100000 and low:
        raise AssertionError(low)
