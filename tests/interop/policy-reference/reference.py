"""Interpret generated terms, not source text. Rules: rpol-language and configuration."""

import operator
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import cache
from ipaddress import ip_network

MAX = 2**32 - 1
KINDS = {
    "community": "communities",
    "large-community": "large-communities",
    "ext-community": "ext-communities",
}
COMPARE = {"==": operator.eq, "!=": operator.ne, "<=": operator.le, ">=": operator.ge}


@cache
def within(prefix, member):
    base, *bounds = member.split()
    net, route = ip_network(base), ip_network(prefix)
    limits = dict(zip(bounds[::2], map(int, bounds[1::2])))
    low = limits.get("ge", net.prefixlen)
    high = limits.get("le", net.max_prefixlen if bounds else net.prefixlen)
    return (
        net.version == route.version
        and low <= route.prefixlen <= high
        and route.network_address in net
    )


def pattern(tag, member):
    def part(value, spec):
        if ".." in spec:
            a, b = map(int, spec.split(".."))
            return value.isdigit() and a <= int(value) <= b
        return spec == "*" or value == spec

    a, b = tag.split(":"), member.split(":")
    return len(a) == len(b) and all(map(part, a, b))


def regex(path, expr):
    return bool(re.search(expr.replace("_", "(?:^| |$|[{}])"), path))


def context(route, fault):
    path = re.findall(r"\{[^}]+\}|\d+", route.get("as-path", ""))
    seq = [int(x) for x in path if x.isdigit()]
    sets = len(path) - len(seq)
    fields = {
        "local-pref": 100,
        "med": int(fault == "missing-med"),
        "aspa": "unknown",
        "rpki": "not-found",
        "as-path": "",
        **route,
    }
    fields["as-path.len"] = len(path) + (sets if fault == "set-length" else 0)
    fields["as-path.unique-len"] = len(set(seq)) + sets if path else None
    fields["as-path.first"] = int(path[0]) or None if path and path[0].isdigit() else None
    fields["origin-as"] = seq[-1] if seq else None
    for name in KINDS.values():
        fields.setdefault(name, [])
        fields[name + ".len"] = len(fields[name])
    fields["any-community"] = sum((fields[name] for name in KINDS.values()), [])
    return fields


@dataclass
class Result:
    verdict: str = "accept"
    changes: dict = field(default_factory=dict)
    tags: dict = field(default_factory=dict)
    prepend: list = field(default_factory=list)
    visits: Counter = field(default_factory=Counter)
    hits: Counter = field(default_factory=Counter)
    reason: str = ""


class Walk:
    def __init__(self, route, policies, sets, counts=None, fault=""):
        self.route, self.policies, self.sets = route, policies, sets
        self.counts, self.fault = counts, fault
        self.fields = context(route, fault)
        self.result = Result()

    def value(self, expr):
        if isinstance(expr, int) or expr.isdigit():
            return int(expr)
        if "(" in expr:
            fn, args = expr[:-1].split("(")
            values = [self.value(a) for a in args.split(", ")]
            if None in values:
                return None
            if fn == "clamp":
                return min(max(values[0], values[1]), values[2])
            return {"min": min, "max": max}[fn](values)
        if " " not in expr:
            return self.fields.get(expr.removeprefix("route."))
        left, op, right = expr.split()
        x = self.value(left)
        if x is None:
            return None
        n = {
            "+": operator.add,
            "-": operator.sub,
            "*": operator.mul,
            "/": operator.floordiv,
            "%": operator.mod,
        }[op](x, int(right))
        return n & MAX if self.fault == "wrap" else min(MAX, max(0, n))

    def match(self, guard):
        key, op, arg = guard
        if op == "apply":
            return (
                Walk(self.route, self.policies, self.sets).run([arg], pure=True).verdict == "accept"
            )
        if op == "not":
            return not self.match(arg)
        if op in ("and", "or"):
            return (all if op == "and" else any)(map(self.match, arg))
        x = self.value(key)
        if op == "exists":
            return key in self.route or (key not in ("med", "local-pref") and x is not None)
        if x is None:
            return op == "!=" and self.fault == "missing-ne"
        if op in COMPARE:
            if arg == "peer.address":
                arg = self.fields.get(arg)
            return arg is not None and COMPARE[op](x, arg)
        if op == "has":
            return arg in x
        if op == "contains":
            return str(arg) in str(x) if self.fault == "substring" else regex(x, f"_{arg}_")
        if op == "matches":
            return regex(x, arg)
        assert op == "in", guard
        members = self.sets[arg]
        if key in ("next-hop", "peer.address", "prefix"):
            return any(
                within(x, m)
                and not (
                    self.fault == "exclusive" and m.endswith("le 24") and str(x).endswith("/24")
                )
                for m in members
            )
        if key == "as-path":
            return any(regex(x, m) for m in members)
        if isinstance(x, list):
            return any(pattern(v, m) for v in x for m in members)
        return any(pattern(str(x), m) for m in members)

    def change(self, action):
        r = self.result
        verb, kind, arg = action.split(" ", 2)
        if verb == "set":
            value = arg if kind == "next-hop" else self.value(arg)
            if value is None:
                return "error absent-operand"
            if kind == "next-hop":
                family = self.fields.get("family")
                if family == "evpn" or (
                    family == "ipv6-unicast" and ":" not in arg and arg != "self"
                ):
                    return
            r.changes[kind] = value
        elif verb == "prepend":
            operand, count = arg.split()
            source = {
                "origin": self.fields["origin-as"] or (r.prepend[-1] if r.prepend else None),
                "path-first": r.prepend[0] if r.prepend else self.fields["as-path.first"],
                "peer": self.fields.get("peer.asn"),
                "self": self.fields.get("peer.local-as"),
            }
            asn = int(operand) if operand.isdigit() else source[operand]
            if not asn:
                return "error absent-prepend-operand"
            extra = [asn] * int(count)
            r.prepend = r.prepend + extra if self.fault == "prepend-order" else extra + r.prepend
        elif "*" in arg or "in " in arg:
            for k, name in KINDS.items():
                if kind not in (k, "any-community"):
                    continue
                arrived = set(self.fields[name])
                for v in arrived | {v for (t, v), add in r.tags.items() if t == k and add}:
                    if "in " in arg:
                        found = any(pattern(v, m) for m in self.sets[arg.split()[-1]])
                        remove = found != arg.startswith("not ")
                        if arg.startswith("not ") and k == "community" and v.startswith("65535:"):
                            remove = False
                    elif arg == "*":
                        remove = (
                            self.fault == "strip-known"
                            or k != "community"
                            or not v.startswith("65535:")
                        )
                    else:
                        remove = pattern(v, arg)
                    if remove:
                        if v in arrived:
                            r.tags[k, v] = False
                        else:
                            del r.tags[k, v]
        else:
            r.tags[kind, arg] = verb == "add"

    def count(self, item, matched):
        if self.counts is not None:
            if isinstance(item, str) and item.startswith("apply "):
                item = item.rstrip("0123456789")
            self.counts[item, matched] += 1

    def member(self, name, pure):
        terms, default = self.policies[name]
        r = self.result
        for i, (guard, actions) in enumerate(terms):
            r.visits[name, i] += 1
            matched = guard is None or self.match(guard)
            if guard:
                self.count(guard, matched)
            if not matched:
                for action in actions:
                    self.count(action, False)
                continue
            r.hits[name, i] += 1
            for j, action in enumerate(actions):
                if action in ("accept", "done", "reject"):
                    r.reason = f"{name}:t{i}"
                    return action
                if pure:
                    continue
                if (
                    action.startswith(("set med ", "set local-pref "))
                    and j + 1 < len(actions)
                    and actions[j + 1].split()[:2] == action.split()[:2]
                ):
                    continue
                self.count(action, True)
                if action.startswith("apply "):
                    result = self.member(action.split()[1], False)
                    if result != "accept":
                        return result
                else:
                    error = self.change(action)
                    if error:
                        r.reason = f"{name}:t{i}"
                        # No diagnostic priority is specified for two missing operands.
                        if (
                            error == "error absent-operand"
                            and j + 1 < len(actions)
                            and actions[j + 1].startswith("prepend ")
                        ):
                            if self.change(actions[j + 1]):
                                return "error"
                        return error
        r.reason = name
        return default or "accept"

    def run(self, chain, pure=False):
        r = self.result
        for name in chain:
            verdict = self.member(name, pure)
            if verdict not in ("accept", "done"):
                r.verdict = verdict
                r.tags.clear()
                r.changes.clear()
                r.prepend.clear()
                return r
        r.reason = "chain_default_permit"
        return r
