#!/usr/bin/env python3
"""Route model and assertions for the vJunos-router RR comparison trial.

Two GoBGP originators announce a fixed IPv4 and IPv6 route set; a quarter of
the prefixes come from both, so each reflector must select. The comparison
itself is `rbgp diff snapshots`; these checks only bound its inputs and
classify its result. Capture checks come from check-rr-upgrade-bmp-trial.py.
"""

import importlib.util
import ipaddress
import json
from pathlib import Path
import shlex
import sys
import tempfile

SPEC = importlib.util.spec_from_file_location(
    "rr_upgrade", Path(__file__).with_name("check-rr-upgrade-bmp-trial.py")
)
if SPEC is None or SPEC.loader is None:
    raise ImportError("cannot load check-rr-upgrade-bmp-trial.py")
RR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RR)

V4 = [f"198.18.{i}.0/24" for i in range(200)]
V6 = [str(ipaddress.ip_network(f"2001:db8:1:{i:x}::/64")) for i in range(100)]
ROUTES = len(V4) + len(V6)
# originator: (IPv4 next hop, IPv6 next hop, BGP identifier)
ORIGINATORS = {1: ("10.97.0.20", "2001:db8:97::20", "192.0.2.20"),
               2: ("10.97.0.21", "2001:db8:97::21", "192.0.2.21")}
INCUMBENT_CLUSTER, CHANGED_CLUSTER = "192.0.2.1", "192.0.2.2"
MARK = "65000:9999"  # the negative control's added community
MARK_VALUE = 65000 << 16 | 9999


def require(condition, message):
    if not condition:
        raise ValueError(message)


def announcements():
    """(family, prefix, originator, attrs, expected winner) for every announcement.

    Contested prefixes share a base path and differ in one decision step:
    higher LOCAL_PREF, shorter AS_PATH, lower MED (same neighbor AS), or a
    full tie that falls to the lower BGP identifier.
    """
    for family, prefixes in (("ipv4", V4), ("ipv6", V6)):
        for i, prefix in enumerate(prefixes):
            contested = i % 4 == 0
            owners = (1, 2) if contested else ((2,) if i % 4 == 2 else (1,))
            case = (i // 4) % 4
            winner = (2, 1, 2, 1)[case] if contested else owners[0]
            for k in owners:
                attrs = {
                    "origin": ("igp", "egp", "incomplete")[i % 3],
                    "as_path": [65100] + [65200 + i % 7] * (i % 3),
                    "med": (i * 7) % 50,
                    "local_pref": 100 + (i % 5) * 10,
                    "communities": [f"65000:{i % 100}", f"65000:{1000 + k}"],
                    "large_communities": [f"65000:{i}:{k}"],
                }
                if contested:
                    attrs.update(origin="igp", as_path=[65100, 65200], med=10, local_pref=100)
                    if case == 0 and k == 2:
                        attrs["local_pref"] = 200
                    if case == 1 and k == 2:
                        attrs["as_path"] = [65100, 65200, 65201]
                    if case == 2 and k == 1:
                        attrs["med"] = 20
                yield family, prefix, k, attrs, winner


def routes(originator):
    """Shell commands that inject one originator's routes into its GoBGP."""
    originator = int(originator)
    lines = []
    for family, prefix, k, attrs, _ in announcements():
        if k != originator:
            continue
        next_hop = ORIGINATORS[k][0 if family == "ipv4" else 1]
        lines.append(" ".join([
            "gobgp global rib -a", family, "add", prefix,
            "origin", attrs["origin"],
            "aspath", shlex.quote(" ".join(map(str, attrs["as_path"]))),
            "nexthop", next_hop,
            "med", str(attrs["med"]),
            "local-pref", str(attrs["local_pref"]),
            "community", ",".join(attrs["communities"]),
            "large-community", ",".join(attrs["large_communities"]),
        ]))
    return "set -e\n" + "\n".join(lines) + "\n"


def winners():
    return {prefix: winner for _, prefix, _, _, winner in announcements()}


def observer(data, family, cluster):
    """GoBGP Adj-RIB-In from one reflector: every prefix, one reflected path."""
    expected = V4 if family == "ipv4" else V6
    require(isinstance(data, dict) and sorted(data) == sorted(expected),
            f"observer {family} inventory differs: {len(data) if isinstance(data, dict) else data!r}")
    for prefix, paths in data.items():
        require(len(paths) == 1, f"{prefix}: expected one path")
        attrs = {attr["type"]: attr for attr in paths[0]["attrs"]}
        require(9 in attrs and attrs.get(10, {}).get("value") == [cluster],
                f"{prefix}: reflection attributes differ")
    return {"family": family, "prefixes": len(data), "cluster_list": [cluster]}


def candidates(originator, *paths):
    """One originator's paths as a reflector receives them: every announcement,
    once, with its modeled AS_PATH, MED and LOCAL_PREF.

    Accepts the originator's GoBGP Adj-RIB-Out toward a reflector (a prefix-keyed
    object) or rustbgpd's `rbgp rib received` JSON (a route list). Run against
    both originators, it shows both candidates of every contested prefix are in
    the reflector's input when the snapshots are taken.
    """
    originator = int(originator)
    expected = {prefix: attrs for _, prefix, k, attrs, _ in announcements() if k == originator}
    seen = {}
    for path in paths:
        data = json.loads(Path(path).read_text())
        if isinstance(data, dict) and "routes" in data:
            data = data["routes"]
        if isinstance(data, dict):  # GoBGP: {prefix: [path, ...]}
            for prefix, rows in data.items():
                for row in rows:
                    attrs = {attr["type"]: attr for attr in row["attrs"]}
                    as_path = [asn for segment in attrs.get(2, {}).get("as_paths", []) for asn in segment["asns"]]
                    seen.setdefault(prefix, []).append(
                        (as_path, attrs.get(4, {}).get("metric"), attrs.get(5, {}).get("value")))
        else:  # rbgp: [{prefix, peer_address, as_path, med, local_pref_attr}, ...]
            for row in data:
                require(row["peer_address"] == ORIGINATORS[originator][0], f"{row['prefix']}: received from another peer")
                seen.setdefault(row["prefix"], []).append((row["as_path"], row["med"], row.get("local_pref_attr")))
    require(sorted(seen) == sorted(expected),
            f"originator {originator}: {len(set(expected) - set(seen))} missing, {len(set(seen) - set(expected))} unexpected")
    for prefix, rows in seen.items():
        attrs = expected[prefix]
        require(rows == [(attrs["as_path"], attrs["med"], attrs["local_pref"])],
                f"{prefix}: candidate differs from the announcement: {rows}")
    contested = sum(1 for _, prefix, k, _, _ in announcements() if k != originator and prefix in seen)
    return {"originator": originator, "routes": len(seen), "contested": contested}


def snapshot(path, peer, cluster):
    """A complete snapshot whose every route is the expected winner, reflected."""
    rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    require(rows[0]["record"] == "header" and rows[-1] == {"record": "trailer", "routes": ROUTES},
            f"snapshot is not {ROUTES} complete routes")
    expected = winners()
    seen = set()
    for route in rows[1:-1]:
        prefix = route["prefix"]
        require(route["peer"] == peer and route["peer_asn"] == 65001, f"{prefix}: observer identity differs")
        require(prefix in expected and prefix not in seen, f"{prefix}: unexpected or duplicate route")
        seen.add(prefix)
        v4, v6, identity = ORIGINATORS[expected[prefix]]
        require(route["next_hop"] == (v4 if ":" not in prefix else v6), f"{prefix}: next hop is not the winner's")
        reflection = [{"type_code": kind, "flags": 128, "value": ipaddress.IPv4Address(value).packed.hex()}
                      for kind, value in [(9, identity), (10, cluster)]]
        require(route["unknown_attrs"] == reflection, f"{prefix}: reflection attributes are not the winner's")
    require(len(seen) == ROUTES, "snapshot route inventory differs")
    return {"routes": len(seen), "cluster_list": [cluster]}


def report(data, kind):
    """Classify a diff: equal, cluster (CLUSTER_LIST only) or community (MARK only)."""
    require(data["schema"] == "rbgp-ribdiff/1", "unexpected comparison schema")
    totals = {key: sum(row[key] for row in data["summaries"])
              for key in ("matched", "incumbent_only", "rustbgpd_only", "attribute_changed", "multiplicity_changed")}
    if kind == "equal":
        require(data["verdict"] == "in_sync" and not data["entries"], "equal trial contains differences")
        require(totals["matched"] == ROUTES, f"expected {ROUTES} matched routes: {totals}")
        return {"verdict": data["verdict"], **totals}
    require(data["verdict"] == "divergent", "control did not diverge")
    require(totals == dict(totals, matched=0, attribute_changed=ROUTES) and sum(totals.values()) == ROUTES,
            f"expected every route attribute-changed: {totals}")
    require(len(data["entries"]) == ROUTES, "report does not list every changed route")
    for entry in data["entries"]:
        deltas = entry["attribute_deltas"]
        if kind == "cluster":
            require(len(deltas) == 1 and deltas[0]["attribute"] == "unknown", "delta is not reflection-only")
            incumbent, rustbgpd = deltas[0]["incumbent"], deltas[0]["rustbgpd"]
            require([a["type_code"] for a in incumbent] == [9, 10] == [a["type_code"] for a in rustbgpd],
                    "reflection attribute types differ")
            require(incumbent[0] == rustbgpd[0], "ORIGINATOR_ID changed")
            require(incumbent[1]["value"] == list(ipaddress.IPv4Address(INCUMBENT_CLUSTER).packed)
                    and rustbgpd[1]["value"] == list(ipaddress.IPv4Address(CHANGED_CLUSTER).packed)
                    and incumbent[1]["flags"] == rustbgpd[1]["flags"] == 128,
                    "CLUSTER_LIST change is not the configured one")
        else:
            require(len(deltas) == 1 and deltas[0]["attribute"] == "communities", "delta is not communities-only")
            incumbent, rustbgpd = deltas[0]["incumbent"], deltas[0]["rustbgpd"]
            require(MARK_VALUE not in incumbent and sorted(rustbgpd) == sorted(incumbent + [MARK_VALUE]),
                    "communities change is not exactly the added mark")
    return {"verdict": data["verdict"], **totals}


def initiation(path):
    """sysDescr and sysName from the first BMP Initiation of a raw sink JSONL."""
    raw = next(row["raw"] for row in RR.M81.load(path) if row["type"] == RR.M81.INIT)
    info, offset = {}, 6
    while offset + 4 <= len(raw):
        kind, length = RR.M81.u16(raw, offset), RR.M81.u16(raw, offset + 2)
        info[{1: "sys_descr", 2: "sys_name"}.get(kind, f"type_{kind}")] = raw[offset + 4:offset + 4 + length].decode(errors="replace")
        offset += 4 + length
    return info


def self_test():
    # Format-level controls for this checker only; no daemon qualification.
    model = list(announcements())
    require(len({prefix for _, prefix, *_ in model}) == ROUTES == 300, "route model size changed")
    owners = {}
    for _, prefix, k, _, _ in model:
        owners.setdefault(prefix, set()).add(k)
    contested = {prefix for prefix, ks in owners.items() if len(ks) == 2}
    require(len(contested) == 75 and {winners()[p] for p in contested} == {1, 2}, "contested prefixes lost a winner")
    script = routes(2)
    require(script.count("gobgp ") == sum(1 for m in model if m[2] == 2), "routes() lost an announcement")
    require("aspath '65100 65200' " in script and "nexthop 2001:db8:97::21" in script, "routes() malformed a command")

    paths = {p: [{"attrs": [{"type": 9, "value": "192.0.2.20"}, {"type": 10, "value": ["192.0.2.1"]}]}] for p in V6}
    observer(paths, "ipv6", "192.0.2.1")
    for broken in [dict(list(paths.items())[1:]), dict(paths, **{V6[0]: paths[V6[0]] * 2})]:
        try:
            observer(broken, "ipv6", "192.0.2.1")
        except ValueError:
            pass
        else:
            raise AssertionError("short or duplicate observer inventory passed")

    with tempfile.TemporaryDirectory(prefix="rr-vjunos-candidates-") as directory:
        gobgp, rbgp = Path(directory) / "adj-out.json", Path(directory) / "received.json"
        mine = [(prefix, attrs) for _, prefix, k, attrs, _ in model if k == 1]

        def gobgp_path(attrs):
            return [{"attrs": [{"type": 2, "as_paths": [{"asns": attrs["as_path"]}]},
                               {"type": 4, "metric": attrs["med"]}, {"type": 5, "value": attrs["local_pref"]}]}]
        adj_out = {prefix: gobgp_path(attrs) for prefix, attrs in mine}
        received = [{"prefix": prefix, "peer_address": "10.97.0.20", "as_path": attrs["as_path"],
                     "med": attrs["med"], "local_pref_attr": attrs["local_pref"]} for prefix, attrs in mine]
        gobgp.write_text(json.dumps(adj_out))
        rbgp.write_text(json.dumps(received))
        require(candidates(1, gobgp) == candidates(1, rbgp) == {"originator": 1, "routes": len(mine), "contested": 75},
                "candidate inventory miscounted")
        withdrawn = dict(adj_out)
        del withdrawn[V4[0]]  # contested; its loser withdrew under the old lab
        lower = dict(adj_out, **{V4[16]: gobgp_path(dict(mine[0][1], local_pref=200))})
        other_peer = [dict(received[0], peer_address="10.97.0.21")] + received[1:]
        for broken in [withdrawn, lower, dict(adj_out, **{V4[0]: adj_out[V4[0]] * 2}), other_peer]:
            target = rbgp if isinstance(broken, list) else gobgp
            target.write_text(json.dumps(broken))
            try:
                candidates(1, target)
            except ValueError:
                pass
            else:
                raise AssertionError("withdrawn, changed, duplicate or foreign candidate passed")

    def route(prefix, winner, cluster=INCUMBENT_CLUSTER):
        v4, v6, identity = ORIGINATORS[winner]
        return {"record": "route", "peer": "10.97.0.30", "peer_asn": 65001, "prefix": prefix,
                "next_hop": v6 if ":" in prefix else v4,
                "unknown_attrs": [{"type_code": 9, "flags": 128, "value": ipaddress.IPv4Address(identity).packed.hex()},
                                  {"type_code": 10, "flags": 128, "value": ipaddress.IPv4Address(cluster).packed.hex()}]}
    good = [{"record": "header"}] + [route(p, w) for p, w in winners().items()] + [{"record": "trailer", "routes": ROUTES}]
    with tempfile.TemporaryDirectory(prefix="rr-vjunos-checker-") as directory:
        temp = Path(directory) / "snapshot.ndjson"
        temp.write_text("".join(json.dumps(row) + "\n" for row in good))
        snapshot(temp, "10.97.0.30", INCUMBENT_CLUSTER)
        loser = json.loads(json.dumps(good))
        loser[1] = route(V4[0], 1)  # V4[0] is contested and won by originator 2
        next_hop = json.loads(json.dumps(good))
        next_hop[1]["next_hop"] = ORIGINATORS[1][0]
        for broken in [good[:-2] + [{"record": "trailer", "routes": ROUTES - 1}], loser, next_hop]:
            temp.write_text("".join(json.dumps(row) + "\n" for row in broken))
            try:
                snapshot(temp, "10.97.0.30", INCUMBENT_CLUSTER)
            except ValueError:
                pass
            else:
                raise AssertionError("short snapshot, losing path or wrong next hop passed")

    def summary(**counts):
        row = dict(matched=0, incumbent_only=0, rustbgpd_only=0, attribute_changed=0, multiplicity_changed=0)
        row.update(counts)
        return [row]
    report({"schema": "rbgp-ribdiff/1", "verdict": "in_sync", "entries": [], "summaries": summary(matched=ROUTES)}, "equal")

    def unknown(cluster):
        return [{"type_code": 9, "flags": 128, "value": [192, 0, 2, 20]},
                {"type_code": 10, "flags": 128, "value": list(ipaddress.IPv4Address(cluster).packed)}]
    cluster = {"schema": "rbgp-ribdiff/1", "verdict": "divergent", "summaries": summary(attribute_changed=ROUTES),
               "entries": [{"attribute_deltas": [{"attribute": "unknown", "incumbent": unknown(INCUMBENT_CLUSTER),
                                                  "rustbgpd": unknown(CHANGED_CLUSTER)}]}] * ROUTES}
    report(cluster, "cluster")
    community = {"schema": "rbgp-ribdiff/1", "verdict": "divergent", "summaries": summary(attribute_changed=ROUTES),
                 "entries": [{"attribute_deltas": [{"attribute": "communities", "incumbent": [1, 2],
                                                    "rustbgpd": [1, 2, MARK_VALUE]}]}] * ROUTES}
    report(community, "community")
    extra = json.loads(json.dumps(cluster))
    extra["entries"][0]["attribute_deltas"].append({"attribute": "med", "incumbent": 1, "rustbgpd": 2})
    partial = dict(cluster, summaries=summary(matched=1, attribute_changed=ROUTES - 1))
    wrong_mark = json.loads(json.dumps(community))
    wrong_mark["entries"][0]["attribute_deltas"][0]["rustbgpd"] = [1, 2, MARK_VALUE + 1]
    listed = dict(cluster, entries=cluster["entries"][1:])
    for broken, kind in [(extra, "cluster"), (partial, "cluster"), (listed, "cluster"), (wrong_mark, "community"),
                         (cluster, "community")]:
        try:
            report(broken, kind)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{kind} control passed an extra, partial or wrong delta")
    return {"checker_controls": "passed"}


if __name__ == "__main__":
    try:
        command, *args = sys.argv[1:]
        if command == "routes":
            sys.stdout.write(routes(*args))
            sys.exit(0)
        if command == "observer":
            result = observer(json.loads(Path(args[0]).read_text()), *args[1:])
        elif command == "candidates":
            result = candidates(*args)
        elif command == "snapshot":
            result = snapshot(*args)
        elif command == "report":
            result = report(json.loads(Path(args[0]).read_text()), args[1])
        elif command == "initiation":
            result = initiation(*args)
        elif command == "--self-test":
            result = self_test()
        else:
            raise ValueError("expected routes, observer, candidates, snapshot, report, initiation or --self-test")
        print(json.dumps(result, indent=2))
    except (ValueError, KeyError, IndexError, TypeError, OSError, StopIteration) as error:
        sys.exit(f"FAIL: {error}")
