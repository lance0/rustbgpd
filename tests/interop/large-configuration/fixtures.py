"""Large route-server and route-reflector configuration fixtures."""

import json
import subprocess
import tomllib
from pathlib import Path
import yaml

FIXTURE = Path(__file__).resolve().parents[3] / "tools/rs-config-render/tests/fixtures/context-small.yml"
BIG = {2: (0, 50000), 17: (1, 40000), 41: (0, 30000), 63: (1, 20000), 88: (0, 10000)}


def _addr4(i):
    v = i + 2
    return f"127.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}"


def _asn(i):
    return 1000 + i if i < 50 or i % 5 == 0 else 300000 + i


def _prefixes(sess, count, start):
    rows = []
    for g in range(start, start + count):
        if sess == 0:
            row = {"prefix": f"{1 + g // 65536}.{(g >> 8) & 255}.{g & 255}.0", "length": 24}
        else:
            a, t = 0xDB8 + g // 65536, g & 0xFFFF
            row = {"prefix": f"2001:{a:x}::" if not t else f"2001:{a:x}:{t:x}::", "length": 48}
        if (g - start) % 8 == 7:
            row["le"] = 26 if sess == 0 else 64
        rows.append(row)
    return rows, start + count


def _counts(i, sess, n):
    if i in BIG and BIG[i][0] == sess:
        return BIG[i][1] if n >= 100 else max(100, BIG[i][1] // 20)
    h = (i * 2654435761 + sess * 40503 + 12345) & 0x7FFFFFFF
    h %= 100
    if h < 80:
        return 4 + h % 22
    if h < 95:
        return 26 + h
    if h < 99:
        return 121 + h
    return 401 + h


def _policy(community, local_pref=None, add=None):
    st = {"match_community": [community], "action": "permit"}
    if local_pref is not None:
        st["set_local_pref"] = local_pref
    if add is not None:
        st["set_community_add"] = [add]
    return {"default_action": "permit", "statements": [st]}


def _common(result, root, port):
    g = result["global"]
    g.update(
        listen_addresses=["127.0.0.1", "::1"], listen_port=int(port), runtime_state_dir=str(root / "state")
    )
    tel = g.setdefault("telemetry", {})
    tel.setdefault("log_format", "json")
    tel["grpc_uds"] = {"path": str(root / "grpc.sock"), "principal": "operator"}
    result["security"] = {"grpc": {"enforcement": "tier", "roles": {"operator": "operator"}}}
    return result


def _render_rs(root, binaries, n, port):
    doc = yaml.safe_load(FIXTURE.read_text())
    cfg = doc["cfg"]
    cfg["filtering"]["rpki_bgp_origin_validation"] = {"enabled": False, "reject_invalid": False}
    places = (
        "location_ams",
        "location_fra",
        "location_lon",
        "location_nyc",
        "location_sin",
        "location_tyo",
    )
    cfg["custom_communities"] = {
        name: {"std": f"65530:{100 + k}", "lrg": f"65500:65530:{100 + k}", "ext": None}
        for k, name in enumerate(places)
    }
    doc["asns"], clients, bundles, counters = {}, [], {}, [0, 0]
    for sess in (0, 1):
        for i in range(n):
            asn, tag = _asn(i), "v4" if sess == 0 else "v6"
            if sess == 0:
                doc["asns"][f"AS{asn}"] = {"as_sets": [f"AS-MEMBER-{asn}", f"AS-IXP-{i % 20:02d}"]}
            count = _counts(i, sess, n)
            prefixes, counters[sess] = _prefixes(sess, count, counters[sess])
            bid = f"AS{asn}_{tag}_bundle"
            origins = [asn] + ([1_000_000 + 3 * i + sess] if i % 5 == 1 else [])
            bundles[bid] = {"asns": origins, "prefixes": prefixes}
            c = sess * n + i
            action = (
                "block"
                if c % 17 == 0
                else "warning"
                if c % 19 == 0
                else "restart"
                if c % 23 == 0
                else "shutdown"
            )
            limit = count + 500 + i * 13 + sess * 7
            client = {
                "id": f"AS{asn}_{tag}",
                "asn": asn,
                "ip": _addr4(i) if sess == 0 else f"2001:db8:{i + 1:x}::1",
                "description": f"member-{i:04d}-{tag}",
                "cfg": {
                    "rfc8950": False,
                    "blackhole_filtering": {"announce_to_client": True},
                    "filtering": {
                        "irrdb": {"as_set_bundle_ids": [bid]},
                        "max_prefix": {
                            "limit_ipv4": limit if sess == 0 else 0,
                            "limit_ipv6": limit if sess == 1 else 0,
                            "action": action,
                            "count_rejected_routes": False,
                        },
                    },
                },
            }
            if i >= 50 and i % 7 == 0:
                client["password"] = f"rs-{i}-{tag}-secret"
            clients.append(client)
    doc["clients"], doc["irrdb_info"] = clients, bundles
    # JSON is a YAML subset. Avoid building a second tree of YAML nodes for
    # hundreds of thousands of prefix objects.
    context = root / f"context-rs-{n}.yml"
    context.write_text(json.dumps(doc))
    assets = root / f"assets-rs-{n}"
    subprocess.run(
        [binaries / "rs-config-render", "--context", context, "--out-dir", assets],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    result = tomllib.loads((assets / "config.toml").read_text())
    policy = result.get("policy", {})
    policy["rpol_files"] = [f"{assets.name}/{p}" for p in policy.get("rpol_files", [])]
    for ds in policy.get("datasets", {}).values():
        ds["path"] = f"{assets.name}/{ds['path']}"
    result.pop("rpki", None)
    return _common(result, root, port)


def _render_rr(root, n, port):
    groups = 50 if n >= 100 else max(1, min(50, n))
    defs, peer_groups, neighbors = {}, {}, []
    for gi in range(groups):
        name = f"rr-g{gi:02d}"
        defs[f"{name}-import"] = _policy(f"64512:{1000 + gi}", local_pref=100 + gi)
        defs[f"{name}-export"] = _policy(f"LC:64512:1:{gi}", add=f"LC:64512:100:{gi}")
        peer_groups[name] = {
            "hold_time": 90,
            "families": ["ipv4_unicast", "ipv6_unicast"],
            "route_reflector_client": True,
            "graceful_restart": True,
            "gr_stale_routes_time": 120,
            "llgr_stale_time": 300,
            "import_policy_chain": [f"{name}-import"],
            "export_policy_chain": [f"{name}-export"],
        }
    for i in range(n):
        name = f"rr-g{i % groups:02d}"
        ci, ce = f"rr-c{i:05d}-import", f"rr-c{i:05d}-export"
        defs[ci] = _policy(f"64512:{2000 + i}", local_pref=200 + i % 100)
        defs[ce] = _policy(f"LC:64512:2:{i}", add=f"LC:64512:200:{i}")
        nb = {
            "address": _addr4(i),
            "remote_asn": 64512,
            "description": f"rr-client-{i:04d}",
            "peer_group": name,
            "import_policy_chain": [f"{name}-import", ci],
            "export_policy_chain": [f"{name}-export", ce],
            "max_prefixes_ipv4_unicast": 40000 + i * 17,
            "max_prefixes_ipv6_unicast": 20000 + i * 11,
        }
        if i >= 50 and i % 7 == 0:
            nb["md5_password"] = f"rr-{i}-secret"
        neighbors.append(nb)
    result = {
        "global": {
            "asn": 64512,
            "router_id": "192.0.2.1",
            "cluster_id": "192.0.2.1",
            "ebgp_requires_policy": True,
        },
        "policy": {"definitions": defs},
        "peer_groups": peer_groups,
        "neighbors": neighbors,
    }
    return _common(result, root, port)


def render(root: Path, binaries: Path, role: str, n: int, port: int) -> dict:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if role == "rs":
        return _render_rs(root, Path(binaries), n, port)
    if role == "rr":
        return _render_rr(root, n, port)
    raise ValueError(f"unknown role {role!r}")
