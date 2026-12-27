"""Reload-matrix rows for policy catalog, sets, datasets, chains and gates."""
from pathlib import Path
import tomllib
from core import Case, until, wire
POLICY_FIELDS = ("import_policy", "export_policy", "import_policy_chain", "export_policy_chain")
MATCH_ALL = {"prefix": "0.0.0.0/0", "le": 32}
ALLOW = [{"action": "permit", **MATCH_ALL}]
DENY = [{"action": "deny", **MATCH_ALL}]
COND_DEFS = {"matrix-advertise": {"default_action": "permit", "statements": ALLOW}}

def prepare(root):
    root = Path(root); root.mkdir(parents=True, exist_ok=True)
    def w(name, text):
        p = root / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)
    w("rpol-a.rpol", "policy matrix-rpol {\n term before { accept }\n}\n")
    w("rpol-b.rpol", "policy matrix-rpol {\n term after { accept }\n}\n")
    w("good.rpol", "policy matrix-good {\n term pass { accept }\n}\n"
      "test accepts { route { prefix 192.0.2.0/24 } expect matrix-good == accept }\n")
    w("main.rpol", 'import "helper.rpol"\n')
    for name, term in (("root-a", "before"), ("root-b", "after")):
        w(f"{name}/helper.rpol", f"policy matrix-rpol {{\n term {term} {{ accept }}\n}}\n")
    w("data-policy.rpol", "dataset asn-set matrix-data\npolicy matrix-data-policy {\n"
      " term allowed { if route.origin-as in matrix-data { accept } }\n term rest { reject }\n}\n")
    w("data-a.list", "# before\n65001\n65002\n"); w("data-b.list", "# after\n65001\n65002\n65003\n")

def _pol(p): return p.get("policy", {})
def _peer(p): return p.get("peer", {})
def _edge(p): return p.get("peer_groups", {}).get("edge", {})
def _eq(got, want): assert got == want, (got, want)
def _val(obj, path, default=None):
    for key in path:
        if not isinstance(obj, dict) or key not in obj: return default
        obj = obj[key]
    return obj
def _terms(d, direction):
    rows = d.rpc("GetPolicyStats", peer_address="127.0.0.2", direction=direction).chains
    return [t for r in rows if r.direction == direction for t in r.terms]
def _epol(d): return tomllib.loads(d.rpc("GetEffectiveConfig").toml).get("policy", {})
def _effp(path, default=None):
    return lambda d, p: _eq(_val(_epol(d), path, default), _val(_pol(p), path, default))

def _advertised(d, allowed):
    if not d.state(1).updates_received:
        d.sockets[1].sendall(wire.update("v4", [("203.0.113.0/24", 0)], [],
                                        dict(origin=0, path=[65002, 65003], nh="192.0.2.55")))
    until(lambda: d.rpc("ListBestRoutes").total_count == 1)
    until(lambda: d.rpc("ListAdvertisedRoutes", neighbor_address="127.0.0.2").total_count == int(allowed))

def _defs_probe(d, p):
    exp = _pol(p)["definitions"]["matrix-def"]; got = d.rpc("GetPolicy", name="matrix-def").definition
    assert got.default_action == exp.get("default_action", "permit") and len(_terms(d, "export")) == 1
    _advertised(d, exp["statements"] == ALLOW)
    _eq([(s.action, s.prefix, s.le) for s in got.statements],
        [(s["action"], s.get("prefix"), s.get("le")) for s in exp.get("statements", [])])
def _set_probe(d, p):
    exp = _pol(p)["neighbor_sets"]["matrix-set"]; got = d.rpc("GetNeighborSet", name="matrix-set").definition
    for field in ("addresses", "remote_asns", "peer_groups"): _eq(list(getattr(got, field)), exp.get(field, []))
    _advertised(d, "127.0.0.2" in exp["addresses"])
def _chainp(direction, is_global):
    def probe(d, p):
        key = f"{direction}_chain" if is_global else f"{direction}_policy_chain"
        exp = (_pol(p) if is_global else _peer(p)).get(key, [])
        resp = d.rpc("GetGlobalPolicyChains") if is_global else d.rpc("GetNeighborPolicyChains", address="127.0.0.2")
        got = list(getattr(resp, f"{direction}_policy_names"))
        assert got == exp and len(_terms(d, direction)) == len(exp), (got, exp)
    return probe
def _inlinep(direction):
    return lambda d, p: _eq(len(_terms(d, direction)), len(_peer(p).get(f"{direction}_policy", [])))
def _group_probe(d, p):
    exp = _edge(p); got = d.rpc("GetPeerGroup", name="edge").definition
    for field in POLICY_FIELDS:
        value, want = list(getattr(got, field)), exp.get(field, [])
        (_eq([x.action for x in value], [x["action"] for x in want]) if field.endswith("policy") else _eq(value, want))
    for dr in ("import", "export"):
        _eq(len(_terms(d, dr)), len(exp.get(f"{dr}_policy", exp.get(f"{dr}_policy_chain", []))))
def _condp(attach):
    def probe(d, p):
        exp = _pol(p)["conditional_advertisements"]["matrix-cond"]
        rows = {x.name: x for x in d.rpc("ListConditionalAdvertisements").definitions}
        want = True if attach == "definition" else bool(
            (_peer(p) if attach == "peer" else _edge(p)).get("conditional_advertisements"))
        if not want: assert "matrix-cond" not in rows, rows; return
        if attach == "definition":
            _advertised(d, exp["advertise_if"] == "absent")
        st = rows["matrix-cond"]
        assert st.advertise_if == exp["advertise_if"] and st.settle_time_seconds == exp.get("settle_time", 5)
        assert st.conditions[0].prefix == exp["condition_prefixes"][0]
        _eq([n.peer_address for n in st.attached_neighbors], ["127.0.0.2"])
    return probe
def _rpolp(want):
    def probe(d, p):
        resp = d.rpc("GetNeighborPolicyChains", address="127.0.0.2")
        _eq(list(resp.export_policy_names), ["matrix-rpol"])
        terms = [t.term for t in _terms(d, "export")]; assert want in terms, terms
    return probe
def _dataset_probe(d, p):
    exp = _pol(p)["datasets"]["matrix-data"]["path"]
    ds = {x.name: x for x in d.rpc("GetPolicyStats").datasets}["matrix-data"]
    assert ds.path == exp and ds.kind == "asn-set" and not ds.last_error
    _eq(ds.records, 2 if exp.endswith("data-a.list") else 3)
    _advertised(d, exp.endswith("data-b.list"))
def _damp_probe(d, p):
    keys = ("route_flap_dampening", "half_life"), ("route_flap_dampening", "mode")
    _eq(tuple(_val(_epol(d), k) for k in keys), tuple(_val(_pol(p), k) for k in keys))
def _api_def(d, p): d.rpc("SetPolicy", name="matrix-def", definition=_pol(p)["definitions"]["matrix-def"])
def _api_set(d, p): d.rpc("SetNeighborSet", name="matrix-set", definition=_pol(p)["neighbor_sets"]["matrix-set"])
def _api_global(dr):
    def api(d, p):
        n, cap = _pol(p).get(f"{dr}_chain", []), dr.capitalize()
        d.rpc(f"SetGlobal{cap}Chain", policy_names=n) if n else d.rpc(f"ClearGlobal{cap}Chain")
    return api
def _api_nchain(dr):
    def api(d, p):
        n, cap = _peer(p).get(f"{dr}_policy_chain", []), dr.capitalize()
        (d.rpc(f"SetNeighbor{cap}Chain", address="127.0.0.2", policy_names=n) if n
         else d.rpc(f"ClearNeighbor{cap}Chain", address="127.0.0.2"))
    return api
def _api_group(d, p):
    g = _edge(p); d.rpc("SetPeerGroup", name="edge", definition={f: g.get(f, []) for f in POLICY_FIELDS})

def cases():
    chain_peer = {"peer": {"export_policy_chain": ["matrix-def"]}}
    yield Case("policy.definitions",
        {"policy": {"definitions": {"matrix-def": {"default_action": "permit", "statements": ALLOW}}}, **chain_peer},
        {"policy": {"definitions": {"matrix-def": {"default_action": "permit", "statements": DENY}}}, **chain_peer},
        tx="live", api=_api_def, probe=_defs_probe)
    sets = {"matrix-neigh": {"default_action": "deny", "statements": [{"action": "permit", "match_neighbor_set": "matrix-set"}]}}
    def nspatch(addr): return {"policy": {"definitions": sets, "neighbor_sets": {"matrix-set": {"addresses": [addr]}}, "export_chain": ["matrix-neigh"]}}
    yield Case("policy.neighbor_sets", nspatch("127.0.0.2"), nspatch("127.0.0.3"), tx="live", api=_api_set, probe=_set_probe)
    cdefs = {n: {"default_action": "permit", "statements": ALLOW} for n in ("matrix-chain-a", "matrix-chain-b")}
    for dr in ("import", "export"):
        yield Case(f"policy.{dr}_chain", {"policy": {"definitions": cdefs}},
            {"policy": {"definitions": cdefs, f"{dr}_chain": ["matrix-chain-a"]}}, tx="live",
            default={"policy": {f"{dr}_chain": []}}, api=_api_global(dr), probe=_chainp(dr, True))
    cond = {"advertise_policy": "matrix-advertise", "advertise_if": "absent", "condition_prefixes": ["192.0.2.0/24"], "settle_time": 0}
    cdef = {"definitions": COND_DEFS, "conditional_advertisements": {"matrix-cond": cond}}
    cond_peer = {"peer": {"conditional_advertisements": ["matrix-cond"]}}
    yield Case("policy.conditional_advertisements",
        {"policy": cdef, **cond_peer},
        {"policy": {**cdef, "conditional_advertisements": {"matrix-cond": {**cond, "advertise_if": "present"}}}, **cond_peer},
        tx="live", probe=_condp("definition"))
    data = {"rpol_files": ["@DIR@/data-policy.rpol"]}; data_peer = {"peer": {"export_policy_chain": ["matrix-data-policy"]}}
    yield Case("policy.datasets",
        {"policy": {**data, "datasets": {"matrix-data": {"path": "@DIR@/data-a.list"}}}, **data_peer},
        {"policy": {**data, "datasets": {"matrix-data": {"path": "@DIR@/data-b.list"}}}, **data_peer},
        tx="reject", probe=_dataset_probe)
    rp_peer = {"peer": {"export_policy_chain": ["matrix-rpol"]}}
    yield Case("policy.rpol_files",
        {"policy": {"rpol_files": ["@DIR@/rpol-a.rpol"]}, **rp_peer},
        {"policy": {"rpol_files": ["@DIR@/rpol-b.rpol"]}, **rp_peer}, tx="reject",
        probe=lambda d, p: _rpolp("before" if "rpol-a" in _pol(p)["rpol_files"][0] else "after")(d, p))
    yield Case("policy.rpol_roots",
        {"policy": {"rpol_files": ["@DIR@/main.rpol"], "rpol_roots": ["@DIR@/root-a"]}, **rp_peer},
        {"policy": {"rpol_files": ["@DIR@/main.rpol"], "rpol_roots": ["@DIR@/root-b"]}, **rp_peer}, tx="reject",
        probe=lambda d, p: _rpolp("before" if "root-a" in _pol(p)["rpol_roots"][0] else "after")(d, p))
    good = {"rpol_files": ["@DIR@/good.rpol"]}; good_peer = {"peer": {"export_policy_chain": ["matrix-good"]}}
    yield Case("policy.rpol_max_graph_bytes",
        {"policy": {**good, "rpol_max_graph_bytes": 268435456}, **good_peer},
        {"policy": {**good, "rpol_max_graph_bytes": 1048576}, **good_peer}, tx="reject", probe=_effp(("rpol_max_graph_bytes",)))
    yield Case("policy.require_passing_tests",
        {"policy": {**good, "require_passing_tests": False}, **good_peer},
        {"policy": {**good, "require_passing_tests": True}, **good_peer}, tx="reject",
        probe=_effp(("require_passing_tests",), False))
    for f, dv, nv in (("enabled", False, True), ("cache_size", 4096, 8192)):
        yield Case(f"policy.explain.{f}", {}, {"policy": {"explain": {f: nv}}}, tx="live",
            default={"policy": {"explain": {f: dv}}}, probe=_effp(("explain", f), dv))
    for f, dv, nv in (("enabled", True, False), ("capacity", 1024, 2048)):
        yield Case(f"policy.reject_retention.{f}", {}, {"policy": {"reject_retention": {f: nv}}},
            tx="live", default={"policy": {"reject_retention": {f: dv}}}, probe=_effp(("reject_retention", f), dv))
    damp = {"half_life": 900, "reuse": 750, "suppress": 6000, "max_suppress_time": 3600, "mode": "observe", "apply_to_ebgp": False}
    yield Case("policy.route_flap_dampening", {}, {"policy": {"route_flap_dampening": damp}}, tx="live", probe=_damp_probe)
    for dr, stmt in (("import", ALLOW), ("export", DENY)):
        yield Case(f"neighbors.{dr}_policy", {}, {"peer": {f"{dr}_policy": stmt}}, tx="reject",
            default={"peer": {f"{dr}_policy": []}}, probe=_inlinep(dr))
    ndefs = {n: {"default_action": "permit", "statements": ALLOW} for n in ("matrix-in", "matrix-out")}
    for dr, name in (("import", "matrix-in"), ("export", "matrix-out")):
        yield Case(f"neighbors.{dr}_policy_chain", {"policy": {"definitions": ndefs}},
            {"policy": {"definitions": ndefs}, "peer": {f"{dr}_policy_chain": [name]}}, tx="reject",
            default={"peer": {f"{dr}_policy_chain": []}}, api=_api_nchain(dr), probe=_chainp(dr, False))
    yield Case("neighbors.conditional_advertisements", {"policy": cdef},
        {"policy": cdef, **cond_peer}, tx="reset", default={"peer": {"conditional_advertisements": []}}, probe=_condp("peer"))
    for dr, stmt in (("import", ALLOW), ("export", DENY)):
        yield Case(f"peer_groups.{dr}_policy", {},
            {"peer_groups": {"edge": {f"{dr}_policy": stmt}}}, tx="live",
            default={"peer_groups": {"edge": {f"{dr}_policy": []}}}, api=_api_group, probe=_group_probe)
    for dr, name in (("import", "matrix-in"), ("export", "matrix-out")):
        yield Case(f"peer_groups.{dr}_policy_chain", {"policy": {"definitions": ndefs}},
            {"policy": {"definitions": ndefs}, "peer_groups": {"edge": {f"{dr}_policy_chain": [name]}}},
            tx="live", default={"peer_groups": {"edge": {f"{dr}_policy_chain": []}}},
            api=_api_group, probe=_group_probe)
    yield Case("peer_groups.conditional_advertisements", {"policy": cdef},
        {"policy": cdef, "peer_groups": {"edge": {"conditional_advertisements": ["matrix-cond"]}}}, tx="reset",
        default={"peer_groups": {"edge": {"conditional_advertisements": []}}}, probe=_condp("peer_group"))
