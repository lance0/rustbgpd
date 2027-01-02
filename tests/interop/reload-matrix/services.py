"""Reload-matrix rows for dynamic neighbors, RPKI/BMP/MRT/gNMI, EVPN, FIB and BFD."""

import re
from pathlib import Path

from core import Case, until
GNMI = "network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp"
G_AS = GNMI + "/global/state/as"

def prepare(path):
    for name in ("mrt-a", "mrt-b"):
        (Path(path) / name).mkdir(parents=True, exist_ok=True)

def _dyn(prefix="10.10.0.0/24", **over):
    return {"prefix": prefix, "peer_group": "edge"} | over

def _dyn_probe(d, patch):
    want = sorted((r["prefix"], r["peer_group"], int(r.get("remote_asn", 0)),
                   r.get("description") or "") for r in patch.get("dynamic_neighbors", []))
    got = sorted((r.prefix, r.peer_group, r.remote_asn, r.description)
                 for r in d.rpc("ListDynamicNeighbors").ranges)
    assert got == want, (got, want)

def _dyn_api(d, patch):
    want = {r["prefix"]: r for r in patch.get("dynamic_neighbors", [])}
    have = {r.prefix: r for r in d.rpc("ListDynamicNeighbors").ranges}
    for prefix in have.keys() - want.keys():
        d.rpc("DeleteDynamicNeighbor", prefix=prefix)
    for prefix, r in want.items():
        cur, desc = have.get(prefix), r.get("description") or ""
        if cur is not None and (cur.peer_group, cur.remote_asn, cur.description) == (
                r["peer_group"], int(r.get("remote_asn", 0)), desc):
            continue
        if cur is not None:
            d.rpc("DeleteDynamicNeighbor", prefix=prefix)
        d.rpc("AddDynamicNeighbor", range={"prefix": prefix, "peer_group": r["peer_group"],
                                           "remote_asn": int(r.get("remote_asn", 0)),
                                           "description": desc})

def _gnmi_probe(d, patch):
    got = set(re.findall(r'gnmi_dialout_connected\{target="([^"]+)"\}',
                         d.rpc("GetMetrics").prometheus_text))
    want = {t["name"] for t in patch.get("gnmi_dialout", {}).get("targets", [])}
    assert got == want, (got, want)

def _networks_probe(d, patch):
    want = sorted((prefix, entry.get("med")) for entry in patch["networks"] for prefix in entry["prefixes"])
    def got():
        return sorted((f"{r.prefix}/{r.prefix_length}", r.med_attr if r.HasField("med_attr") else None)
                      for r in d.rpc("ListBestRoutes").routes if r.configured)
    until(lambda: got() == want)

def _mrt_probe(d, patch):
    mrt = patch.get("mrt", {})
    if not mrt:
        return
    path = Path(d.rpc("TriggerMrtDump").file_path)
    assert path.exists() and path.parent == Path(mrt["output_dir"]), path
    suffix = ".mrt.gz" if mrt.get("compress") else ".mrt"
    assert path.name.startswith(mrt.get("file_prefix", "rib") + ".") and path.name.endswith(suffix), path

def _evpn_probe(d, patch):
    s = d.rpc("GetEvpnRuntime")
    assert (s.evpn_instances_count, s.evpn_ip_vrfs_count, s.ethernet_segments_count) == (
        len(patch.get("evpn_instances", [])), len(patch.get("evpn_ip_vrfs", [])),
        len(patch.get("ethernet_segments", []))), s

def _evpn_api(d, patch):
    import tomli_w
    r = d.rpc("ApplyEvpnRuntime", candidate_toml=tomli_w.dumps(d.model(patch)))
    assert r.outcome == 3, r

def _fib_probe(d, patch):
    assert sorted((t.name, t.table_id, t.metric) for t in d.rpc("ListFibTables").tables) == sorted(
        (t["name"], t["table_id"], t["metric"]) for t in patch["fib_tables"])

def _fib_api(d, patch):
    if len(patch["fib_tables"]) == 2:
        d.rpc("SetFibTable", table=patch["fib_tables"][1])
    else:
        d.rpc("DeleteFibTable", name="core")

I100 = {"vni": 100, "rd": "192.0.2.1:100", "route_targets": ["65000:100"],
        "local_vtep_ip": "192.0.2.1"}
I200 = {**I100, "vni": 200, "rd": "192.0.2.1:200", "route_targets": ["65000:200"]}
VRF1 = {"name": "tenant", "vni": 5000, "rd": "192.0.2.1:5000",
        "route_targets": ["65000:5000"], "local_vtep_ip": "192.0.2.1",
        "router_mac": "02:00:00:00:00:01", "vrf_device": "vrf1",
        "l3vxlan_device": "l3vxlan1", "table_id": 5000}
VRF2 = {**VRF1, "name": "tenant2", "vni": 5001, "rd": "192.0.2.1:5001",
        "route_targets": ["65000:5001"], "vrf_device": "vrf2",
        "l3vxlan_device": "l3vxlan2", "table_id": 5001}
ES = {"esi": "00:00:00:00:00:00:00:00:00:01", "member_vnis": [100],
      "originator_ip": "192.0.2.1", "interface": "rmx0"}
ISO = {"enabled": True, "uplinks": ["uplink0"], "hold_after_sync_seconds": 10,
       "backstop_seconds": 180}
MGD = {"owner_token": "matrix", "bridges": [{"name": "rmxbr0", "vlan_filtering": False}]}

def cases():
    # [[dynamic_neighbors]] fields.
    yield Case("dynamic_neighbors.prefix", {"dynamic_neighbors": [_dyn()]},
               {"dynamic_neighbors": [_dyn("10.11.0.0/24")]},
               hup="live", tx="live", api=_dyn_api, probe=_dyn_probe)
    groups = {"peer_groups": {"edge": {}, "edge2": {}}}
    yield Case("dynamic_neighbors.peer_group", {"dynamic_neighbors": [_dyn()], **groups},
               {"dynamic_neighbors": [_dyn(peer_group="edge2")], **groups},
               hup="live", tx="reject", api=_dyn_api, probe=_dyn_probe)
    yield Case("dynamic_neighbors.remote_asn", {"dynamic_neighbors": [_dyn()]},
               {"dynamic_neighbors": [_dyn(remote_asn=65001)]}, hup="live", tx="reject",
               default={"dynamic_neighbors": [_dyn(remote_asn=0)]}, api=_dyn_api, probe=_dyn_probe)
    yield Case("dynamic_neighbors.description", {"dynamic_neighbors": [_dyn(description="west")]},
               {"dynamic_neighbors": [_dyn(description="east")]},
               hup="live", tx="live", api=_dyn_api, probe=_dyn_probe)
    bfd = {"bfd_profiles": [{"name": "fast"}]}
    yield Case("dynamic_neighbors.bfd", {"dynamic_neighbors": [_dyn()], **bfd},
               {"dynamic_neighbors": [_dyn(bfd={"profile": "fast"})], **bfd},
               hup="live", tx="reject", probe=_dyn_probe)
    ao = {"key": "old", "send_id": 1, "recv_id": 11, "algorithm": "hmac(sha256)"}
    ao2 = {"key": "next", "send_id": 2, "recv_id": 12, "algorithm": "hmac(sha256)", "deprecated": True}
    yield Case("neighbors.tcp_ao", {"peer": {"tcp_ao": ao}},
               {"peer": {"tcp_ao": [ao, ao2]}}, tx="reject")
    yield Case("dynamic_neighbors.tcp_ao", {"dynamic_neighbors": [_dyn(tcp_ao=ao)]},
               {"dynamic_neighbors": [_dyn(tcp_ao=[ao, ao2])]}, hup="live", tx="reject")
    # Monitoring and validation services.
    yield Case("rpki", {"rpki": {"cache_servers": [{"address": "192.0.2.10:3323"}]}},
               {"rpki": {"cache_servers": [{"address": "192.0.2.11:3323"}],
                         "local_revalidation": True}}, hup="restart", tx="reject")
    yield Case("bmp", {"bmp": {"collectors": [{"address": "127.0.0.5:11019"}]}},
               {"bmp": {"sys_name": "speaker",
                        "collectors": [{"address": "127.0.0.6:11019"}]}},
               hup="live", tx="live")
    # Own prefixes: one added, one changed, one removed. The policy and neighbor
    # edits beside them make the transaction a combined one.
    own = {"prefixes": ["198.51.100.0/24"]}
    policy = {"definitions": {"matrix-own": {"default_action": "permit"}}}
    yield Case("networks", {"networks": [own, {"prefixes": ["203.0.113.0/24"]}]},
               {"networks": [own | {"med": 50}, {"prefixes": ["2001:db8:1::/48"]}],
                "peer": {"description": "own"}, "policy": policy},
               default={"networks": [own, {"prefixes": ["192.0.2.0/24"]}]}, probe=_networks_probe)
    yield Case("mrt", {"mrt": {"output_dir": "@DIR@/mrt-a"}},
               {"mrt": {"output_dir": "@DIR@/mrt-b", "compress": True}},
               hup="restart", tx="reject", probe=_mrt_probe)
    # gNMI dial-out target reconciliation.
    target = {"name": "collector-a", "address": "192.0.2.10:57400", "paths": [G_AS]}
    yield Case("gnmi_dialout", {}, {"gnmi_dialout": {"targets": [target]}},
               hup="live", tx="reject", probe=_gnmi_probe)
    # EVPN runtime coordinator rows.
    yield Case("evpn_instances", {"evpn_instances": [I100]},
               {"evpn_instances": [I100, I200]},
               hup="live", tx="reject", api=_evpn_api, probe=_evpn_probe, transient=True)
    yield Case("evpn_instances.duplicate_ip_detection", {"evpn_instances": [I100]},
               {"evpn_instances": [{**I100, "duplicate_ip_detection": {"enabled": True}}]},
               hup="live", tx="reject", api=_evpn_api, transient=True,
               default={"evpn_instances": [{**I100, "duplicate_ip_detection": {
                   "enabled": False, "window_seconds": 180, "threshold": 5}}]},
               probe=_evpn_probe)
    yield Case("evpn_ip_vrfs", {"evpn_ip_vrfs": [VRF1]}, {"evpn_ip_vrfs": [VRF1, VRF2]},
               hup="live", tx="reject", api=_evpn_api, probe=_evpn_probe, transient=True)
    yield Case("ethernet_segments", {"evpn_instances": [I100]},
               {"evpn_instances": [I100], "ethernet_segments": [ES]},
               hup="live", tx="reject", api=_evpn_api, probe=_evpn_probe, transient=True)
    yield Case("evpn_core_isolation", {"evpn_instances": [I100], "ethernet_segments": [ES]},
               {"evpn_instances": [I100], "ethernet_segments": [ES],
                "evpn_core_isolation": ISO},
               hup="live", tx="reject", api=_evpn_api, probe=_evpn_probe, transient=True)
    yield Case("managed_netdevs", {}, {"managed_netdevs": MGD}, hup="restart", tx="reject")
    # General FIB tables: hot while the reconciler runs.
    edge = {"name": "edge", "table_id": 1000, "metric": 100}
    core = {"name": "core", "table_id": 1001, "metric": 200}
    yield Case("fib_tables", {"fib_tables": [edge]}, {"fib_tables": [edge, core]},
               hup="live", tx="live", api=_fib_api, probe=_fib_probe)
    # Adding an unused definition is live for both SIGHUP and transactions.
    yield Case("bfd_profiles", {}, {"bfd_profiles": [{"name": "fast"}]},
               default={"bfd_profiles": []})
