"""Read-only RPC cases for the commands-at-size benchmark (inventory method names)."""
from base64 import b64encode
from hashlib import sha256
from peers import address

A4, VP4, LAB4, RTC4, BLS, FS4 = (
    "ADDRESS_FAMILY_IPV4_UNICAST", "ADDRESS_FAMILY_L3VPN_IPV4_UNICAST",
    "ADDRESS_FAMILY_IPV4_LABELED_UNICAST", "ADDRESS_FAMILY_IPV4_RT_CONSTRAIN",
    "ADDRESS_FAMILY_BGP_LS", "ADDRESS_FAMILY_IPV4_FLOWSPEC",
)
BEST, RECV, ADV = ("FAMILY_ROUTE_VIEW_" + s for s in ("BEST", "RECEIVED", "ADVERTISED"))
P1, P2, P3, P4, P5 = map(address, range(1, 6))
PFX, PLEN, RD = "10.0.0.0", 32, "65000:1"
COMM = (64512 << 16) | 42
RPOL = "policy candidate { term t { accept } }"
FS = [{"type": 1, "prefix": "192.0.2.0/24"}]
ROWS = []

def add(method, variant, **request):
    ROWS.append((method, variant, request))

def _gnmi(*tail):
    base = [{"name": "network-instances"}, {"name": "network-instance", "key": {"name": "DEFAULT"}},
            {"name": "protocols"}, {"name": "protocol", "key": {"identifier": "BGP", "name": "BGP"}}, {"name": "bgp"}]
    return {"elem": base + list(tail)}

GN_GLOBAL = _gnmi({"name": "global"}, {"name": "state"})
GN_ALL = _gnmi({"name": "neighbors"})
GN_ONE = _gnmi({"name": "neighbors"}, {"name": "neighbor", "key": {"neighbor-address": P1}}, {"name": "state"})
GN_CHANGE = _gnmi({"name": "neighbors"}, {"name": "neighbor", "key": {"neighbor-address": "*"}}, {"name": "state"}, {"name": "session-state"})

def route_list(method, neighbor=None):
    base = {} if neighbor is None else {"neighbor_address": neighbor}
    add(method, "all", **base, page_size=1000)
    add(method, "one_prefix", **base, prefix_filter=PFX, prefix_filter_length=PLEN, page_size=1000)
    add(method, "one_community", **base, community_filter=[COMM], page_size=1000)
    add(method, "paged", **base, page_size=100)
    add(method, "live_paged", **base, page_size=100, live_paging=True)

# Read-only calls outside read/sensitive_read, and the read-only ApplyEvpnRuntime mode.
add("PreviewConfigRollback", "index1", index=1)
for m in ("GetGlobal", "GetConfigTransactionStatus", "GetLastSighupReload", "GetEffectiveConfig",
          "ListConfigHistory", "ListPolicies", "ListNeighborSets", "GetGlobalPolicyChains",
          "GetValidationPolicyPosture", "ListConditionalAdvertisements", "ListBlackholeDiscards",
          "ListFibTables", "ListOrrStatus", "ListCaches", "CheckLiveness", "GetHealth", "GetMetrics",
          "GetEvpnRuntime", "ListEvpnInstances", "ListEvpnNexthops", "ListEthernetSegments",
          "ListIpVrfs", "ListManagedNetdevs", "ListDuplicateMacQuarantines", "ListInjectionLeases"):
    add(m, "all")
for n in ("p0", "p1"): add("GetPolicy", "policy_" + n, name=n)
for m, name in (("GetPeerGroup", "g"), ("GetNeighborSet", "n"), ("GetIpVrf", "tenant-blue")):
    add(m, "one", name=name)
for m in ("ListNeighbors", "ListDynamicNeighbors", "ListPeerGroups"):
    add(m, "all"); add(m, "paged", page_size=100)
add("GetNeighborState", "neighbor1", address=P1); add("GetNeighborState", "neighbor3", address=P3)
add("GetNeighborPolicyChains", "n4", address=P4)
add("ExplainImportPolicy", "n1_prefix", peer_address=P1, afi_safi=A4, prefix=PFX, prefix_length=PLEN)
for m in ("ListRejectedRoutes", "ListPrePolicyRoutes"):
    add(m, "all", peer_address=P1); add(m, "paged", peer_address=P1, page_size=100)
add("GetPolicyStats", "all", direction="both")
add("GetPolicyStats", "n4", peer_address=P4, direction="both")
add("TestPolicy", "bounded", rpol_source=RPOL, policy="candidate", direction="export", peer=P2, afi_safi=A4, limit=1000, show_changes=10, show_rejected=10)
add("TestPolicy", "all", rpol_source=RPOL, policy="candidate", direction="export", peer=P2, afi_safi=A4, limit=0)
add("ComparePolicy", "bounded", rpol_source=RPOL, policies=["candidate"], peer=P4, direction="export", afi_safi=A4, limit=1000, max_samples=10)
add("ComparePolicy", "all", rpol_source=RPOL, policies=["candidate"], peer=P4, direction="export", afi_safi=A4, limit=0)
route_list("ListReceivedRoutes", P1)
add("ListReceivedRoutes", "all_peers", page_size=1000)
route_list("ListBestRoutes")
route_list("ListAdvertisedRoutes", P2)
add("ExplainAdvertisedRoute", "unicast_n2", peer_address=P2, prefix=PFX, prefix_length=PLEN)
add("ExplainAdvertisedRoute", "vpn_n5", peer_address=P5, prefix=PFX, prefix_length=PLEN, rd=RD)
add("ExplainBestPath", "global", prefix=PFX, prefix_length=PLEN)
add("ExplainBestPath", "peer_n1", prefix=PFX, prefix_length=PLEN, peer_address=P1)
add("LookupBestPath", "prefix", prefix=PFX, prefix_length=PLEN)
add("ListFibRoutes", "all", page_size=0); add("ListFibRoutes", "paged", page_size=100)
add("ListRouteEvents", "all", limit=4096)
add("ListRouteEvents", "neighbor", neighbor_address=P1, limit=4096)
add("ListRouteEvents", "prefix", prefix=PFX, prefix_length=PLEN, limit=1000)
add("ListRouteEvents", "family", afi_safi=A4, limit=1000)
add("ListFlowSpecRoutes", "default", page_size=0); add("ListFlowSpecRoutes", "paged", page_size=100)
add("ListFlowSpecRoutes", "received_n1", received_peer_address=P1, afi_safi=FS4, page_size=100)
add("ListFlowSpecRoutes", "advertised_n5", advertised_peer_address=P5, afi_safi=FS4, page_size=100)
for m, p in (("ListReceivedEvpnRoutes", P1), ("ListAdvertisedEvpnRoutes", P5)):
    add(m, "neighbor", neighbor_address=p, page_size=1000)
    add(m, "paged", neighbor_address=p, rd_filter=RD, page_size=100)
add("ExplainEvpnRoute", "mac_n1", key={"rd": RD, "mac_ip": {"ethernet_tag": 0, "mac": "02:00:00:00:00:01"}}, received_from=P1)
add("ExplainEvpnRoute", "prefix_n5", key={"rd": RD, "ip_prefix": {"ethernet_tag": 0, "prefix": f"{PFX}/{PLEN}"}}, advertised_to=P5)
add("ListVpnRibRoutes", "all", view=BEST, page_size=1000)
add("ListVpnRibRoutes", "received_n1", view=RECV, neighbor_address=P1, page_size=1000)
add("ListVpnRibRoutes", "advertised_n5", view=ADV, neighbor_address=P5, page_size=1000)
add("ListVpnRibRoutes", "prefix", view=BEST, afi_safi=VP4, prefix_filter=PFX, prefix_filter_length=PLEN, rd_filter=RD, page_size=100)
add("ListVpnRibRoutes", "paged", view=BEST, page_size=100)
for m, afi in (("ListLabeledRibRoutes", LAB4), ("ListRtcRibRoutes", RTC4), ("ListBgpLsRibRoutes", BLS)):
    add(m, "all", view=BEST, afi_safi=afi, page_size=1000)
    add(m, "received_n1", view=RECV, neighbor_address=P1, page_size=1000)
    add(m, "advertised_n5", view=ADV, neighbor_address=P5, page_size=1000)
    add(m, "paged", view=BEST, afi_safi=afi, page_size=100)
add("ListRtcRibRoutes", "rt", view=BEST, afi_safi=RTC4, route_target_filter=RD, page_size=100)
add("ListBestEvpnRoutes", "all", page_size=1000); add("ListBestEvpnRoutes", "rd", rd_filter=RD, page_size=1000)
add("ListBestEvpnRoutes", "mac", route_type_filter=2, mac_filter="02:00:00:00:00:01", page_size=100); add("ListBestEvpnRoutes", "paged", page_size=100)
add("ListOrrTopologyNodes", "paged", page_size=100); add("ListOrrTopologyLinks", "paged", page_size=100)
add("GetBfdSessions", "all"); add("GetBfdSessions", "n1", peer_address=P1)
add("ValidateRouteOrigin", "prefix", prefix=PFX, prefix_length=PLEN, origin_asn=65001)
add("ListVrps", "all", page_size=100); add("ListVrps", "paged", page_size=10)
add("ListVrps", "prefix", prefix=PFX, prefix_length=PLEN, page_size=100)
add("ListVrps", "below", prefix=PFX, prefix_length=PLEN, below=True, page_size=100, origin_asn=65001)
add("LookupAspa", "asn", customer_asn=65001)
add("VerifyAsPath", "sequence", segments=[{"kind": "ASPA_SEGMENT_KIND_SEQUENCE", "asns": [65001]}], neighbor_asn=65001, local_role="ASPA_LOCAL_ROLE_NONE")
add("WatchEvents", "all")
add("WatchEvents", "one_neighbor", categories=["EVENT_CATEGORY_ROUTE"], neighbor_address=P3, afi_safi=A4, prefix="198.51.100.9", prefix_length=PLEN)
add("WatchEvents", "all_categories", categories=["EVENT_CATEGORY_ROUTE", "EVENT_CATEGORY_SESSION", "EVENT_CATEGORY_POLICY", "EVENT_CATEGORY_EVPN", "EVENT_CATEGORY_BFD"])
add("ListEvpnEvents", "all", limit=256); add("ListEvpnEvents", "neighbor", neighbor_address=P1, limit=256)
add("ListEvpnEvents", "paged", limit=64)
add("ListSessionEvents", "all", limit=4096); add("ListSessionEvents", "neighbor", neighbor_address=P1, limit=1000)
add("ListPolicyEvents", "all", limit=4096)
add("ListPathExportDispositions", "local_route", prefix=PFX, prefix_length=PLEN, path_id=0, page_size=100, include_configured=True)
add("BatchListPathExportDispositions", "local_route", keys=[{"prefix": PFX, "prefix_length": PLEN, "path_id": 0}], page_size=100, include_configured=True)
add("ListFlowSpecExportDispositions", "global_rule", afi_safi=FS4, components=FS, page_size=100, include_configured=True)
add("BatchListFlowSpecExportDispositions", "global_rule", keys=[{"afi_safi": FS4, "components": FS}], page_size=100, include_configured=True)
add("ListInjectionLeases", "owner", owner="bench")
add("ListLeasedKeys", "owner", owner="bench", page_size=100)
add("Capabilities", "all")
for v, p in (("global", GN_GLOBAL), ("neighbor", GN_ONE), ("all_neighbors", GN_ALL)):
    add("Get", v, path=[p], type="STATE", encoding="JSON_IETF")
add("Subscribe", "once", subscribe={"subscription": [{"path": GN_ALL, "mode": "TARGET_DEFINED"}], "mode": "ONCE", "encoding": "JSON_IETF"})
add("Subscribe", "sample", subscribe={"subscription": [{"path": GN_ALL, "mode": "SAMPLE", "sample_interval": 1000000000}], "mode": "STREAM", "encoding": "JSON_IETF"})
add("Subscribe", "on_change", subscribe={"subscription": [{"path": GN_CHANGE, "mode": "ON_CHANGE"}], "mode": "STREAM", "encoding": "JSON_IETF"})

def requests(toml):
    yield 'ApplyEvpnRuntime', 'validate_only', dict(candidate_toml=toml, validate_only=True)
    for method in ('DiffRuntimeConfig', 'PlanConfigTransaction'):
        yield method, 'candidate', dict(candidate_toml=toml)
    raw = toml.encode()
    yield 'StreamPlanConfigTransaction', 'candidate', [
        dict(metadata=dict(version=1)), dict(candidate_chunk=b64encode(raw).decode()),
        dict(end=dict(candidate_length=len(raw), candidate_sha256=b64encode(sha256(raw).digest()).decode()))]
    yield from ROWS
