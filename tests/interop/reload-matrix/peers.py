"""Reload-matrix rows for static neighbors and peer groups."""

from core import Case


_UNSET = object()
_IBGP = {"global": {"cluster_id": "192.0.2.1"}, "peer": {"remote_asn": 65000}}
_MD5 = "matrix-md5-secret"
_FAMS = ["ipv4_unicast", "ipv6_unicast"]
_AP = {"receive": True, "send": True, "send_max": 2, "receive_max": 4}
_AP_OFF = {"receive": False, "send": False, "send_max": 0, "receive_max": 0}

# PeerGroupDefinition fields that SetPeerGroup can carry directly.
_PG_API = {
    "hold_time", "max_prefixes", "max_prefix_restart_seconds", "families",
    "graceful_restart", "gr_restart_time", "gr_peer_restart_time_max",
    "gr_stale_routes_time", "llgr_stale_time", "local_ipv6_nexthop",
    "route_reflector_client", "route_server_client", "remove_private_as",
    "orr_vantage", "send_hold_time", "per_client_best", "required_families",
    "min_hold_time", "discard_path_attributes", "add_path",
}

def _pg_def(group):
    out = {}
    for key, value in group.items():
        if value is None:
            continue
        if key == "add_path" and isinstance(value, dict):
            for src, dst in (("receive", "add_path_receive"), ("send", "add_path_send"),
                             ("send_max", "add_path_send_max"),
                             ("receive_max", "paths_limit_receive_max")):
                if src in value:
                    out[dst] = value[src]
        elif key in _PG_API:
            out[key] = value
    return out

def _group_api(d, patch):
    group = patch.get("peer_groups", {}).get("edge", {})
    d.rpc("SetPeerGroup", name="edge", definition=_pg_def(group))

def _peer_group_api(d, patch):
    address = d.model(patch)["neighbors"][0]["address"]
    group = patch.get("peer", {})["peer_group"]
    d.rpc("SetNeighborPeerGroup", address=address, peer_group=group)

def _address_api(d, patch):
    want = d.model(patch)["neighbors"][0]
    have = d.config["neighbors"][0]["address"]
    if have == want["address"]:
        return
    d.rpc("DeleteNeighbor", address=have)
    d.rpc("AddNeighbor", intent={
        "config": {"address": want["address"], "remote_asn": want["remote_asn"],
                   "peer_group": want.get("peer_group", "")},
        "override_mask": {"paths": []},
    })

def _probe(field, default):
    def probe(d, patch):
        state = d.state()
        owner = state.config if field in ("hold_time", "description", "peer_group") else state
        got = getattr(owner, "local_role" if field == "role" else field)
        assert got == d.settings(0).get(field, default), (field, got, default)
    return probe

def _n(field, value, *, pre=None, hup="live", tx="live", default=_UNSET,
       probe=None, api=None):
    pre = pre or {}
    before = {"peer": dict(pre)}
    after = {"peer": {**pre, field: value}}
    dflt = None if default is _UNSET else {"peer": {field: default}}
    return Case(f"neighbors.{field}", before, after, hup=hup, tx=tx,
                default=dflt, api=api, probe=probe)

def _g(field, value, *, pre=None, extra=None, hup="live", tx="live",
       default=_UNSET, probe=None, api=None):
    def patch(inner):
        return (extra or {}) | {"peer_groups": {"edge": inner}}
    before = patch(pre or {})
    after = patch((pre or {}) | {field: value})
    dflt = None if default is _UNSET else patch({field: default})
    if api is None and field in _PG_API:
        api = _group_api
    return Case(f"peer_groups.{field}", before, after, hup=hup, tx=tx,
                default=dflt, api=api, probe=probe)

def _both(field, value, hup, tx_n, tx_g, default, pre, probe, gapi):
    pre = pre or {}
    neighbor = _n(field, value, pre=pre, hup=hup, tx=tx_n, default=default,
                  probe=_probe(field, "" if default is _UNSET else default) if probe else None)
    if field == "admin_down":
        neighbor.transient = True
        neighbor.api = lambda d, p: d.rpc("DisableNeighbor" if p["peer"].get("admin_down") else "EnableNeighbor",
                                           address="127.0.0.2")
    yield neighbor
    yield _g(field, value, pre=pre, hup=hup, tx=tx_g, default=default,
             probe=neighbor.probe,
             api=None if gapi else False)


# (field, value, hup, tx-neighbor, tx-group, default, pre, probe, group-api)
SHARED = [
    ("admin_down", True, "down", "down", "down", False, None, False, False),
    ("admin_down_reason", "matrix maintenance", "live", "live", "live", _UNSET, None, False, False),
    ("hold_time", 30, "reset", "reset", "reset", 90, None, True, True),
    ("min_hold_time", 30, "reset", "reset", "reset", _UNSET, None, False, True),
    ("send_hold_time", 600, "reset", "reset", "reset", 480, None, False, True),
    ("slow_peer_threshold_pct", 25, "reset", "reset", "reset", 50, None, False, False),
    ("slow_peer_duration", 60, "reset", "reset", "reset", 30, None, False, False),
    ("slow_peer_isolation", True, "reset", "reset", "reset", False, None, False, False),
    ("fast_external_failover", False, "live", "reset", "reset", True, None, False, False),
    ("max_prefix_action", "warning", "live", "reset", "reset", "shutdown", None, True, False),
    ("max_prefix_warning_percent", 80, "live", "reset", "reset", _UNSET, None, False, False),
    ("max_prefix_restart_seconds", 30, "live", "reset", "reset", _UNSET, None, False, True),
    ("md5_password", _MD5, "reset", "reject", "reject", _UNSET, None, False, False),
    ("tcp_mss", 1200, "restart", "reject", "reject", _UNSET, None, False, False),
    ("ttl_security", True, "reset", "reject", "reject", False, None, False, False),
    ("ttl_security_hops", 2, "reset", "reject", "reject", 1, {"ttl_security": True}, False, False),
    ("families", _FAMS, "reset", "reset", "reset", ["ipv4_unicast"], None, False, True),
    ("required_families", ["ipv6_unicast"], "reset", "reset", "reset", [],
     {"families": _FAMS}, False, True),
    ("graceful_restart", False, "reset", "reset", "reset", True, None, False, True),
    ("gr_restart_time", 180, "reset", "reset", "reset", 120, None, False, True),
    ("gr_peer_restart_time_max", 120, "live", "live", "reset", 4095, None, False, True),
    ("gr_stale_routes_time", 600, "live", "live", "reset", 360, None, False, True),
    ("gr_eor_grace_time", 10, "live", "live", "reset", 0, None, False, False),
    ("llgr_stale_time", 600, "reset", "reset", "reset", 0, None, False, True),
    ("local_ipv6_nexthop", "2001:db8::1", "live", "live", "reset", _UNSET, None, False, True),
    ("role", "peer", "reset", "reset", "reset", _UNSET, None, True, False),
    ("strict_role", True, "reset", "reset", "reset", False, {"role": "peer"}, False, False),
    ("prefix_orf_receive", True, "reset", "reset", "reset", False, None, False, False),
    ("disable_ipv4_unicast", True, "reset", "reset", "reset", False,
     {"families": _FAMS}, False, False),
    ("add_path", _AP, "reset", "reset", "reset", _AP_OFF, None, False, True),
    ("route_server_client", True, "reset", "reset", "reset", False, None, False, True),
    ("send_non_transitive_extended_communities", True, "reset", "reset", "reset",
     False, None, False, False),
    ("per_client_best", True, "reset", "reset", "reset", False,
     {"route_server_client": True}, False, True),
    ("next_hop_ownership", "strict_peer", "reset", "reset", "reset", _UNSET,
     {"route_server_client": True}, False, False),
    ("interpret_rfc1997", False, "reset", "reset", "reset", True, None, False, False),
    ("accept_origin_validation_state", True, "reset", "reset", "reset", False, None, False, False),
    ("rs_control_communities", True, "reset", "reset", "reset", False, None, False, False),
    ("remove_private_as", "remove", "live", "live", "reset", _UNSET, None, False, True),
    ("retain_pre_policy", True, "live", "reset", "reset", False, None, False, False),
    ("discard_path_attributes", [4], "reset", "reset", "reset", [],
     {"route_server_client": True}, False, True),
    ("log_level", "debug", "live", "live", "reset", _UNSET, None, False, False),
]

PREFIX_FIELDS = (
    "max_prefixes", "max_prefixes_ipv4_unicast", "max_prefixes_ipv6_unicast",
    "max_prefixes_received_ipv4_unicast", "max_prefixes_received_ipv6_unicast",
    "max_prefixes_l3vpn_ipv4_unicast", "max_prefixes_l3vpn_ipv6_unicast",
    "max_prefixes_ipv4_labeled_unicast", "max_prefixes_ipv6_labeled_unicast",
    "max_prefixes_l2vpn_evpn", "max_prefixes_ipv4_flowspec",
    "max_prefixes_ipv6_flowspec", "max_prefixes_rtc", "max_prefixes_linkstate",
    "max_prefixes_linkstate_vpn", "max_prefixes_out_ipv4_unicast",
    "max_prefixes_out_ipv6_unicast",
)

def cases():
    # Neighbor identity and metadata.
    yield Case("neighbors.address", {"peer": {"address": "127.0.0.2"}},
               {"peer": {"address": "127.0.0.4"}}, hup="reset", tx="reset", api=_address_api)
    yield _n("remote_asn", 65002, pre={"remote_asn": 65001}, hup="reset", tx="reset")
    yield _n("local_address", "127.0.0.1", hup="live", tx="reset")
    yield _n("local_asn", 64999, hup="reset", tx="reset")
    yield _n("local_asn_mode", "keep-global", pre={"local_asn": 64999},
             default="replace", hup="reset", tx="reset")
    yield _n("allow_own_as", 1, default=0, hup="reset", tx="reset")
    yield _n("as_override", True, default=False, hup="reset", tx="reset")
    yield _n("remote_port", 1179, default=179, hup="reset", tx="reset")
    yield _n("passive", True, default=False, hup="reset", tx="reset")
    yield _n("connect_retry_time", 20, default=5, hup="reset", tx="reset")
    yield _n("description", "matrix description", default="",
             probe=_probe("description", "127.0.0.2"))
    yield Case(
        "neighbors.peer_group",
        {"peer_groups": {"other": {"hold_time": 60}}, "peer": {"peer_group": "edge"}},
        {"peer_groups": {"other": {"hold_time": 60}}, "peer": {"peer_group": "other"}},
        hup="reset", tx="reset", api=_peer_group_api,
        probe=_probe("peer_group", "edge"))

    # Shared neighbor and peer-group fields.
    for row in SHARED:
        yield from _both(*row)
    for field in PREFIX_FIELDS:
        yield from _both(field, 1000, "live", "reset", "reset", _UNSET, None, False, True)

    # Neighbor-only policy, ORR and route-reflector rows.
    yield Case(
        "neighbors.route_reflector_client",
        {**_IBGP, "peer": {"remote_asn": 65000}},
        {**_IBGP, "peer": {"remote_asn": 65000, "route_reflector_client": True}},
        hup="reset", tx="reset", default={"peer": {"route_reflector_client": False}},
        probe=_probe("route_reflector_client", False))
    yield Case("neighbors.orr_vantage",
        {**_IBGP, "peer": {"remote_asn": 65000, "route_reflector_client": True}},
        {**_IBGP, "peer": {"remote_asn": 65000, "route_reflector_client": True,
                          "orr_vantage": "192.0.2.10"}}, hup="reset", tx="reset")
    yield _n("route_flap_dampening", False, hup="live", tx="reset")
    yield Case("neighbors.bfd",
               {"bfd_profiles": [{"name": "matrix"}]},
               {"bfd_profiles": [{"name": "matrix"}], "peer": {"bfd": {"profile": "matrix"}}},
               hup="live", tx="reject")

    # Group-only ORR, route-reflector, park group, BFD and dampening rows.
    yield Case(
        "peer_groups.route_reflector_client",
        {**_IBGP, "peer_groups": {"edge": {}}},
        {**_IBGP, "peer_groups": {"edge": {"route_reflector_client": True}}},
        hup="reset", tx="reset",
        default={"peer_groups": {"edge": {"route_reflector_client": False}}},
        probe=_probe("route_reflector_client", False), api=_group_api)
    yield _g("orr_vantage", "192.0.2.10", pre={"route_reflector_client": True},
             extra=_IBGP, hup="reset", tx="reset")
    yield _g("local_address", "127.0.0.1", hup="live", tx="reset")
    yield _g("local_asn", 64999, hup="reset", tx="reset")
    yield _g("local_asn_mode", "keep-global", pre={"local_asn": 64999},
             default="replace", hup="reset", tx="reset")
    yield _g("allow_own_as", 1, default=0, hup="reset", tx="reset")
    yield _g("as_override", True, default=False, hup="reset", tx="reset")
    yield _g("remote_port", 1179, default=179, hup="reset", tx="reset")
    yield _g("passive", True, default=False, hup="reset", tx="reset")
    yield _g("connect_retry_time", 20, default=5, hup="reset", tx="reset")
    # Linux resolves both scope names to loopback. No link-local address or
    # NET_ADMIN needed: check replacement of the connecting task, not an OPEN.
    link = dict(address="fe80::1", interface="lo", remote_asn=65003, peer_group="link")
    base = dict(scoped=link, peer_groups=dict(link={}))
    yield Case("neighbors.interface", base, dict(base, scoped=dict(link, interface="lo:1")), "rekey", "rekey")
    yield Case("neighbors.link_local_next_hop", base, dict(base, scoped=dict(link, link_local_next_hop=True)),
               "scoped", "scoped", default=dict(scoped=dict(link_local_next_hop=False)))
    yield Case("peer_groups.link_local_next_hop", base, dict(base, peer_groups=dict(link=dict(link_local_next_hop=True))),
               "scoped", "scoped", default=dict(peer_groups=dict(link=dict(link_local_next_hop=False))))
    yield _g("bfd", {"profile": "matrix"}, extra={"bfd_profiles": [{"name": "matrix"}]},
             hup="live", tx="reject")
    yield _g("route_flap_dampening", True, pre={"route_server_client": True},
             hup="live", tx="reset", api=False)
