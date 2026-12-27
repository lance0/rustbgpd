"""Serialize exchange cases as resolved member data for the two render modes."""

from collections import Counter
from ipaddress import ip_network

from cases import RS as RS_ASN, host, server

BLACKHOLE_MARKER = {"std": "60001:666", "lrg": "60001:666:0", "ext": "RT:60001:666"}

CONTROLS = {
    "do_not_announce_to_peer": ("0:peer_as", f"{RS_ASN}:0:peer_as"),
    "announce_to_peer": (f"{RS_ASN}:peer_as", f"{RS_ASN}:1:peer_as"),
    "do_not_announce_to_any": (f"0:{RS_ASN}", f"{RS_ASN}:0:0"),
    "prepend_once_to_peer": (None, f"{RS_ASN}:101:peer_as"),
    "prepend_twice_to_peer": (None, f"{RS_ASN}:102:peer_as"),
    "prepend_thrice_to_peer": (None, f"{RS_ASN}:103:peer_as"),
    "prepend_once_to_any": (None, f"{RS_ASN}:101:0"),
    "prepend_twice_to_any": (None, f"{RS_ASN}:102:0"),
    "prepend_thrice_to_any": (None, f"{RS_ASN}:103:0"),
}


def _sorted_prefixes(prefixes):
    return sorted(prefixes, key=lambda p: (ip_network(p).network_address, ip_network(p).prefixlen))


def _entry(cidr, longer):
    net = ip_network(cidr)
    size = net.prefixlen
    return {"prefix": str(net.network_address), "length": size, "exact": not longer,
            "ge": size, "le": net.max_prefixlen if longer else size}


def _ar_context(case):
    clients, bundles, asns, seen = [], {}, {}, Counter()
    for member in case.members:
        seen[member.asn] += 1
        name = f"AS{member.asn}_{seen[member.asn]}"
        bundles[name] = {
            "asns": sorted(member.origins),
            "prefixes": [_entry(p, case.longer) for p in _sorted_prefixes(member.prefixes)],
        }
        asns.setdefault(f"AS{member.asn}", {"as_sets": []})
        clients.append(
            {
                "id": name,
                "asn": member.asn,
                "ip": member.ip,
                "description": f"member-{host(member.ip)}",
                "cfg": {
                    "rfc8950": False,
                    "blackhole_filtering": {"announce_to_client": member.blackholes},
                    "filtering": {
                        "irrdb": {
                            "as_set_bundle_ids": [name],
                            "enforce_origin_in_as_set": True,
                            "enforce_prefix_in_as_set": not member.open,
                        },
                        "max_prefix": {
                            "limit_ipv4": member.limit if case.v == 4 else 0,
                            "limit_ipv6": member.limit if case.v == 6 else 0,
                            "action": "block" if case.block else "shutdown",
                            "count_rejected_routes": case.received,
                        },
                    },
                },
            }
        )
    communities = {
        name: {"std": std, "lrg": lrg, "ext": None}
        for name, (std, lrg) in CONTROLS.items()
    }
    communities["blackholing"] = dict(BLACKHOLE_MARKER)
    cfg = {
        "rs_as": RS_ASN,
        "router_id": server(4),
        "prepend_rs_as": False,
        "path_hiding": True,
        "passive": True,
        "gtsm": False,
        "multihop": None,
        "add_path": False,
        "rfc8950": False,
        "graceful_shutdown": {"enabled": False, "local_pref": 0},
        "blackhole_filtering": {
            "policy_ipv4": "propagate-unchanged" if case.v == 4 else None,
            "policy_ipv6": "propagate-unchanged" if case.v == 6 else None,
            "announce_to_client": True,
            "add_noexport": False,
            "client_community": {},
        },
        "rfc1997_wellknown_communities": {"policy": "pass"},
        "rtt_thresholds": None,
        "communities": communities,
        "custom_communities": {},
        "filtering": {
            "next_hop": {"policy": "strict"},
            "ipv4_pref_len": {"min": 8, "max": 24},
            "ipv6_pref_len": {"min": 12, "max": 48},
            "max_as_path_len": 32,
            "reject_invalid_as_in_as_path": True,
            "allow_as_set": False,
            "transit_free": {"action": "reject", "asns": [174, 3356]},
            "irrdb": {
                "enforce_origin_in_as_set": True,
                "enforce_prefix_in_as_set": True,
                "allow_longer_prefixes": case.longer,
                "tag_as_set": False,
                "use_rpki_roas_as_route_objects": {"enabled": False},
                "use_arin_bulk_whois_data": {"enabled": False},
                "use_registrobr_bulk_whois_data": {"enabled": False},
            },
            "rpki_bgp_origin_validation": {"enabled": True, "reject_invalid": True},
            "reject_policy": {"policy": "reject"},
        },
    }
    return {
        "any_reject_cause_map_community_set": False,
        "arin_whois_records": {},
        "asn3216_map": {},
        "asns": asns,
        "bogons": [
            {"prefix": "10.0.0.0", "length": 8, "comment": "RFC 1918"},
            {"prefix": "fc00::", "length": 7, "comment": "unique local"},
        ],
        "cfg": cfg,
        "clients": clients,
        "ip_ver": None,
        "irrdb_info": bundles,
        "list_ip_vers": [case.v],
        "live_tests": False,
        "never_via_route_servers_asns": [],
        "perform_graceful_shutdown": False,
        "registrobr_whois_records": {},
        "reject_reasons": {},
        "rpki_roas": {},
        "rtt_based_functions_are_used": False,
    }


def _ixp_context(case, rtr):
    handle = f"rs{case.v}"
    clients = []
    for member in case.members:
        index = int(host(member.ip))
        clients.append(
            {
                "customer_id": member.asn,
                "vlan_interface_id": index,
                "name": f"member-{index}",
                "asn": member.asn,
                "address": member.ip,
                "peering_ips": [m.ip for m in case.members if m.asn == member.asn],
                "max_prefix": member.limit,
                "auth": {"type": "none"},
                "irr_filter": not member.open,
                "more_specifics": case.longer,
                "origins": sorted(member.origins),
                "prefixes": [] if member.open else _sorted_prefixes(member.prefixes),
            }
        )
    return {
        "schema": "rustbgpd.ixp-manager.router-config/v2",
        "ixp_manager": {"version": "7.4.0"},
        "router": {
            "handle": handle,
            "type": "route-server",
            "protocol": case.v,
            "asn": RS_ASN,
            "router_id": server(4),
            "peering_ip": server(case.v),
            "vlan_id": 1,
            "quarantine": False,
            "bgp_lc": True,
            "rfc1997_passthru": False,
            "rpki": True,
            "skip_md5": True,
        },
        "policy": {
            "minimum_prefix_length": 24 if case.v == 4 else 48,
            "rtr_caches": [rtr],
            "no_transit": {
                "source": "IXP_NO_TRANSIT_ASNS_OVERRIDE",
                "asns": [174, 3356],
            },
        },
        "clients": clients,
        "ui_filters": [],
        "unsupported": {"active_ui_filters": [], "route_server_skin_files": []},
        "complete": {
            "handle": handle,
            "client_count": len(clients),
            "ui_filter_count": 0,
            "marker": f"END_OF_RUSTBGPD_IXP_MANAGER_CONFIG_{handle}",
        },
    }


def context(case, rtr):
    return _ixp_context(case, rtr) if case.ixp else _ar_context(case)
