"""Passive rustbgpd sessions for the daemon comparison."""

_RS_ASNS = {"a": 65101, "b": 65101, "c": 65103, "x": 65104, "y": 65105, "z": 65106}


def render(role, addr, peers, *, sessions=False, deny=False) -> str:
    sections = [
        f'''[global]
asn = 65000
router_id = "10.254.0.1"
cluster_id = "10.254.0.1"
listen_addresses = ["{addr}"]
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd"
ebgp_requires_policy = true
max_as_path_length = 0
fast_external_failover = false

[global.telemetry]
log_format = "text"'''
    ]

    common = "hold_time = 90\n"
    if sessions:
        # Enhanced Route Refresh is always advertised. Cap the peer's restart
        # time separately from the restart time advertised in our own OPEN.
        common += """graceful_restart = true
gr_restart_time = 3
gr_peer_restart_time_max = 3
gr_stale_routes_time = 4
llgr_stale_time = 6
"""
    else:
        common += "graceful_restart = false\n"
    if role == "mp":
        common += (
            'families = ["ipv4_labeled_unicast", "ipv6_labeled_unicast", '
            '"l3vpn_ipv6_unicast", "linkstate", "linkstate_vpn"]\ndisable_ipv4_unicast = true'
        )
    elif role == "vpn":
        common += (
            'families = ["l3vpn_ipv4_unicast", "rtc", "l2vpn_evpn"]\ndisable_ipv4_unicast = true'
        )
    else:
        common += 'families = ["ipv4_unicast", "ipv6_unicast"]'
    if role == "add":
        # Omitting send_max advertises every eligible path.
        common += "\nadd_path = { send = true, receive = true }"
    if role == "rs":
        # Keep member imports independent of the export policy under test.
        sections.append('[policy.definitions.permit-all]\ndefault_action = "permit"')
        common += """
route_server_client = true
rs_control_communities = false
import_policy_chain = ["permit-all"]"""

    if sessions or deny:
        sections.append('[policy.definitions.lab-export]\ndefault_action = "permit"')
        if deny:
            sections.append('''[[policy.definitions.lab-export.statements]]
match_community = ["64512:700"]
action = "deny"''')
        common += '\nexport_policy_chain = ["lab-export"]'
    elif role == "rs":
        common += '\nexport_policy_chain = ["permit-all"]'

    if role == "rs":
        sections.append(f"[peer_groups.members]\n{common}")
    else:
        sections.append(f"[peer_groups.clients]\n{common}\nroute_reflector_client = true")
        if role not in ("vpn", "mp"):
            sections.append(f"[peer_groups.nonclients]\n{common}")

    # Only static neighbors join the planned restart roster.
    for name, ip in peers.items():
        if role == "rs":
            group, asn = "members", _RS_ASNS[name]
        else:
            group = "nonclients" if role not in ("vpn", "mp") and name in ("c", "y") else "clients"
            asn = 65000
        identity = (
            f'[[neighbors]]\naddress = "{ip}"'
            if sessions
            else f'[[dynamic_neighbors]]\nprefix = "{ip}/32"'
        )
        sections.append(f'''{identity}
peer_group = "{group}"
remote_asn = {asn}''')
    return "\n\n".join(sections) + "\n"


def command(config) -> list[str]:
    return ["/lab/rustbgpd", config]


def reload_commands(role, addr, peers, *, deny, **kwargs) -> list[list[str]]:
    # SIGHUP re-reads the file and redistributes under the new export chain.
    return []
