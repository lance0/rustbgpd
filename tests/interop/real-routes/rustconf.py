"""rustbgpd configuration for real-route replay."""

from archive import DAEMON_AS, RECEIVERS, address


def render(addr: str, sources: dict[str, int], filtered: bool) -> str:
    v6 = address(2, True)
    imp = "filtered" if filtered else "permit-all"
    parts = [f'''[global]
asn = {DAEMON_AS}
router_id = "{addr}"
listen_addresses = ["{addr}", "{v6}"]
listen_port = 179
dynamic_neighbor_limit = 1000
runtime_state_dir = "/tmp/rustbgpd"
ebgp_requires_policy = true
max_as_path_length = 0
fast_external_failover = false

[global.telemetry]
log_format = "text"

[policy.definitions.permit-all]
default_action = "permit"

[policy.definitions.deny-all]
default_action = "deny"

[policy.definitions.filtered]
default_action = "deny"
statements = [
  {{ prefix = "0.0.0.0/0", ge = 8, le = 24, action = "permit" }},
  {{ prefix = "::/0", ge = 16, le = 48, action = "permit" }},
]
''']

    for fam in ("4", "6"):
        fams = (
            '["ipv4_unicast"]'
            if fam == "4"
            else '["ipv6_unicast"]\ndisable_ipv4_unicast = true'
        )
        base = f"hold_time = 90\ngraceful_restart = false\nfamilies = {fams}"
        parts.append(f'''[peer_groups.source{fam}]
{base}
accept_origin_validation_state = true
import_policy_chain = ["{imp}"]
export_policy_chain = ["deny-all"]

[peer_groups.exchange{fam}]
{base}
role = "route_server_client"
accept_origin_validation_state = true
import_policy_chain = ["{imp}"]
export_policy_chain = ["deny-all"]

[peer_groups.best{fam}]
{base}
export_policy_chain = ["permit-all"]

[peer_groups.add{fam}]
{base}
export_policy_chain = ["permit-all"]
add_path = {{ send = true }}
''')

    peers = [
        # The SFMIX route servers do not prepend their own AS.
        (ip, asn, ("exchange" if asn == 63055 else "source") + ("4" if ":" not in ip else "6"))
        for ip, asn in sources.items()
    ]
    for fam, (best, add) in RECEIVERS.items():
        peers += [(best, DAEMON_AS, "best" + fam), (add, DAEMON_AS, "add" + fam)]
    for ip, asn, group in sorted(peers):
        plen = 32 if ":" not in ip else 128
        parts.append(f'''[[dynamic_neighbors]]
prefix = "{ip}/{plen}"
peer_group = "{group}"
remote_asn = {asn}
''')
    return "\n".join(parts)


def command(config: str) -> list[str]:
    return ["/lab/rustbgpd", config]
