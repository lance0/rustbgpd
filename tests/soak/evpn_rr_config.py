#!/usr/bin/env python3
"""Generate EVPN reflector soak configs: evpn_rr_config.py CLIENTS SCEN PORT ASN."""

import json
from pathlib import Path
import sys


def reflector_client(i: int, asn: int) -> str:
    families = ["l2vpn_evpn"]
    if i in (6, 7):
        families.append("l3vpn_ipv4_unicast")
    if i == 6:
        families.append("rtc")
    offered = json.dumps(families)
    # Keep the unrelated probe off every reflector session, including the
    # implicit IPv4-unicast fallback. A partial OPEN must not pass the soak.
    neighbor = f"""
[[neighbors]]
address = "127.1.{i // 200}.{i % 200 + 1}"
remote_asn = {asn}
description = "evpn-rr-client-{i} gen-a"
route_reflector_client = true
families = {offered}
required_families = {offered}
disable_ipv4_unicast = true
hold_time = 180
graceful_restart = true
gr_peer_restart_time_max = {30 if i == 1 else 3}
gr_stale_routes_time = 30
llgr_stale_time = {0 if i == 1 else 60}
"""
    if i == 5:
        neighbor += 'export_policy_chain = ["special-out"]\n'
    return neighbor


# Same source, witness and directional filters as hot_reload_soak.py:probe.
PROBE = """
[policy.definitions.none]
default_action = "deny"

[policy.definitions.probe]
default_action = "deny"
[[policy.definitions.probe.statements]]
prefix = "198.18.0.0/24"
action = "permit"

[[neighbors]]
address = "127.0.0.101"
remote_asn = 65101
families = ["ipv4_unicast"]
import_policy_chain = ["probe"]
export_policy_chain = ["none"]

[[neighbors]]
address = "127.0.0.102"
remote_asn = 65102
families = ["ipv4_unicast"]
import_policy_chain = ["none"]
export_policy_chain = ["probe"]
"""


def main() -> None:
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    clients, out = int(sys.argv[1]), Path(sys.argv[2]).resolve()
    port, asn = int(sys.argv[3]), int(sys.argv[4])
    if not 12 <= clients <= 10_000:
        sys.exit("CLIENTS must be in 12..10000")
    if not 1 <= port <= 65535:
        sys.exit("PORT must be in 1..65535")
    if not 1 <= asn <= 65535 or asn in (65101, 65102):
        sys.exit("ASN must be a two-octet AS distinct from both eBGP probes (65101, 65102)")
    socket = out / "grpc.sock"
    if len(bytes(socket)) > 100:
        sys.exit(f"grpc.sock path too long for SUN_LEN: {socket}")
    out.mkdir(parents=True, exist_ok=True)

    base = f"""config_epoch = 2

[global]
asn = {asn}
router_id = "10.0.0.1"
cluster_id = "10.0.0.1"
ebgp_requires_policy = true
listen_port = {port}
runtime_state_dir = {json.dumps(str(out), ensure_ascii=False)}

[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:9179"

[global.telemetry.grpc_uds]
path = {json.dumps(str(socket), ensure_ascii=False)}

[policy.definitions.special-out]
default_action = "permit"
"""
    deny = base + """[[policy.definitions.special-out.statements]]
match_community = ["RT:64512:200"]
action = "deny"
"""
    clients_a = "".join(reflector_client(i, asn) for i in range(clients))
    clients_b = clients_a.replace(' gen-a"', ' gen-b"')
    permit = base + clients_a + PROBE
    (out / "config.toml").write_text(permit)
    (out / "config-gen-a.toml").write_text(permit)
    (out / "config-gen-b.toml").write_text(deny + clients_b + PROBE)
    # SIGHUP can change descriptions and policy together. A transaction
    # accepts only one family of edits, so commit B's policy over A's labels.
    (out / "config-gen-b.policy.toml").write_text(deny + clients_a + PROBE)


if __name__ == "__main__":
    main()
