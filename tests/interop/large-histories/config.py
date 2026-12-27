"""Daemon config for large histories.

config(port, grpc, metrics, shapes, toggle, limit, dataset) returns TOML.
grpc is the Unix socket path; runtime_state_dir and generated policy files
live in its parent. Write the TOML to any path and pass it to rustbgpd.
rbgp uses --addr unix://<grpc>.
"""
import json
import os
from pathlib import Path

SOURCES = (1, 2, 3)
ALL_MP = ["ipv4_unicast", "ipv6_unicast", "l3vpn_ipv4_unicast",
          "l2vpn_evpn", "ipv4_flowspec"]
SHAPES = {"plain", "shared", "own", "add", "orr", "limit", "rtc",
          "conditional", "mixed", "deny", "slow"}


def _ip(i):
    return f"127.81.0.{i}"


def _families(shape):
    if shape in ("mixed", "rtc"):
        return ALL_MP + (["rtc"] if shape == "rtc" else [])
    return ["ipv4_unicast"]


def _write(path, text):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def _addr(value):
    text = str(value)
    return text if ":" in text else f"127.0.0.1:{text}"


def _policy(own_ids):
    peers = ", ".join(f"{_ip(i)}/32" for i in own_ids) or "127.0.0.2/32"
    return f'''prefix-set own_deny {{ 20.0.0.0/10 ge 24 le 24 }}
prefix-set deny_24576 {{ 20.0.0.0/10 ge 24 le 24, 20.64.0.0/11 ge 24 le 24 }}
prefix-set own_peers {{ {peers} }}
dataset prefix-set shared_deny
policy own-out {{
    term deny-own {{ if route.family == ipv4-unicast && route.prefix in own_deny {{ reject }} }}
    term own-peer {{ if peer.address in own_peers {{ accept }} }}
    term rest {{ accept }}
}}
policy deny-out {{
    term deny-many {{ if route.family == ipv4-unicast && route.prefix in deny_24576 {{ reject }} }}
    term rest {{ accept }}
}}
policy shared-out {{
    term deny-shared {{ if route.family == ipv4-unicast && route.prefix in shared_deny {{ reject }} }}
    term rest {{ accept }}
}}
policy permit-all {{ term rest {{ accept }} }}
policy source-deny {{ term deny-all {{ reject }} }}
'''


def _client(i, shape, toggle, limit):
    out = [
        "[[neighbors]]", f'address = "{_ip(i)}"', "remote_asn = 65000",
        f'description = "{shape}-{i}"', "route_reflector_client = true",
        "graceful_restart = true", "gr_restart_time = 30",
        "gr_peer_restart_time_max = 15", "gr_stale_routes_time = 30",
        "hold_time = 300", f"families = {json.dumps(_families(shape))}",
    ]
    if shape == "shared" and toggle:
        out.append('export_policy_chain = ["shared-out"]')
    elif shape == "own":
        out.append('export_policy_chain = ["own-out"]')
    elif shape == "deny":
        out.append('export_policy_chain = ["deny-out"]')
    elif shape == "limit":
        out.append(f"max_prefixes_out_ipv4_unicast = {int(limit)}")
    elif shape == "conditional":
        out.append('conditional_advertisements = ["always"]')
    elif shape == "orr":
        out.append(f'orr_vantage = "192.0.2.{i}"')
    elif shape == "add":
        out += ["", "[neighbors.add_path]", "receive = true", "send = true"]
    elif shape == "slow":
        out += ["slow_peer_threshold_pct = 10", "slow_peer_duration = 2",
                "slow_peer_isolation = true", "send_hold_time = 0"]
    return out


def config(port, grpc, metrics, shapes, toggle, limit, dataset):
    sock = Path(str(grpc).removeprefix("unix://")).resolve()
    run_dir = sock.parent
    run_dir.mkdir(parents=True, exist_ok=True)
    clients = {int(k): str(v) for k, v in shapes.items()
               if int(k) not in SOURCES and str(v) != "source"}
    for shape in clients.values():
        if shape not in SHAPES:
            raise ValueError(f"unknown shape {shape!r}")
    own_ids = sorted(i for i, shape in clients.items() if shape == "own")
    _write(run_dir / "histories.rpol", _policy(own_ids))
    deny = "20.0.0.0/10 ge 24 le 24\n"
    if toggle and dataset:
        deny += "20.64.0.0/11 ge 24 le 24\n"
    _write(run_dir / "shared-deny.list", deny)

    lines = [
        "config_epoch = 2", "", "[global]", "asn = 65000",
        'router_id = "10.0.0.1"', 'cluster_id = "10.0.0.1"',
        "ebgp_requires_policy = true", f"listen_port = {int(port)}",
        'listen_addresses = ["127.0.0.1"]',
        "fast_external_failover = false",
        f"runtime_state_dir = {json.dumps(str(run_dir))}",
        "honor_graceful_shutdown = true", "",
        "[global.telemetry]", 'log_format = "json"',
        f"prometheus_addr = {json.dumps(_addr(metrics))}", "",
        "[global.telemetry.grpc_uds]", f"path = {json.dumps(str(sock))}", "",
        "[policy]",
        f"rpol_files = [{json.dumps(str(run_dir / 'histories.rpol'))}]", "",
        "[policy.datasets.shared_deny]",
        f"path = {json.dumps(str(run_dir / 'shared-deny.list'))}", "",
        "[policy.conditional_advertisements.always]",
        'advertise_policy = "permit-all"', 'advertise_if = "present"',
        'condition_prefixes = [{ prefix = "0.0.0.0/0", le = 32 }]',
        "settle_time = 0", "",
    ]
    for sid in SOURCES:
        lines += [
            "[[neighbors]]", f'address = "{_ip(sid)}"', "remote_asn = 65000",
            f'description = "source-{sid}"',
            f"graceful_restart = {'true' if sid == 2 else 'false'}",
            "hold_time = 300",
            f"families = {json.dumps(_families('mixed' if sid == 3 else 'plain'))}",
            'export_policy_chain = ["source-deny"]',
        ]
        if sid == 2:
            lines += ["gr_restart_time = 30", "gr_peer_restart_time_max = 15",
                      "gr_stale_routes_time = 30"]
        lines.append("")
    for i, shape in sorted(clients.items()):
        lines += _client(i, shape, toggle, limit)
        lines.append("")
    return "\n".join(lines)
