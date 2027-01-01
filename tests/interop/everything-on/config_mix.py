"""Complete daemon configuration and policy files for the everything-on lab."""

import json

import caches
import layout
import readers

CONFIG_FAMILY = {
    "v4": "ipv4_unicast",
    "v6": "ipv6_unicast",
    "vpn": "l3vpn_ipv4_unicast",
    "vpn6": "l3vpn_ipv6_unicast",
    "rtc": "rtc",
    "evpn": "l2vpn_evpn",
    "lu4": "ipv4_labeled_unicast",
    "lu6": "ipv6_labeled_unicast",
    "flow": "ipv4_flowspec",
    "ls": "linkstate",
}

BLOCKED_PREFIX = "10.2.0.0/24"


def _quote(value):
    return json.dumps(str(value))


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(text)
    temp.replace(path)


MP_TAG = "65000:666"


def policy_paths(s):
    base = s.root / "policies"
    return base / "blocked.rpol", s.root / "sets" / "blocked.list", s.root / "sets" / "mp-deny.list"


def write_files(s):
    """Write the .rpol policy and its external prefix/community set snapshots."""
    rpol, dataset, mpdeny = policy_paths(s)
    _write(rpol, """dataset prefix-set blocked
dataset community-set mp-deny

policy deny-blocked {
    term blocked {
        if route.prefix in blocked { reject }
    }
}

policy deny-mp-tagged {
    term tagged {
        if route.any-community in mp-deny { reject }
    }
}
""")
    _write(dataset, BLOCKED_PREFIX + "\n" if s.blocked else "# empty\n")
    _write(mpdeny, MP_TAG + "\n" if s.mppolicy else "# empty\n")
    return rpol, dataset, mpdeny


def _families(i):
    return [CONFIG_FAMILY[name] for name in layout.families(i)]


def _array(values):
    return "[" + ", ".join(_quote(v) for v in values) + "]"


def _permit_all(name):
    return f'''[policy.definitions.{name}]
default_action = "permit"
'''


def _neighbor(s, i):
    lines = ["[[neighbors]]", f"address = {_quote(layout.ip(i))}",
             f"remote_asn = {layout.asn(i)}", f"description = {_quote(f'peer-{i}')}",
             "hold_time = 90", f"graceful_restart = {json.dumps(layout.gr(i))}"]
    if s.retain:
        lines.append("retain_pre_policy = true")
    if i <= 4:
        families = _families(i)
        lines += [f"families = {_array(families)}",
                  "route_server_client = true", "per_client_best = true"]
        if layout.gr(i):
            lines.append("gr_restart_time = 10")
        if i == 3:
            chain = ["deny-10-1", "deny-blocked", "permit-all"]
            lines.append(f"export_policy_chain = {_array(chain)}")
    elif i in (11, 12):
        lines += [f"families = {_array(_families(i))}", "disable_ipv4_unicast = true",
                  "route_reflector_client = true"]
    elif i >= 13:
        lines.append('peer_group = "rr-clients"')
    else:
        lines += [f"families = {_array(_families(i))}", "route_reflector_client = true"]
        if i == 6:
            lines += [f"max_prefixes_ipv4_unicast = {1 if s.limit else 2}", 'max_prefix_action = "block"']
        if i == 8:
            lines.append('orr_vantage = "192.0.2.1"')
            chain = ["deny-mp-tagged", "permit-all"]
            lines.append(f"export_policy_chain = {_array(chain)}")
        if layout.gr(i):
            lines.append("gr_restart_time = 10")
        if i in (5, 6):
            lines += ["", "[neighbors.add_path]", "receive = true", "send = true"]
    return "\n".join(lines)


def config(s):
    """Return the complete TOML and refresh the referenced policy/set files."""
    rpol, dataset, mpdeny = write_files(s)
    peers = "\n\n".join(_neighbor(s, i) for i in s.peers if i not in s.removed)
    collectors = "".join(f'''
[[bmp.collectors]]
address = "{s.host}:{s.bmp + offset}"
reconnect_interval = 1
monitor = {_array(views)}
''' for offset, views in enumerate(s.monitors))
    rpki = caches.config(s)
    mrt = readers.config(s)
    rewrite = '' if s.import_med is None else f'''
[[policy.definitions.reject-rpki-invalid.statements]]
prefix = "10.1.0.0/24"
action = "permit"
set_med = {s.import_med}
'''
    return f'''config_epoch = 2

[global]
asn = 65000
router_id = "192.0.2.254"
listen_port = {s.bgp}
listen_addresses = ["{s.host}"]
runtime_state_dir = {_quote(s.root / "state")}
cluster_id = "192.0.2.254"
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "{s.host}:{s.metrics}"
log_format = "json"

[global.telemetry.grpc_uds]
path = {_quote(s.grpc)}

[peer_groups.rr-clients]
families = ["ipv4_unicast"]
route_reflector_client = true

{rpki}

[bmp]
sys_name = "everything-on"
{collectors}

{mrt}

[policy]
rpol_files = [{_quote(rpol)}]
import_chain = ["reject-rpki-invalid"]
export_chain = ["permit-all"]

{_permit_all("permit-all")}
[policy.definitions.reject-rpki-invalid]
default_action = "permit"

[[policy.definitions.reject-rpki-invalid.statements]]
match_rpki_validation = "invalid"
action = "deny"

[[policy.definitions.reject-rpki-invalid.statements]]
match_aspa_validation = "invalid"
action = "deny"
{rewrite}

[policy.definitions.deny-10-1]
default_action = "permit"

[[policy.definitions.deny-10-1.statements]]
prefix = "{'10.1.0.0' if s.policy else '10.99.0.0'}/24"
action = "deny"

[policy.datasets.blocked]
path = {_quote(dataset)}

[policy.datasets.mp-deny]
path = {_quote(mpdeny)}

{peers}
'''
