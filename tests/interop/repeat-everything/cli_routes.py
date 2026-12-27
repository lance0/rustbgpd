"""Route views, keyed EVPN lookups, and paired route mutations."""

import json
from functools import partial


ESI = "00:11:22:33:44:55:66:77:88:99"


def operations(lab):
    ops = {}
    for command in (
        "rib", "rib --count", "rib blackholes", "rib fib", "rib bgpls", "rib vpn",
        "rib labeled", "rib rtc", "flowspec", "evpn", "evpn best", "evpn --route-type 6",
        "evpn duplicate-mac-quarantines", "evpn es list", "evpn runtime", "evpn instances",
        "evpn nexthops", "evpn managed-netdevs", "evpn vrfs", "evpn diagnose",
        "topology nodes", "topology links", "orr",
    ):
        ops[f"cli:{command}"] = partial(lab.cli, *command.split())
    for view in ("received", "advertised"):
        for family in ("rib", "evpn", "flowspec", "rib vpn", "rib rtc", "rib labeled"):
            ops[f"cli:{family} {view}"] = partial(lab.cli, *family.split(), view, lab.peer)
        for flag in (["--count", "--rejected", "--pre-policy"] if view == "received" else ["--count"]):
            ops[f"cli:rib {view} {flag}"] = partial(lab.cli, "rib", view, lab.peer, flag)

    for kind, selector in {
        "mac-ip": "--mac 02:00:00:00:00:31 --ip 198.51.100.31",
        "imet": "--originator-ip 192.0.2.32",
        "ip-prefix": "--prefix 203.0.113.0/24",
        "es": f"--esi {ESI} --originator-ip 192.0.2.34",
        "ead-per-es": f"--esi {ESI}",
        "ead-per-evi": f"--esi {ESI} --ethernet-tag 100",
        "smet": "--source * --group * --originator-ip 2001:db8::37",
    }.items():
        ops[f"cli:evpn explain {kind}"] = partial(
            lab.cli, "evpn", "explain", kind, "--rd", "65001:3001", *selector.split()
        )

    def pair(add, delete, inspect=None):
        result = json.loads(lab.cli("--json", *add.split()))
        assert result["ok"] and result.get("outcome", "created") == "created", result
        try:
            if inspect:
                lab.cli(*inspect.split())
        finally:
            result = json.loads(lab.cli("--json", *delete.split()))
            assert result["ok"] and result.get("outcome", "deleted") == "deleted", result

    prefix = "198.51.100.128/25"
    route = partial(pair, f"rib add {prefix} --next-hop 192.0.2.11", f"rib delete {prefix}")
    ops["cli:rib add+cli:rib delete"] = route
    ops["cli:rib lookup"] = partial(route, "rib lookup 198.51.100.130")
    ops["cli:rib --explain"] = partial(route, f"rib --prefix {prefix} --explain")
    for family, suffix, rd, target in (
        ("ipv4_flowspec", "", "", ""),
        ("l3vpn_ipv4_flowspec", " (VPN)", "--rd 65001:4100", "--route-target 65001:4100"),
    ):
        key = f"--family {family} {rd} --match dest={prefix} --match proto==6"
        ops[f"cli:flowspec add+cli:flowspec delete{suffix}"] = partial(
            pair, f"flowspec add {key} {target} --action drop", f"flowspec delete {key}"
        )
    for kind, selector, attrs in (
        ("mac-ip", "--mac 02:00:00:00:00:21 --ip 198.51.100.21", "--label 2001"),
        ("imet", "--ip 192.0.2.22", ""),
        ("ip-prefix", "--prefix 203.0.113.0/24", "--label 2003 --no-vxlan-encap"),
    ):
        key = f"--rd 65001:2001 {selector}"
        ops[f"cli:evpn add-{kind}+cli:evpn delete-{kind}"] = partial(
            pair, f"evpn add-{kind} {key} {attrs} --next-hop 192.0.2.22 --rt 65001:2001",
            f"evpn delete-{kind} {key}",
        )

    # No EVPN forwarding plane or Ethernet Segment is configured in this lab.
    for name, args, detail in (
        ("clear-duplicate-mac", "--vni 100 --mac 02:00:00:00:00:99", "duplicate-MAC clear control is unavailable"),
        ("es drain", ESI, f"Ethernet Segment {ESI} is not configured"),
        ("es undrain", ESI, f"Ethernet Segment {ESI} is not configured"),
        ("vrfs get", "does-not-exist", 'no IP-VRF named "does-not-exist"'),
    ):
        command = "vrfs" if name == "vrfs get" else name
        ops[f"cli:evpn {name}"] = partial(lab.refused, detail, "evpn", *command.split(), *args.split())
    return ops
