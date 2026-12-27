"""GoBGP v4.11.0 foreground daemon and TOML configuration."""

_ROUTER_ID = "10.254.0.1"
_RS_AS = {"a": 65101, "b": 65101, "c": 65103, "x": 65104, "y": 65105, "z": 65106}


def render(role, addr, peers, *, sessions=False, deny=False) -> str:
    if role == "vpn":
        families = ("l3vpn-ipv4-unicast", "rtc", "l2vpn-evpn")
    elif role == "mp":
        families = ("ipv4-labelled-unicast", "ipv6-labelled-unicast", "l3vpn-ipv6-unicast", "ls")
    elif role in ("rr", "rs", "add"):
        families = ("ipv4-unicast", "ipv6-unicast")
    else:
        raise ValueError(f"unknown role: {role}")

    lines = [
        "[global.config]",
        "as = 65000",
        f'router-id = "{_ROUTER_ID}"',
        f'local-address-list = ["{addr}"]',
        "port = 179",
        "[global.route-selection-options.config]",
        "always-compare-med = true",
        "external-compare-router-id = true",
    ]
    if sessions or deny:
        # Only the action changes on reload; keep every peer assignment intact.
        action = "reject" if deny else "accept"
        lines.extend(
            (
                "",
                "[[defined-sets.bgp-defined-sets.community-sets]]",
                'community-set-name = "tagged"',
                'community-list = ["64512:700"]',
                "[[policy-definitions]]",
                'name = "lab-export"',
                "[[policy-definitions.statements]]",
                'name = "match-tag"',
                "[policy-definitions.statements.conditions.bgp-conditions.match-community-set]",
                'community-set = "tagged"',
                'match-set-options = "any"',
                "[policy-definitions.statements.actions]",
                f'route-disposition = "{action}-route"',
            )
        )
    afi_safis = []
    for family in families:
        afi_safis.extend(
            (
                "[[neighbors.afi-safis]]",
                "[neighbors.afi-safis.config]",
                f'afi-safi-name = "{family}"',
            )
        )
        if sessions:
            afi_safis.extend(
                (
                    "[neighbors.afi-safis.mp-graceful-restart.config]",
                    "enabled = true",
                    "[neighbors.afi-safis.long-lived-graceful-restart.config]",
                    "enabled = true",
                    "restart-time = 6",
                )
            )
        if role == "add":
            # send-max is uint8; zero disables sending rather than removing the cap.
            afi_safis.extend(
                (
                    "[neighbors.afi-safis.add-paths.config]",
                    "receive = true",
                    "send-max = 255",
                )
            )

    for name, address in peers.items():
        asn = _RS_AS[name] if role == "rs" else 65000
        lines.extend(
            (
                "",
                "[[neighbors]]",
                "[neighbors.config]",
                f'neighbor-address = "{address}"',
                f"peer-as = {asn}",
                "[neighbors.transport.config]",
                "passive-mode = true",
                "[neighbors.timers.config]",
                "connect-retry = 1",
                "hold-time = 90",
            )
        )
        if sessions:
            lines.extend(
                (
                    "[neighbors.graceful-restart.config]",
                    "enabled = true",
                    "long-lived-enabled = true",
                    "restart-time = 3",
                    "deferral-time = 2",
                )
            )
        if sessions or deny:
            lines.extend(
                (
                    "[neighbors.apply-policy.config]",
                    'export-policy-list = ["lab-export"]',
                    'default-export-policy = "accept-route"',
                )
            )
        if role == "rs":
            lines.extend(("[neighbors.route-server.config]", "route-server-client = true"))
        elif role in ("vpn", "mp") or name not in ("c", "y"):
            lines.extend(
                (
                    "[neighbors.route-reflector.config]",
                    "route-reflector-client = true",
                    f'route-reflector-cluster-id = "{_ROUTER_ID}"',
                )
            )
        lines.extend(afi_safis)
    return "\n".join(lines) + "\n"


def command(config) -> list[str]:
    return ["gobgpd", "-f", config, "--api-hosts=127.0.0.1:50051", "--pprof-disable"]


def reload_commands(role, addr, peers, *, deny, **kwargs) -> list[list[str]]:
    # SIGHUP triggers soft reset in only. Wait for the new action before
    # resetting out. GoBGP excludes RTC from the all-family soft reset.
    action = "reject" if deny else "accept"
    script = f"""kill -HUP 1
until gobgp policy lab-export | grep -qx '[[:space:]]*{action}'; do sleep 0.05; done
exec gobgp neighbor all softresetout"""
    return [["timeout", "5", "sh", "-ec", script]]
