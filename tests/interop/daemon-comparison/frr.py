"""Standalone FRR 10.7.1 bgpd. VPN reflection excludes RT-Constrain (no SAFI 132)."""

_RS_ASNS = {"a": 65101, "b": 65101, "c": 65103, "x": 65104, "y": 65105, "z": 65106}


def _families(role):
    if role == "mp":
        return ("ipv4 labeled-unicast", "ipv6 labeled-unicast", "ipv6 vpn")
    if role == "vpn":
        return ("ipv4 vpn", "l2vpn evpn")
    if role in ("rr", "rs", "add"):
        return ("ipv4 unicast", "ipv6 unicast")
    raise ValueError(f"Unknown role: {role}")


def _export(ip, deny):
    policy = "DROP-TAGGED" if deny else "PASS-ALL"
    return f"neighbor {ip} route-map {policy} out"


def render(role, addr, peers, *, sessions=False, deny=False) -> str:
    lines = ["frr defaults traditional", "log stdout informational"]
    if sessions or deny:
        # Define both maps once. No delayed map edits should hold up startup EoR.
        lines.extend(
            [
                "bgp route-map delay-timer 0",
                "bgp community-list standard TAGGED permit 64512:700",
                "route-map DROP-TAGGED deny 10",
                " match community TAGGED",
                "exit",
                "route-map DROP-TAGGED permit 20",
                "exit",
                "route-map PASS-ALL permit 10",
                "exit",
            ]
        )
    lines.extend(
        [
            "router bgp 65000",
            " bgp router-id 10.254.0.1",
            " bgp cluster-id 10.254.0.1",
            " no bgp default ipv4-unicast",
            " bgp always-compare-med",
            " bgp bestpath compare-routerid",
        ]
    )
    if sessions:
        # Peers inherit GR helper mode. Enhanced refresh is advertised by default.
        lines.extend(
            [
                " bgp graceful-restart restart-time 3",
                " bgp graceful-restart stalepath-time 4",
                " bgp long-lived-graceful-restart stale-time 6",
            ]
        )
    else:
        lines.append(" bgp graceful-restart-disable")
    lines.extend([" timers bgp 30 90", " coalesce-time 0"])
    if role == "rs":
        lines.extend([" no bgp ebgp-requires-policy", " bgp disable-ebgp-connected-route-check"])
    elif sessions or deny:
        lines.append(" bgp route-reflector allow-outbound-policy")

    for name, ip in peers.items():
        asn = _RS_ASNS[name] if role == "rs" else 65000
        lines.extend(
            [
                f" neighbor {ip} remote-as {asn}",
                f" neighbor {ip} passive",
                f" neighbor {ip} update-source {addr}",
                f" neighbor {ip} timers connect 1",
                f" neighbor {ip} advertisement-interval 0",
            ]
        )

    # All families send standard, extended and large communities by default.
    # EVPN has no send-community command. Add-Path receive defaults to unlimited.
    for family in _families(role):
        lines.append(f" address-family {family}")
        for name, ip in peers.items():
            neighbor = f"  neighbor {ip}"
            lines.append(f"{neighbor} activate")
            if role == "rs":
                lines.append(f"{neighbor} route-server-client")
            elif role in ("vpn", "mp") or name not in ("c", "y"):
                lines.append(f"{neighbor} route-reflector-client")
            if role == "add":
                lines.append(f"{neighbor} addpath-tx-all-paths")
            if sessions or deny:
                lines.append(f"  {_export(ip, deny)}")
        lines.append(" exit-address-family")
    lines.append("exit")
    return "\n".join(lines) + "\n"


def command(config) -> list[str]:
    return ["/usr/lib/frr/bgpd", "-S", "-Z", "-n", "-f", config]


def reload_commands(role, addr, peers, *, deny, **kwargs) -> list[list[str]]:
    # bgpd ignores SIGHUP. Rebinding a map schedules outbound re-evaluation.
    lines = ["configure terminal", "router bgp 65000"]
    for family in _families(role):
        lines.append(f"address-family {family}")
        lines.extend(_export(ip, deny) for ip in peers.values())
        lines.append("exit-address-family")
    lines.append("end")
    return [["vtysh", "-d", "bgpd", "-c", "\n".join(lines)]]
