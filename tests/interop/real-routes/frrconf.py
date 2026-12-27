"""FRR 10.7.1 configuration for real-route replay."""

from archive import DAEMON_AS, RECEIVERS, address


def render(addr: str, sources: dict[str, int], filtered: bool) -> str:
    v6 = address(2, True)
    lines = [
        "frr defaults traditional",
        "log stdout informational",
        "bgp route-map delay-timer 0",
        "ip prefix-list REAL4 permit 0.0.0.0/0 ge 8 le 24",
        "ipv6 prefix-list REAL6 permit ::/0 ge 16 le 48",
        "route-map ALLOW permit 10",
        "exit",
        "route-map FILTER4 permit 10",
        " match ip address prefix-list REAL4",
        "exit",
        "route-map FILTER6 permit 10",
        " match ipv6 address prefix-list REAL6",
        "exit",
        "route-map DROP deny 10",
        "exit",
        "router bgp 65000",
        f" bgp router-id {addr}",
        " no bgp default ipv4-unicast",
        " no bgp ebgp-requires-policy",
        " no bgp enforce-first-as",
        " bgp always-compare-med",
        " bgp bestpath compare-routerid",
        " bgp graceful-restart-disable",
        " timers bgp 30 90",
        " coalesce-time 0",
    ]
    peers = {ip: (asn, "source", addr if ":" not in ip else v6) for ip, asn in sources.items()}
    for fam, (best, add) in RECEIVERS.items():
        local = addr if fam == "4" else v6
        peers[best] = (DAEMON_AS, "best", local)
        peers[add] = (DAEMON_AS, "add", local)
    for ip, (asn, _, local) in sorted(peers.items()):
        lines.extend(
            [
                f" neighbor {ip} remote-as {asn}",
                f" neighbor {ip} passive",
                f" neighbor {ip} update-source {local}",
                f" neighbor {ip} timers connect 1",
                f" neighbor {ip} advertisement-interval 0",
            ]
        )
        if asn == 63055:
            lines.append(f" neighbor {ip} local-role rs-client")
    for fam, family in (("4", "ipv4 unicast"), ("6", "ipv6 unicast")):
        lines.append(f" address-family {family}")
        for ip, (_, role, _) in sorted(peers.items()):
            if (":" in ip) != (fam == "6"):
                continue
            lines.append(f"  neighbor {ip} activate")
            lines.append(f"  neighbor {ip} send-community all")
            if role == "source":
                policy = f"FILTER{fam}" if filtered else "ALLOW"
                lines.append(f"  neighbor {ip} route-map {policy} in")
                lines.append(f"  neighbor {ip} route-map DROP out")
            else:
                lines.append(f"  neighbor {ip} route-map ALLOW out")
                if role == "add":
                    lines.append(f"  neighbor {ip} addpath-tx-all-paths")
        lines.append(" exit-address-family")
    lines.append("exit")
    return "\n".join(lines) + "\n"


def command(config: str) -> list[str]:
    return ["/usr/lib/frr/bgpd", "-S", "-Z", "-n", "-f", config]
