"""BIRD 2.19.3 and 3.3.3 unicast comparison configurations."""

_RS_AS = {"a": 65101, "b": 65101, "c": 65103, "x": 65104, "y": 65105, "z": 65106}


def render(role, addr, peers, *, major=3, sessions=False, deny=False) -> str:
    if role not in ("rr", "rs", "add", "mp"):
        raise ValueError(f"unsupported BIRD role: {role}")

    parts = ["log stderr all;\nrouter id 10.254.0.1;\n"]
    if sessions:
        parts.append("graceful restart wait 3;\n")
    if major == 3:
        # BIRD 3 otherwise batches table exports for up to 3 s during refresh.
        tables = ["ipv4 table master4", "ipv6 table master6"]
        if role == "mp":
            tables.append("vpn6 table vpntab6")
        for table in tables:
            parts.append(f"""{table} {{
  export settle time 1 ms 1 ms;
  route refresh export settle time 1 ms 1 ms;
}};
""")

    if major == 2 and role == "mp":
        parts.append("vpn6 table vpntab6;\n")
    mpls = " mpls" if role == "mp" else ""
    restart = "graceful restart off;"
    if sessions:
        # Advertise both families and cap the timers received from each peer.
        restart = """graceful restart on;
  graceful restart time 3;
  max graceful restart time 3;
  long lived graceful restart on;
  long lived stale time 6;
  max long lived stale time 6;
  enable route refresh on;
  enable enhanced route refresh on;"""
    export = "where (64512, 700) !~ bgp_community" if deny else "all"
    add_paths = "\n    add paths on;" if role == "add" else ""
    # Resolve IPv6 next hops only in BIRD, outside the exported unicast table.
    parts.append(f"""protocol device {{ }}
ipv6 table nexthops6;
protocol static {{
  ipv6 {{ table nexthops6; }};
  route fd42:1234::/64 via "eth0";
}}

template bgp session_base {{
  local {addr} port 179 as 65000;
  direct;
  passive on;
  hold time 90;
  connect retry time 1;
  connect delay time 0;
  error wait time 0, 0;
  {restart}
  med metric on;
  igp metric off;
  prefer older off;
  ipv4{mpls} {{
    import all;
    export {export};
    next hop keep on;{add_paths}
  }};
  ipv6{mpls} {{
    gateway recursive;
    igp table nexthops6;
    import all;
    export {export};
    next hop keep on;{add_paths}
  }};
""")
    if role == "mp":
        parts.append(f"""  vpn6 mpls {{
    table vpntab6;
    gateway recursive;
    igp table nexthops6;
    import all;
    export {export};
    next hop keep on;
  }};
""")
    parts.append("}\n")
    for name, peer in peers.items():
        asn = _RS_AS[name] if role == "rs" else 65000
        parts.append(
            f"protocol bgp peer_{name} from session_base {{\n  neighbor {peer} as {asn};\n"
        )
        if role == "rs":
            # Like the other transparent servers, leave NO_EXPORT to members.
            parts.append("  rs client;\n  interpret communities off;\n")
        elif role == "mp" or name not in ("c", "y"):
            parts.append("  rr client;\n  rr cluster id 10.254.0.1;\n")
        parts.append("}\n")
    return "".join(parts)


def command(config, *, major=3) -> list[str]:
    return ["bird", "-d", "-c", config]


def reload_commands(role, addr, peers, *, deny, **kwargs) -> list[list[str]]:
    # Plain configure re-feeds changed exports; configure soft leaves old routes.
    return [["birdc", "configure"]]
