"""BIRD 2.19.3 configuration for real-route replay."""

from archive import DAEMON_AS, RECEIVERS, address


def _name(ip: str) -> str:
    return ip.replace(".", "_").replace(":", "_")


def render(addr: str, sources: dict[str, int], filtered: bool) -> str:
    v6 = address(2, True)
    parts = [f"log stderr all;\nrouter id {addr};\nprotocol device {{ }}\n"]
    for fam, local in (("4", addr), ("6", v6)):
        parts.append(f"""template bgp base{fam} {{
  local {local} port 179 as {DAEMON_AS};
  passive on;
  direct;
  hold time 90;
  connect retry time 1;
  connect delay time 0;
  error wait time 0, 0;
  graceful restart off;
  med metric on;
  igp metric off;
  prefer older off;
}}
""")
    for ip, asn in sorted(sources.items()):
        fam = "6" if ":" in ip else "4"
        lo, hi = (16, 48) if fam == "6" else (8, 24)
        imp = f"where net.len >= {lo} && net.len <= {hi}" if filtered else "all"
        role = "\n  local role rs_client;" if asn == 63055 else ""
        parts.append(f"""protocol bgp source_{_name(ip)} from base{fam} {{
  neighbor {ip} as {asn};{role}
  enforce first as off;
  ipv{fam} {{
    import {imp};
    export none;
  }};
}}
""")
    for fam, (best, add) in RECEIVERS.items():
        for suffix, ip, extra in (
            ("best", best, ""),
            ("add", add, "\n    add paths tx;"),
        ):
            parts.append(f"""protocol bgp rx_{suffix}{fam} from base{fam} {{
  neighbor {ip} as {DAEMON_AS};
  ipv{fam} {{
    import all;
    export all;
    next hop keep on;{extra}
  }};
}}
""")
    return "".join(parts)


def command(config: str) -> list[str]:
    return ["bird", "-d", "-c", config]
