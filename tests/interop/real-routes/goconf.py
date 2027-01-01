"""GoBGP v4.13.0 configuration for real-route replay."""

from archive import DAEMON_AS, RECEIVERS, address


def render(addr: str, sources: dict[str, int], filtered: bool) -> str:
    v6 = address(2, True)
    if filtered:
        sets = """[[defined-sets.prefix-sets]]
prefix-set-name = "accepted4"
prefix-list = [{ ip-prefix = "0.0.0.0/0", masklength-range = "8..24" }]
[[defined-sets.prefix-sets]]
prefix-set-name = "accepted6"
prefix-list = [{ ip-prefix = "::/0", masklength-range = "16..48" }]
"""
        cond = 'conditions = { match-prefix-set = { prefix-set = "accepted%d", match-set-options = "any" } }, '
    else:
        sets = cond = ""
    parts = [f'''[global.config]
as = {DAEMON_AS}
router-id = "{addr}"
port = 179
local-address-list = ["{addr}", "{v6}"]
[global.route-selection-options.config]
always-compare-med = true
external-compare-router-id = true
{sets}
[[policy-definitions]]
name = "drop"
statements = [{{ name = "drop", actions = {{ route-disposition = "reject-route" }} }}]
''']
    for fam in ("4", "6"):
        condition = cond.replace("%d", fam) if cond else ""
        parts.append(f'''[[policy-definitions]]
name = "accept{fam}"
statements = [{{ name = "accept{fam}", {condition}actions = {{ route-disposition = "accept-route" }} }}]
''')

    def peer(ip: str, asn: int, role: str) -> None:
        fam = "6" if ":" in ip else "4"
        local = v6 if fam == "6" else addr
        if role == "source":
            policy = (
                f'import-policy-list = ["accept{fam}"]\n'
                'default-import-policy = "reject-route"\n'
                'export-policy-list = ["drop"]\n'
                'default-export-policy = "reject-route"'
            )
        else:
            policy = 'default-export-policy = "accept-route"'
        add = "" if role != "add" else "[neighbors.afi-safis.add-paths.config]\nsend-max = 255\n"
        parts.append(f'''[[neighbors]]
[neighbors.config]
neighbor-address = "{ip}"
peer-as = {asn}
[neighbors.transport.config]
local-address = "{local}"
passive-mode = true
[neighbors.apply-policy.config]
{policy}
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv{fam}-unicast"
{add}''')

    for ip, asn in sorted(sources.items()):
        peer(ip, asn, "source")
    for best, add in RECEIVERS.values():
        peer(best, DAEMON_AS, "best")
        peer(add, DAEMON_AS, "add")
    return "\n".join(parts)


def command(config: str) -> list[str]:
    return ["gobgpd", "-f", config, "--api-hosts=127.0.0.1:50051", "--pprof-disable"]
