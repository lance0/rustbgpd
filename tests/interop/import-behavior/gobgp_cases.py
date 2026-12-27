"""GoBGP 4.11.0 TOML generator: 25 meaningful features x 6 layout/timer/family variants.
Forms from osrg/gobgp v4.11.0 docs/sources (configuration, route-reflector,
route-server, peer-group, add-paths, graceful-restart, ebgp-multihop,
ttl-security, dynamic-neighbor, rpki, policy) and pkg/config/oc/bgp_configs.go."""

from cases import Case

L, MD5, A4, A6 = 65000, "import-behavior-md5", "ipv4-unicast", "ipv6-unicast"


def rr(c=True, cl=None):
    s = (
        "[neighbors.route-reflector.config]\n"
        + f"route-reflector-client = {'true' if c else 'false'}\n"
    )
    return s + (f'route-reflector-cluster-id = "{cl}"\n' if cl else "")


def rs(sec=None):
    s = "[neighbors.route-server.config]\nroute-server-client = true\n"
    return s + (f"secondary-route = {'true' if sec else 'false'}\n" if sec is not None else "")


def lim(n, pct=None, rt=None):
    s = "[neighbors.afi-safis.prefix-limit.config]\n" + f"max-prefixes = {n}\n"
    if pct is not None:
        s += f"shutdown-threshold-pct = {pct}\n"
    if rt is not None:
        s += f"restart-timer = {rt}\n"
    return s


def afib(name, extra=""):
    return (
        f'[[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\nafi-safi-name = "{name}"\n{extra}'
    )


def afi_text(names, extra="", prefix="neighbors"):
    ex = extra.replace("[neighbors", f"[{prefix}")
    return "".join(
        f'[[{prefix}.afi-safis]]\n[{prefix}.afi-safis.config]\nafi-safi-name = "{n}"\n{ex}'
        for n in names
    )


def timers_text(t):
    if not t:
        return ""
    return "[neighbors.timers.config]\n" + "".join(f"{k} = {v}\n" for k, v in t.items())


RR1 = rr(True, "10.254.0.1")
ADD = "[neighbors.add-paths.config]\nreceive = true\nsend-max = 4\n"
ASP = "[neighbors.as-path-options.config]\nallow-own-as = 1\nreplace-peer-as = true\n"
MH = "[neighbors.ebgp-multihop.config]\nenabled = true\nmultihop-ttl = 3\n"
TTL = "[neighbors.ttl-security.config]\nenabled = true\nttl-min = 255\n"
GR = "[neighbors.graceful-restart.config]\nenabled = true\nrestart-time = 60\n"
MPGR = "[neighbors.afi-safis.mp-graceful-restart.config]\nenabled = true\n"
LLGR = (
    MPGR
    + "[neighbors.afi-safis.long-lived-graceful-restart.config]\nenabled = true\nrestart-time = 3600\n"
)
GRLL = GR + "long-lived-enabled = true\ndeferral-time = 30\nnotification-enabled = true\n"
POL_NH = """[[policy-definitions]]
name = "nh"
statements = [{ name = "nh-set", actions = { route-disposition = "accept-route", bgp-actions = { set-next-hop = "self" } } }]
"""
NH_TBL = '[neighbors.apply-policy.config]\nexport-policy-list = ["nh"]\ndefault-export-policy = "accept-route"\n'
POL_CHAIN = """[[defined-sets.prefix-sets]]
prefix-set-name = "lab24"
prefix-list = [{ ip-prefix = "10.1.0.0/16", masklength-range = "24..24" }]
[[defined-sets.neighbor-sets]]
neighbor-set-name = "peers"
neighbor-info-list = ["{a}", "{x}"]
[[defined-sets.bgp-defined-sets.community-sets]]
community-set-name = "tagged"
community-list = ["64512:700"]
[[defined-sets.bgp-defined-sets.as-path-sets]]
as-path-set-name = "origin"
as-path-list = ["^64496$"]
[[policy-definitions]]
name = "chain"
statements = [{ name = "chain-s", conditions = { match-prefix-set = { prefix-set = "lab24", match-set-options = "any" }, bgp-conditions = { med-eq = 31, local-pref-eq = 120, match-community-set = { community-set = "tagged", match-set-options = "any" }, match-as-path-set = { as-path-set = "origin", match-set-options = "any" } } }, actions = { route-disposition = "accept-route", bgp-actions = { set-local-pref = 200, set-med = "+10", set-next-hop = "self", set-community = { options = "add", set-community-method = { communities-list = ["64512:800"] } } } } }]
"""
CHAIN_TBL = '[neighbors.apply-policy.config]\nexport-policy-list = ["chain"]\ndefault-export-policy = "accept-route"\n'
TOP_RPKI = """[[rpki-servers]]
[rpki-servers.config]
address = "127.0.0.1"
port = 3323
refresh-time = 300
hold-time = 600
record-lifetime = 3600
preference = 1
[[dynamic-neighbors]]
[dynamic-neighbors.config]
prefix = "{dyn}"
peer-group = "dyn-peers"
"""
FEATURES = [
    {"name": "ibgp-base", "x_body": RR1},
    {
        "name": "rr-both-clients",
        "a_body": rr(True, "10.254.0.42"),
        "x_body": rr(True, "10.254.0.42"),
    },
    {"name": "rr-none", "a_timers": {"hold-time": 0}},
    {"name": "prefix-limit-a2", "x_body": RR1, "a_afi_extra": lim(2)},
    {"name": "prefix-limit-x2", "x_body": RR1, "x_afi_extra": lim(2, 80, 30)},
    {
        "name": "prefix-limit-group",
        "gname": "peers",
        "gasn": L,
        "gbody": RR1,
        "g_afi_extra": lim(2),
        "members": ("a", "x"),
        "a_own_fams": True,
    },
    {"name": "password-a", "a_cfg": f'auth-password = "{MD5}"\n', "x_body": RR1},
    {
        "name": "password-group-a",
        "gname": "secured-a",
        "gasn": L,
        "gcfg": f'auth-password = "{MD5}"\n',
        "members": ("a",),
        "x_body": RR1,
    },
    {"name": "ebgp-pair", "asns": (65101, 65102)},
    {"name": "ebgp-mixed", "asns": (65101, L), "x_body": RR1},
    {"name": "ebgp-multihop-ttl", "asns": (65101, 65102), "a_body": MH, "x_body": TTL},
    {
        "name": "ebgp-as-options",
        "asns": (65101, 65102),
        "x_cfg": 'remove-private-as = "all"\n',
        "x_body": ASP,
    },
    {"name": "rs-clients", "asns": (65101, 65102), "a_body": rs(), "x_body": rs()},
    {"name": "rs-secondary", "asns": (65101, 65102), "a_body": rs(False), "x_body": rs(True)},
    {
        "name": "rs-group",
        "asns": (65101, 65102),
        "gname": "rs-clients",
        "gbody": rs(),
        "members": ("a", "x"),
        "inherit_asn": False,
    },
    {"name": "peer-group-rr", "gname": "peers", "gasn": L, "gbody": RR1, "members": ("a", "x")},
    {
        "name": "group-member-fams",
        "gname": "peers",
        "gasn": L,
        "gbody": RR1,
        "members": ("a", "x"),
        "a_own_fams": True,
        "x_own_timers": True,
        "x_timers": {"hold-time": 30, "keepalive-interval": 10},
    },
    {"name": "add-path", "a_body": ADD, "x_body": RR1 + ADD},
    {
        "name": "graceful-restart",
        "a_body": GR,
        "x_body": RR1 + GR,
        "a_afi_extra": MPGR,
        "x_afi_extra": MPGR,
    },
    {
        "name": "llgr",
        "a_body": GRLL,
        "x_body": RR1 + GRLL,
        "a_afi_extra": LLGR,
        "x_afi_extra": LLGR,
    },
    {"name": "policy-next-hop", "x_body": RR1 + NH_TBL, "top": POL_NH},
    {"name": "policy-defined-sets", "x_body": RR1 + CHAIN_TBL, "top": POL_CHAIN},
    {
        "name": "families-quirks",
        "x_body": RR1,
        "a_afi_raw": afib(A4, "enabled = false\n") + afib("l2vpn-evpn") + afib("ipv4-flowspec"),
        "x_afi_raw": afib(A4) + afib(A6) + afib("rtc"),
    },
    {"name": "rpki-dynamic", "x_body": RR1, "gname": "dyn-peers", "gasn": 65101, "top": TOP_RPKI},
    {"name": "admin-down", "x_cfg": "admin-down = true\n", "x_body": RR1},
]
VARIANTS = [
    ("base", None, False, False, False, False),
    (
        "timers30",
        {"hold-time": 30, "keepalive-interval": 10, "connect-retry": 5},
        False,
        False,
        False,
        False,
    ),
    (
        "timers60v6",
        {"hold-time": 60, "keepalive-interval": 20, "minimum-advertisement-interval": 10},
        True,
        False,
        False,
        False,
    ),
    (
        "timers15local",
        {"hold-time": 15, "keepalive-interval": 5, "idle-hold-time-after-reset": 30},
        False,
        True,
        False,
        False,
    ),
    ("timers90desc", {"hold-time": 90, "keepalive-interval": 45}, True, False, True, False),
    ("timers45rev", {"hold-time": 45, "keepalive-interval": 15}, False, False, False, True),
]


def render(feat, timers, v6, local, desc, rev, ctx):
    addr, a, x = ctx["addr"], ctx["a"], ctx["x"]
    names = [A4] + ([A6] if v6 else [])
    gname, members = feat.get("gname"), feat.get("members", ())
    parts = [
        '[global.config]\nas = 65000\nrouter-id = "10.254.0.1"\nport = 179\n'
        f'local-address-list = ["{addr}"]\n'
    ]

    def neighbor(side, ip):
        asn = feat.get("asns", (L, L))[0 if side == "a" else 1]
        in_g = side in members
        cfg = [f'neighbor-address = "{ip}"']
        if not (in_g and feat.get("inherit_asn", True)):
            cfg.append(f"peer-as = {asn}")
        if in_g:
            cfg.append(f'peer-group = "{gname}"')
        if desc:
            cfg.append(f'description = "{side}-neighbor"')
        if feat.get(f"{side}_cfg"):
            cfg.append(feat[f"{side}_cfg"].rstrip("\n"))
        body = ["[[neighbors]]", "[neighbors.config]", *cfg]
        t = (
            None
            if in_g and not feat.get(f"{side}_own_timers")
            else feat.get(f"{side}_timers", timers)
        )
        if t:
            body.append(timers_text(t).rstrip("\n"))
        body += ["[neighbors.transport.config]", "passive-mode = true"]
        if local:
            body.append(f'local-address = "{addr}"')
        if feat.get(f"{side}_body"):
            body.append(feat[f"{side}_body"].rstrip("\n"))
        if feat.get(f"{side}_afi_raw"):
            body.append(feat[f"{side}_afi_raw"].rstrip("\n"))
        elif not (in_g and not feat.get(f"{side}_own_fams")):
            body.append(
                afi_text(feat.get(f"{side}_fams", names), feat.get(f"{side}_afi_extra", "")).rstrip(
                    "\n"
                )
            )
        return "\n".join(body)

    def group():
        cfg = [f'peer-group-name = "{gname}"']
        if feat.get("gasn") is not None:
            cfg.append(f"peer-as = {feat['gasn']}")
        if desc:
            cfg.append('description = "peer-group"')
        if feat.get("gcfg"):
            cfg.append(feat["gcfg"].rstrip("\n"))
        g = ["[[peer-groups]]", "[peer-groups.config]", *cfg]
        t = feat.get("g_timers", timers)
        if t:
            g.append(timers_text(t).replace("[neighbors", "[peer-groups").rstrip("\n"))
        g += ["[peer-groups.transport.config]", "passive-mode = true"]
        if local:
            g.append(f'local-address = "{addr}"')
        if feat.get("gbody"):
            g.append(feat["gbody"].replace("[neighbors", "[peer-groups").rstrip("\n"))
        g.append(afi_text(names, feat.get("g_afi_extra", ""), "peer-groups").rstrip("\n"))
        return "\n".join(g)

    blocks = [neighbor("x", x), neighbor("a", a)] if rev else [neighbor("a", a), neighbor("x", x)]
    if gname:
        gb = group()
        parts.extend(blocks + [gb] if rev else [gb, *blocks])
    else:
        parts.extend(blocks)
    if feat.get("top"):
        parts.append(feat["top"].rstrip("\n"))
    text = "\n".join(parts) + "\n"
    for k, v in ctx.items():
        text = text.replace("{" + k + "}", v)
    return text


ALL = [(fi, vi) for fi in range(len(FEATURES)) for vi in range(len(VARIANTS))]
IDX = {f["name"]: i for i, f in enumerate(FEATURES)}
FIRST = [(IDX["ibgp-base"], 0), (IDX["ibgp-base"], 1), (IDX["prefix-limit-a2"], 0)]
SPECS = FIRST + [c for c in ALL if c not in FIRST]


def generate(index, addr, a, x, major=None):
    if index < 0 or index >= len(SPECS):
        raise IndexError(f"gobgp scenario index {index} outside 0..{len(SPECS) - 1}")
    fi, vi = SPECS[index]
    feat = FEATURES[fi]
    vname, timers, v6, local, desc, rev = VARIANTS[vi]
    dyn = "203.0.113.0/24" if a.startswith("198.51.100.") else "198.51.100.0/24"
    text = render(feat, timers, v6, local, desc, rev, {"addr": addr, "a": a, "x": x, "dyn": dyn})
    return Case(
        f"gobgp-{index:03d}-{feat['name']}-{vname}",
        text,
        asns=tuple(feat.get("asns", (L, L))),
        password=MD5 if f'auth-password = "{MD5}"' in text else None,
        include=None,
    )
