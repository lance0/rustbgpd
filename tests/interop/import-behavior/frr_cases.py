"""FRR 10.7.1 configs for the import-behavior comparison.

Forms follow the FRR 10.7 user guide and bgpd command table:
https://github.com/FRRouting/frr/blob/stable/10.7/doc/user/bgp.rst
https://github.com/FRRouting/frr/blob/stable/10.7/bgpd/bgp_vty.c
Standalone bgpd: `bgpd -S -Z -n -f FILE`; peers are passive so lab speakers
connect inbound, and external sessions bypass the connected-route check.
"""

from cases import Case

PASSWORD = "frr-import-md5"


def _pl():
    return [
        "ip prefix-list PL seq 5 deny 10.1.4.0/24",
        "ip prefix-list PL seq 10 permit 10.1.0.0/16 le 24",
        "!",
    ]


def _rm(match=(), sets=()):
    return (
        ["route-map RM permit 10"]
        + [f" match {m}" for m in match]
        + [f" set {s}" for s in sets]
        + ["exit", "!"]
    )


_LAYOUTS = [
    {
        "label": "ibgp-default-v4",
        "asns": (65000, 65000),
        "no_default": False,
        "globals": [],
        "act4": [],
        "act6": ["neighbor {a} activate", "neighbor {x} activate"],
        "peers": [
            " neighbor {a} remote-as 65000",
            " neighbor {a} passive",
            " neighbor {a} update-source {addr}",
            " neighbor {x} remote-as 65000",
            " neighbor {x} passive",
            " neighbor {x} update-source {addr}",
        ],
        "af_extra": [],
        "rr_x": True,
    },
    {
        "label": "ibgp-explicit-v4",
        "asns": (65000, 65000),
        "no_default": True,
        "globals": [],
        "act4": ["neighbor {a} activate", "neighbor {x} activate"],
        "act6": ["neighbor {a} activate", "neighbor {x} activate"],
        "peers": [
            " neighbor {a} remote-as 65000",
            " neighbor {a} passive",
            " neighbor {a} update-source {addr}",
            " neighbor {x} remote-as 65000",
            " neighbor {x} passive",
            " neighbor {x} update-source {addr}",
        ],
        "af_extra": [],
        "rr_x": True,
    },
    {
        "label": "ibgp-group",
        "asns": (65000, 65000),
        "no_default": True,
        "globals": [],
        "act4": ["neighbor G activate"],
        "act6": ["neighbor G activate"],
        "peers": [
            " neighbor G peer-group",
            " neighbor G remote-as 65000",
            " neighbor G timers 30 90",
            " neighbor {a} peer-group G",
            " neighbor {a} passive",
            " neighbor {a} update-source {addr}",
            " neighbor {x} peer-group G",
            " neighbor {x} passive",
            " neighbor {x} update-source {addr}",
        ],
        "af_extra": ["neighbor G maximum-prefix 2 warning-only"],
        "rr_x": True,
    },
    {
        "label": "ibgp-group-order",
        "asns": (65000, 65000),
        "no_default": True,
        "globals": [],
        "act4": ["neighbor G activate"],
        "act6": ["neighbor G activate"],
        "peers": [
            " neighbor G peer-group",
            " neighbor G remote-as 65000",
            " neighbor G timers 30 90",
            " neighbor {a} remote-as 65000",
            " neighbor {a} passive",
            " neighbor {a} update-source {addr}",
            " neighbor {a} timers 20 60",
            " neighbor {a} peer-group G",
            " neighbor {x} peer-group G",
            " neighbor {x} passive",
            " neighbor {x} update-source {addr}",
        ],
        "af_extra": ["neighbor G maximum-prefix 50"],
        "rr_x": True,
    },
    {
        "label": "ebgp-injector",
        "asns": (64501, 65000),
        "no_default": True,
        "globals": ["bgp disable-ebgp-connected-route-check", "no bgp ebgp-requires-policy"],
        "act4": ["neighbor {a} activate", "neighbor {x} activate"],
        "act6": ["neighbor {a} activate", "neighbor {x} activate"],
        "peers": [
            " neighbor {a} remote-as 64501",
            " neighbor {a} passive",
            " neighbor {a} update-source {addr}",
            " neighbor {a} advertisement-interval 0",
            " neighbor {x} remote-as 65000",
            " neighbor {x} passive",
            " neighbor {x} update-source {addr}",
        ],
        "af_extra": [],
        "rr_x": False,
    },
    {
        "label": "rs-external",
        "asns": (65101, 65102),
        "no_default": True,
        "globals": ["bgp disable-ebgp-connected-route-check", "no bgp ebgp-requires-policy"],
        "act4": ["neighbor {a} activate", "neighbor {x} activate"],
        "act6": ["neighbor {a} activate", "neighbor {x} activate"],
        "peers": [
            " neighbor {a} remote-as 65101",
            " neighbor {a} passive",
            " neighbor {a} update-source {addr}",
            " neighbor {a} advertisement-interval 0",
            " neighbor {x} remote-as 65102",
            " neighbor {x} passive",
            " neighbor {x} update-source {addr}",
            " neighbor {x} advertisement-interval 0",
        ],
        "af_extra": ["neighbor {a} route-server-client", "neighbor {x} route-server-client"],
        "rr_x": False,
    },
]

_FEATURES = [
    ("base", {}),
    ("timers-bgp", {"globals": ["timers bgp 30 90"]}),
    ("peer-timers", {"a_top": ["timers 10 30"], "x_top": ["timers 10 30"]}),
    ("password-a", {"a_top": [f"password {PASSWORD}"], "password": True}),
    ("shutdown-x", {"x_top": ["shutdown message maintenance"]}),
    ("ttl-security", {"a_top": ["ttl-security hops 1"], "ext_only": True}),
    ("ebgp-multihop", {"a_top": ["ebgp-multihop 2"], "ext_only": True}),
    ("cluster-id", {"globals": ["bgp cluster-id 10.254.0.99"]}),
    ("rr-both", {"af_extra": ["neighbor {a} route-reflector-client"], "ibgp_only": True}),
    ("next-hop-self", {"x_af": ["next-hop-self"]}),
    ("remove-private-as", {"a_af": ["remove-private-AS"], "ext_only": True}),
    ("allowas-in", {"a_af": ["allowas-in 1"], "ext_only": True}),
    ("limit-2", {"a_af": ["maximum-prefix 2"]}),
    ("limit-threshold", {"a_af": ["maximum-prefix 2 75 warning-only"]}),
    ("limit-restart", {"a_af": ["maximum-prefix 2 restart 5"]}),
    ("limit-force", {"a_af": ["maximum-prefix 2 force", "soft-reconfiguration inbound"]}),
    ("addpath", {"a_af": ["addpath-tx-all-paths"], "x_af": ["addpath-rx-paths-limit 8"]}),
    (
        "soft-reconfig",
        {"a_af": ["soft-reconfiguration inbound"], "x_af": ["soft-reconfiguration inbound"]},
    ),
    ("default-originate", {"x_af": ["default-originate"]}),
    (
        "graceful-restart",
        {
            "globals": [
                "bgp graceful-restart",
                "bgp graceful-restart restart-time 30",
                "bgp graceful-restart stalepath-time 60",
            ]
        },
    ),
    (
        "llgr-disabled",
        {
            "globals": [
                "bgp graceful-restart-disable",
                "bgp long-lived-graceful-restart stale-time 90",
            ]
        },
    ),
    ("prefix-list", {"pre": _pl(), "x_af": ["prefix-list PL out"]}),
    (
        "route-map",
        {
            "pre": _pl()
            + _rm(match=("ip address prefix-list PL",), sets=("local-preference 200",)),
            "x_af": ["route-map RM out"],
        },
    ),
    (
        "as-path-list",
        {
            "pre": ["bgp as-path access-list ASL permit _64496_", "!"],
            "x_af": ["filter-list ASL out"],
        },
    ),
    (
        "communities",
        {
            "pre": [
                "bgp community-list standard CL permit 64512:700",
                "bgp large-community-list standard LCL permit 64512:700:1",
                "bgp extcommunity-list standard ECL permit rt 65000:100",
                "!",
            ]
            + _rm(match=("community CL",), sets=("local-preference 200",)),
            "x_af": ["route-map RM out"],
        },
    ),
    (
        "static-network",
        {"globals": ["no bgp network import-check"], "af_raw": ["network 10.254.0.0/24"]},
    ),
    ("listen-range", {"listen": True}),
    ("af-v6", {"mode": "v6"}),
    ("af-v6-only", {"mode": "v6only"}),
    ("af-off", {"mode": "off"}),
]


def _render(i, addr, a, x, layout, feat):
    f = feat[1]
    mode = f.get("mode")
    globals_ = list(layout["globals"])
    if layout["no_default"] or mode in ("v6only", "off"):
        if "no bgp default ipv4-unicast" not in globals_:
            globals_.insert(0, "no bgp default ipv4-unicast")
    globals_ += f.get("globals", [])
    body = [f" {g}" for g in globals_]
    body += [l.format(addr=addr, a=a, x=x) for l in layout["peers"]]
    for t in f.get("a_top", ()):
        body.append(f" neighbor {a} {t}")
    for t in f.get("x_top", ()):
        body.append(f" neighbor {x} {t}")
    if layout["label"] == "ibgp-explicit-v4" and mode == "v6only":
        body.append(f" neighbor {a} timers 10 30")
    if layout["label"] == "rs-external" and feat[0] == "base":
        body.append(f" neighbor {a} local-role rs-server strict-mode")
    if f.get("listen"):
        body += [
            " neighbor DYN peer-group",
            " neighbor DYN remote-as 65150",
            " bgp listen limit 200",
            " bgp listen range 192.0.2.0/25 peer-group DYN",
        ]
    body.append(" !")

    def af_block(fam, act):
        lines = [l.format(a=a, x=x) for l in act]
        if layout["rr_x"]:
            lines.append(f"neighbor {x} route-reflector-client")
        lines += [l.format(a=a, x=x) for l in layout["af_extra"]]
        lines += [l.format(a=a, x=x) for l in f.get("af_extra", ())]
        lines += [f"neighbor {a} {t}" for t in f.get("a_af", ())]
        lines += [f"neighbor {x} {t}" for t in f.get("x_af", ())]
        lines += list(f.get("af_raw", ()))
        body.extend(
            [f" address-family {fam}"] + [f"  {l}" for l in lines] + [" exit-address-family", " !"]
        )

    if mode == "v6":
        af_block("ipv4 unicast", layout["act4"])
        af_block("ipv6 unicast", layout["act6"])
    elif mode == "v6only":
        af_block("ipv6 unicast", layout["act6"])
    elif mode != "off":
        af_block("ipv4 unicast", layout["act4"])
    lines = [
        "frr version 10.7.1",
        "frr defaults traditional",
        f"hostname import-frr-{i}",
        "log stdout informational",
    ]
    if f.get("pre"):
        lines += ["!"] + list(f["pre"])
    lines += ["router bgp 65000", " bgp router-id 10.254.0.1"] + body + ["exit"]
    return Case(
        label=f"frr-{i:03d}-{layout['label']}-{feat[0]}",
        text="\n".join(lines) + "\n",
        asns=layout["asns"],
        password=PASSWORD if f.get("password") else None,
        include=None,
    )


def _plan():
    plan = []
    for k, layout in enumerate(_LAYOUTS):
        ext = not layout["label"].startswith("ibgp")
        app = [
            (n, f)
            for n, f in _FEATURES
            if (not f.get("ext_only") or ext) and (not f.get("ibgp_only") or not ext)
        ]
        if k == 0:
            first = ("base", "timers-bgp", "limit-2")
            features = dict(app)
            features["limit-2"] = {"a_top": ["maximum-prefix 2"]}
            chosen = [(name, features[name]) for name in first]
            chosen += [(n, f) for n, f in app if n not in first][:22]
        else:
            start = {1: 4, 2: 8, 3: 12, 4: 7, 5: 15}[k] % len(app)
            chosen = [app[(start + j) % len(app)] for j in range(25)]
        plan += [(layout, nf) for nf in chosen]
    return plan


PLAN = _plan()


def ipv6_transport(index):
    return PLAN[index][1][1].get("mode") in ("v6", "v6only")


def generate(index, addr, a, x, major=None):
    layout, feat = PLAN[index]
    return _render(index, addr, a, x, layout, feat)
