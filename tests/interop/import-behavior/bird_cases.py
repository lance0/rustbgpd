"""BIRD 2.19.3 and 3.3.3 config cases for import-behavior comparisons.

Sources: BIRD 2.19.3 User's Guide (https://bird.nic.cz/doc/bird-2.19.3.html)
and BIRD 3.3.2 User's Guide (https://bird.nic.cz/doc/bird-3.3.2.html); forms
are accepted by both 2.19.3 and 3.3.3.  Thirty named features are combined
with five template/neighbor layouts.  Static a/x BGP peers, protocol device,
`direct;` in every BGP instance, local AS 65000, router ID 10.254.0.1.
"""

from cases import Case

SECRET = "bird-case-secret-7"
IE = ("import all", "export all")
LAYOUTS = ("direct", "shared", "chain", "split", "unused")


def block(header, statements):
    body = "\n".join(s if s.endswith(";") else s + ";" for s in statements)
    if not body:
        return f"{header} {{ }}"
    return f"{header} {{\n  " + body.replace("\n", "\n  ") + "\n}"


def channels(options):
    return [block(family, statements) + ";" for family, statements in options.items()]


def _features():
    features = []

    def F(label, **kw):
        features.append(dict(label=label, **kw))

    F("simple-ibgp", tm=None, x=("rr client",))
    F("rr-explicit-timers", tm=(30, 10), x=("rr client",))
    F("prefix-limit-2-a", a_ch={"ipv4": IE + ("import limit 2",)}, x=("rr client",))
    F("ebgp-a", asns=(65101, 65000), x=("rr client",))
    F("ebgp-x", asns=(65000, 65102))
    F("ebgp-both", asns=(65101, 65102))
    F("keepalive-1-no-hold", tm=None, a=("keepalive time 1",), x=("rr client",))
    F(
        "template-keepalive-protocol-hold",
        tm=None,
        base=("keepalive time 10",),
        a=("hold time 90",),
        x=("hold time 90", "rr client"),
    )
    F("password-alone-a", asns=(65101, 65000), auth="password", x=("rr client",))
    F("auth-md5-a", asns=(65101, 65000), auth="md5", x=("rr client",))
    F(
        "allow-local-as",
        asns=(65101, 65102),
        a=("allow local as 2", "allow bgp_local_pref on", "allow bgp_med on"),
        x=("allow local as 2",),
    )
    F("rr-cluster-client", a=("rr client",), x=("rr client", "rr cluster id 10.254.0.99"))
    rsa = ("rs client", "enforce first as off", "local role rs_server")
    F("rs-basic", asns=(65101, 65102), a=rsa, x=rsa)
    F(
        "rs-secondary",
        asns=(65101, 65102),
        a=rsa,
        x=rsa,
        top="ipv4 table rs4 { sorted on; };",
        ch={"ipv4": ("table rs4", "secondary on") + IE},
    )
    F(
        "next-hop-addpath",
        x=("rr client",),
        ch={"ipv4": IE + ("next hop self ibgp", "add paths on")},
    )
    F(
        "next-hop-keep-gr",
        x=(
            "rr client",
            "graceful restart on",
            "long lived graceful restart on",
            "long lived stale time 300",
        ),
        a=("graceful restart on", "long lived graceful restart on", "long lived stale time 300"),
        ch={"ipv4": IE + ("next hop keep on",)},
    )
    F("multihop-ttl", asns=(65101, 65000), a=("multihop 2", "ttl security off"), x=("rr client",))
    F("ttl-security-on", asns=(65101, 65000), a=("ttl security on", "multihop 2"), x=("rr client",))
    F(
        "refresh-disable",
        a=("enable route refresh off",),
        x=("rr client", "enable enhanced route refresh off", "disable after error on"),
    )
    F(
        "soft-reconfig",
        x=("rr client",),
        a_ch={"ipv4": IE + ("import table on",)},
        x_ch={"ipv4": IE + ("export table on",)},
    )
    F(
        "dual-stack-mandatory",
        fams=("ipv4", "ipv6"),
        ch={"ipv4": IE + ("mandatory on",)},
        x=("rr client",),
    )
    F("ipv6-only", fams=("ipv6",), x=("rr client",))
    F("no-channel", fams=(), x=("rr client",))
    F("empty-channel", ch={"ipv4": ()}, x=("rr client",))
    F("import-only-channel", ch={"ipv4": ("import all",)}, x=("rr client",))
    F(
        "prefix-limit-inherit",
        ch={"ipv4": IE + ("import limit 1 action block",)},
        a_ch={"ipv4": ("import limit 3 action warn",)},
        x=("rr client",),
    )
    F(
        "limit-restart-receive",
        a_ch={"ipv4": IE + ("import limit 3 action restart", "receive limit 5 action block")},
        x=("rr client",),
    )
    F(
        "policy-rpki-filters",
        top="roa4 table rpki4; protocol rpki rpki1 { roa4 { table rpki4; }; remote 127.0.0.1 port 3323; "
        "retry 600; refresh 3600; expire 7200; } "
        "define CUSTOMER_NETS = [ 10.1.0.0/16{16,24} ]; define CUSTOMER_ASNS = [ 64496, 64497 ]; "
        "define LOCAL_MED = 31; function allowed(int peer_asn) -> bool { if peer_asn = 64496 then return true; "
        "return false; } filter in_policy { if roa_check(rpki4) = ROA_INVALID then reject; "
        "if net ~ CUSTOMER_NETS && bgp_path ~ CUSTOMER_ASNS && bgp_community ~ [(64512, 700)] && "
        "allowed(bgp_path.last) then accept; reject; } "
        "filter out_policy { bgp_community.add((64512, 701)); bgp_med = LOCAL_MED; accept; }",
        ch={"ipv4": ("import filter in_policy", "export filter out_policy")},
        x=("rr client",),
    )
    F(
        "static-remove-private",
        asns=(65101, 65102),
        top="filter scrub_private { bgp_path = bgp_path.delete([ 64512..65535 ]); accept; } "
        "protocol static static_networks { ipv4; route 0.0.0.0/0 blackhole; "
        "route 198.51.100.0/24 blackhole; route 203.0.113.0/24 blackhole { "
        "bgp_community.add((64512, 700)); bgp_med = 31; }; }",
        ch={"ipv4": ("import all", "export filter scrub_private")},
    )
    F(
        "include-shutdown-listen",
        inc="define INC_MED = 77;\nfilter inc_ok { bgp_med = INC_MED; accept; }\n",
        ch={"ipv4": ("import all", "export filter inc_ok")},
        a=("disabled",),
        x=("rr client",),
        post="protocol bgp dyn_range {\n  local as 65000;\n  direct;\n  passive on;\n"
        "  neighbor range 198.51.100.0/24 as 65105;\n  ipv4 { import all; export all; };\n}",
    )
    return features


# Start the short run with ordinary reflection, explicit timers and a hard limit.
FEATURES = _features()
PLAN = [(feature, "direct") for feature in FEATURES[:3]]
PLAN += [
    (feature, layout)
    for feature in FEATURES
    for layout in LAYOUTS
    if layout != "direct" or feature not in FEATURES[:3]
]


def generate(index, addr, a, x, major=None):
    feature, layout = PLAN[index]
    asns = feature.get("asns", (65000, 65000))
    common = ["local as 65000", "passive on", "direct"]
    timers = feature.get("tm", (90, 30))
    if timers:
        hold, keepalive = timers
        common.extend([f"hold time {hold}", f"keepalive time {keepalive}"])
    common.extend(feature.get("base", ()))
    families = {family: IE for family in feature.get("fams", ("ipv4",))}
    families.update(feature.get("ch", {}))
    parts = ["log stderr all;\nrouter id 10.254.0.1;"]
    include = feature.get("inc")
    if include:
        parts.append('include "/config/extra.conf";')
    parts.append("protocol device { scan time 10; }")
    if "top" in feature:
        parts.append(feature["top"])
    if layout in ("shared", "chain", "unused"):
        parts.append(block("template bgp peers", common + channels(families)))
    for name, ip, asn in zip(("a", "x"), (a, x), asns, strict=True):
        header = f"protocol bgp {name}"
        statements = [f"neighbor {ip} as {asn}"]
        overrides = feature.get(name + "_ch", {})
        if layout in ("direct", "unused"):
            statements.extend(common)
            overrides = families | overrides
        elif layout == "shared":
            header += " from peers"
        else:
            template = f"template bgp peer_{name}"
            if layout == "chain":
                parts.append(block(template + " from peers", []))
            else:
                parts.append(block(template, common + channels(families)))
            header += f" from peer_{name}"
        statements.extend(feature.get(name, ()))
        if name == "a" and "auth" in feature:
            if feature["auth"] == "md5":
                statements.append("authentication md5")
            statements.append(f'password "{SECRET}"')
        parts.append(block(header, statements + channels(overrides)))
    if "post" in feature:
        parts.append(feature["post"])
    return Case(
        f"bird{major}-{feature['label']}-{layout}",
        "\n\n".join(parts) + "\n",
        asns,
        SECRET if "auth" in feature else None,
        include,
    )
