"""Handwritten BIRD 2 route-server policy for the exchange cases."""

from cases import RS, host, server

HEAD = """log stderr all;
router id {id};
roa{v} table RPKI;
ipv{v} table master{v} {{ sorted on; }};
protocol device {{ }}
protocol static {{
    roa{v} {{ table RPKI; }};
{roas}
}}
function marked() -> bool {{
    return {ar} && ((65535, 666) ~ bgp_community || (60001, 666) ~ bgp_community
        || (60001, 666, 0) ~ bgp_large_community || (rt, 60001, 666) ~ bgp_ext_community);
}}
function copies(int n) {{
    if n >= 1 then bgp_path.prepend(bgp_path.first);
    if n >= 2 then bgp_path.prepend(bgp_path.first);
    if n >= 3 then bgp_path.prepend(bgp_path.first);
}}
function requested(int asn) -> int {{
    if ({rs}, 103, asn) ~ bgp_large_community then return 3;
    if ({rs}, 102, asn) ~ bgp_large_community then return 2;
    if ({rs}, 101, asn) ~ bgp_large_community then return 1;
    return 0;
}}
function hygiene(int asn; ip hop) -> bool {{
    if net.len > {longest} && !marked() then return false;
    if {bogon} then return false;
    if bgp_path.first != asn || bgp_path ~ [ {rs}, 174, 3356 ] then return false;
    if bgp_next_hop != hop then return false;
    # Built-in checks would drop these before the received-prefix limit counts them.
    if defined(bgp_otc) || bgp_path.last != bgp_path.last_nonaggregated then return false;
    if bgp_path.len > {hops} then return false;
    if {ar} && (net.len < {shortest}
        || bgp_path ~ [ 0, 23456, 64496..65551, 4200000000..4294967295 ]) then return false;
    preference = 100;
    if roa_check(RPKI) = ROA_VALID then preference = 120;
    if roa_check(RPKI) = ROA_UNKNOWN then preference = 110;
    return true;
}}
"""

MEMBER = """filter import{n} {{
    if !hygiene({asn}, {ip}) then reject;
    {inbound}
    if marked() then {{
        if {origin} && {covered} then accept;
        reject;
    }}
    if roa_check(RPKI) = ROA_INVALID then reject;
    if {open} then accept;
    if {origin} && ({listed} || ({ixp} && roa_check(RPKI) = ROA_VALID)) then accept;
    reject;
}}
filter export{n} {{
    {outbound}
    if (65535, 65282) ~ bgp_community || ({ixp} && (65535, 65281) ~ bgp_community) then reject;
    if marked() && !{blackholes} then reject;
    if {deny} || ({rs}, 0, {asn}) ~ bgp_large_community then reject;
    if ((0, {rs}) ~ bgp_community || ({rs}, 0, 0) ~ bgp_large_community)
        && !({permit} || ({rs}, 1, {asn}) ~ bgp_large_community) then reject;
    bgp_otc = {rs};
    if requested({asn}) > 0 then copies(requested({asn})); else copies(requested(0));
    if marked() then {{
        bgp_large_community.delete([(60001, 666, 0)]);
        bgp_ext_community.delete([(rt, 60001, 666)]);
        bgp_community.delete([(60001, 666)]);
        bgp_community.add((65535, 666));
    }}
    bgp_community.delete([(0, *), ({rs}, *)]);
    bgp_large_community.delete([{scrub}]);
    accept;
}}
protocol bgp m{n} {{
    local {local} port 1179 as {rs};
    neighbor {ip} as {asn};
    rs client;
    passive on;
    direct;
    connect delay time 0;
    error wait time 0, 0;
    med metric on;
    allow local as 1;
    allow as sets on;
    interpret communities off;
    ipv{v} {{
        import keep filtered {keep};
        {limit};
        import filter import{n};
        export filter export{n};
        next hop keep on;
        {selection}
    }};
}}
"""


def flag(value):
    return str(value).lower()


# What IXP Manager's own template lists.
MARTIANS = {
    4: '0.0.0.0/32-, 0.0.0.0/0{0,7}, 10.0.0.0/8+, 100.64.0.0/10+, 127.0.0.0/8+, 169.254.0.0/16+, 172.16.0.0/12+,'
       ' 192.0.0.0/24+, 192.0.2.0/24+, 192.168.0.0/16+, 198.18.0.0/15+, 198.51.100.0/24+, 203.0.113.0/24+,'
       ' 224.0.0.0/4+, 240.0.0.0/4+',
    6: '::/0, 0000::/8+, 0200::/7+, 3ffe::/16+, 2001:db8::/32+, 2002:e000::/20+, 2002:7f00::/24+, 2002:0000::/24+,'
       ' 2002:ff00::/24+, 2002:0a00::/24+, 2002:ac10::/28+, 2002:c0a8::/32+, fc00::/7+, fe80::/10+, fec0::/10+,'
       ' ff00::/8+',
}


def prefix_set(prefixes, suffix=''):
    return 'net ~ [ ' + ', '.join(p + suffix for p in sorted(prefixes)) + ' ]'


def render(c):
    if getattr(c, 'event', None) in ('dual', 'extended'):
        from dual2 import bird_render
        return bird_render(c)
    shared = dict(v=c.v, rs=RS, ar=flag(not c.ixp), ixp=flag(c.ixp), local=server(c.v))
    text = HEAD.format(
        id=server(4), roas='\n'.join(f'    route {p} max {n} as {asn};' for p, n, asn in sorted(c.roas)),
        hops=64 if c.ixp else 32, shortest=(8, 12)[c.v == 6], longest=(24, 48)[c.v == 6],
        bogon=f'net ~ [ {MARTIANS[c.v]} ]' if c.ixp else
        ('net ~ [ 10.0.0.0/8+ ]', '!(net ~ [ 2000::/3+ ])')[c.v == 6], **shared)
    if hasattr(c, 'bird_header'):
        text += c.bird_header(c)
    for m in c.members:
        short, longer = m.asn < 65536, '+' if c.longer else ''
        inbound, outbound = c.bird(c, m) if hasattr(c, 'bird') else ('', '')
        text += MEMBER.format(
            n=host(m.ip), asn=m.asn, ip=m.ip, blackholes=flag(m.blackholes),
            inbound=inbound, outbound=outbound,
            selection='add paths tx;' if hasattr(m, 'cap') else 'secondary on;',
            origin=f'bgp_path.last ~ [ {", ".join(map(str, sorted(m.origins)))} ]',
            open=flag(c.ixp and m.open),
            listed='true' if m.open else prefix_set(m.prefixes, longer),
            covered=prefix_set(m.prefixes, '+'),
            deny=f'(0, {m.asn}) ~ bgp_community' if short else 'false',
            permit=f'({RS}, {m.asn}) ~ bgp_community' if short else 'false',
            scrub=f'({RS}, *, *)' if c.ixp else ', '.join(f'({RS}, {n}, *)' for n in (0, 1, 101, 102, 103)),
            limit=f'{"receive" if c.received else "import"} limit {m.limit}'
            f' action {"block" if c.block else "disable"}', keep=('off', 'on')[c.received], **shared)
    return text
