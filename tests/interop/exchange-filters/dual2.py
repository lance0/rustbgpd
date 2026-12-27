"""Separate sessions for each family, including two addresses of one AS."""

from cases import Member, RS, host, server
from features import add, net


def configure(c, data):
    data['list_ip_vers'] = [4, 6]
    data['cfg']['blackhole_filtering']['policy_ipv6'] = 'propagate-unchanged'
    for m, client in zip(c.members, data['clients']):
        if ':' in m.ip:
            limits = client['cfg']['filtering']['max_prefix']
            limits.update(limit_ipv4=0, limit_ipv6=m.limit)


def export(c, target, route, out, prefix):
    return out if (':' in target.ip) == (':' in prefix) else None


def history(c, rng):
    c.v = 4
    a, b, d, e = c.members
    b.asn = a.asn
    c.members.append(Member(server(6, 15), e.asn, set(), set(), False))
    c.routes.clear()
    for i, m in enumerate(c.members, 1):
        m.ip = server(4 if i < 4 else 6, 10 + i)
        m.destination = 3 if i in (2, 5) else 1
        m.origins, m.prefixes = set(), set()
        c.routes[m.ip] = {}
        add(c, m, net(c, i) if i < 4 else f'2600:1400:{i}::/48')
    p, q = net(c, rng.randint(10, 200)), '2600:1500:1::/48'
    f = c.members[-1]
    for m, prefix, med in ((a, p, 10), (b, p, 20), (d, p, 30), (e, q, 10), (f, q, 20)):
        add(c, m, prefix, med=med)
    yield 'initial', ()
    for m, prefix in ((b, p), (f, q)):
        c.routes[m.ip][prefix]['med'] = 5
        yield 'update', (m.ip,)
    b.prefixes.remove(p)
    f.prefixes.remove(q)
    yield 'dual-filters', ()


def bird_render(c):
    """Only exact registrations and ordinary routes in the two dual-stack scenarios."""
    text = f'router id {server(4)}; protocol device {{ }}\n'
    text += 'ipv4 table master4 { sorted on; }; ipv6 table master6 { sorted on; };\n'
    for m in c.members:
        family = 6 if ':' in m.ip else 4
        local = server(family, getattr(m, 'destination', 1))
        text += f'''protocol bgp m{host(m.ip)} {{
    local {local} port 1179 as {RS}; neighbor {m.ip} as {m.asn};
    rs client; passive on; direct; connect delay time 0; med metric on;
'''
        for v in ((4, 6) if hasattr(c, 'enhe') else (family,)):
            prefixes = sorted(p for p in m.prefixes if (':' in p) == (v == 6))
            guard = 'net ~ [ ' + ', '.join(prefixes) + ' ]' if prefixes else 'false'
            extended = v == 4 and family == 6
            channel = 'extended next hop on;' if extended else ''
            deny = 'reject;' if extended and m.ip not in c.enhe else ''
            text += f'''    ipv{v} {{ {channel}
        import filter {{ if bgp_next_hop = {m.ip} && {guard} then accept; reject; }};
        export filter {{ {deny} bgp_otc = {RS}; accept; }};
        next hop keep on; secondary on;
    }};
'''
        text += '}\n'
    return text
