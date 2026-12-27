"""RFC 8950: negotiation applies to the next hop after export policy."""

from ipaddress import IPv6Address
from struct import pack
from lab import Router, attrs, ip, reflect, wire

CAP5 = b'\x05\x06' + pack('!HHH', 1, 1, 2)


def put_extended(p, route, a):
    nlri = wire._nlri('v4', route, False)
    hop = IPv6Address(a['nh']).packed
    mp = wire._attr(0x80, 14, pack('!HB', *wire.FAMILIES['v4']) + b'\x10' + hop + b'\0' + nlri)
    p.send(wire._update(b'', wire._attributes(a, False) + mp, b''))


def run(rng):
    src, plain, extended, local, fixed = rng.sample(range(11, 40), 5)
    self6 = f'2001:db8:ff::{local:x}'
    explicit = f'203.0.113.{fixed}'
    policy = 'export_policy = [{match_route_type="internal", action="permit", set_next_hop="%s"}]'
    r = Router(1, {n: 'v4 v6' for n in (src, plain, extended, local, fixed)}, {
        local: f'local_ipv6_nexthop = "{self6}"\n' + policy % 'self', fixed: policy % explicit})
    tx = r.peer(src, caps=CAP5)
    receivers = {n: r.peer(n, caps=CAP5 if n == extended else b'')
                 for n in (plain, extended, local, fixed)}
    tag = rng.randrange(1, 220)
    native, mapped = f'2001:db8::{tag:x}', str(IPv6Address(f'::ffff:192.0.2.{tag}'))
    rows = []
    for f, key, hop in [('v4', f'10.{tag}.0.0/24', '192.0.2.1'),
                        ('v4', f'10.{tag}.1.0/24', native),
                        ('v6', f'2001:db8:{tag:x}::/48', mapped)]:
        a = attrs(nh=hop, med=rng.randrange(1000), large=[[65000, tag, src]])
        if f == 'v4' and ':' in hop:
            put_extended(tx, key, a)
        else:
            tx.put(f, key, a)
        rows.append((f, key, reflect(a, src, r)))

    def rewrite(v4, v6=None):
        return [(f, key, a | dict(nh=v4 if f == 'v4' else v6 or a['nh'])) for f, key, a in rows]

    classic = [rows[0], rows[2]]
    receivers[plain].expect(classic, rule='require extended next hop', mutant=rows)
    receivers[extended].expect(rows, rule='RFC 8950', mutant=classic)
    receivers[extended].expect(rows, rule='unchanged next hop', mutant=rewrite(ip(1), self6))
    receivers[local].expect(rewrite(ip(1), self6), rule='next hop self', mutant=classic)
    receivers[fixed].expect(rewrite(explicit), rule='ignore IPv4 action on IPv6',
                            mutant=rewrite(explicit, explicit))
    tx.put('v4', rows[1][1], None)
    receivers[extended].expect(classic)
