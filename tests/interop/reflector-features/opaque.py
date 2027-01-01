"""Opaque BGP-LS and SRv6 VPN attributes pass through unchanged."""
import ipaddress
import struct

from lab import Router, attrs, ip, reflect, wire

FAMILIES = 'ls lsvpn vpn vpn6 v4'
RT = '0002fde800000001'
STRUCTURE = bytes([40, 24, 16, 0, 16, 64])
_t16 = lambda k, v: struct.pack('!HH', k, len(v)) + v
_t8 = lambda k, v: bytes([k]) + struct.pack('!H', len(v)) + v
_rand = lambda rng, n: bytes(rng.randrange(256) for _ in range(n))
_nlri = lambda k, p, rd=b'': struct.pack('!HH', k, len(rd + p)) + rd + p
_opaque_nlri = lambda rng, tag: struct.pack('!BQ', 9, tag) + _rand(rng, rng.randrange(8, 17))
_ls_nh = lambda rng: ip(rng.randrange(20, 40)) if rng.random() < .5 else f'2001:db8:77::{rng.randrange(1, 65535):x}'


def _node(rng, tag):
    local = _t16(512, struct.pack('!I', 65000)) + _t16(514, struct.pack('!I', rng.randrange(1, 1 << 32)))
    local += _t16(515, bytes([10, tag, 0, 1])) + _t16(60000 + rng.randrange(8), _rand(rng, rng.randrange(1, 9)))
    return struct.pack('!BQ', 3, tag) + _t16(256, local)


def _ls_attribute(rng, tag):
    size = rng.randrange(1, 16) if rng.random() < .8 else rng.randrange(260, 340)
    return _t16(1026, f'node-{tag}-{rng.randrange(1000)}'.encode()) + _t16(60000 + rng.randrange(8), _rand(rng, size))


def _srv6_attribute(rng, tag):
    behavior = rng.choice([0x13, 0x12, rng.randrange(0x1000, 0xFFFF)])
    sid = ipaddress.IPv6Address(f'2001:db8:{tag:x}:1::').packed
    info = bytes([rng.randrange(256)]) + sid + bytes([rng.randrange(256)])
    info += struct.pack('!H', behavior) + bytes([rng.randrange(256)]) + _t8(1, STRUCTURE)
    info += _t8(2, _rand(rng, rng.randrange(1, 8)))
    service = bytes([rng.randrange(256)]) + _t8(1, info) + _t8(2, _rand(rng, rng.randrange(1, 8)))
    first, unknown = _t8(5, service), _t8(200 + rng.randrange(8), _rand(rng, rng.randrange(1, 8)))
    duplicate = _t8(5, _rand(rng, rng.choice([rng.randrange(1, 8), 280])))
    order = [first, unknown] if rng.random() < .5 else [unknown, first]
    return b''.join(order + [duplicate])


def _expected_attrs(family, key, a, source, router):
    frame = wire.update(family, [(key, 0)], [], a)
    parsed_f, parsed_key, _, parsed = wire.parse_update(frame[19:], False)[0]
    out, unknown = reflect(parsed, source, router), []
    for flags, code, value in out.get('unknown', ()):
        if code == 29 and family not in ('ls', 'lsvpn'): continue
        flags = 0x80 if code == 29 else (flags & 0xF0) | (0x20 if flags & 0xC0 == 0xC0 else 0)
        unknown.append([flags, code, value])
    out.update(unknown=sorted(unknown)) if unknown else out.pop('unknown', None)
    return parsed_f, parsed_key, out


def _flip(rows, index, code):
    result = list(rows)
    family, key, a = result[index]
    unknown = []
    for flags, attr_code, value in a.get('unknown', ()):
        if attr_code == code: value = value[:-2] + ('00' if not value.endswith('00') else 'ff')
        unknown.append([flags, attr_code, value])
    result[index] = (family, key, a | {'unknown': unknown})
    return result


def run(rng):
    peers = [11, 12, 13]
    source_no, *receiver_nos = rng.sample(peers, len(peers))
    router = Router(1, {n: FAMILIES for n in peers})
    links = {n: router.peer(n) for n in peers}
    source, tag = links[source_no], rng.randrange(1, 220)
    rd1, rd2, routes, marks = *rng.sample(range(1, 200), 2), [], {}
    for family, rd in (('ls', b''), ('lsvpn', struct.pack('!HHI', 0, 65000, rd1))):
        for kind, payload in ((1, _node(rng, tag)), (5, _opaque_nlri(rng, tag))):
            key = _nlri(kind, payload, rd).hex()
            a = attrs(origin=rng.randrange(3), med=rng.randrange(1, 500), nh=_ls_nh(rng),
                      unknown=[[0x80, 29, _ls_attribute(rng, tag).hex()]])
            marks[f'{family}-{kind}'] = len(routes)
            routes.append((family, key, a))
    for family, rd, prefix, nh in (
            ('vpn', rd1, f'10.{tag}.{rng.randrange(1, 250)}.0/24', ip(rng.randrange(20, 40))),
            ('vpn6', rd2, f'2001:db8:{tag:x}:{rng.randrange(1, 65535):x}::/64',
             f'2001:db8:66::{rng.randrange(1, 65535):x}')):
        label = rng.randrange(1, 65536) << 4
        key = f'65000:{rd}|{label}|{prefix}'
        a = attrs(origin=rng.randrange(3), med=rng.randrange(1, 500), nh=nh, ext=[RT],
                  unknown=[[rng.choice([0xC0, 0xE0]), 40, _srv6_attribute(rng, tag).hex()]])
        marks[family] = len(routes)
        routes.append((family, key, a))
    # FRR uSID DT6, DT4 and DT46. Check the exact value bytes and label,
    # not the local endpoint behavior used by a receiving PE.
    for code in (62, 63, 64):
        family = "vpn6" if code == 62 else "vpn"
        prefix = "2001:db8:62::/64" if code == 62 else f"192.0.{code}.0/24"
        key = f"65000:{200 + code}|16|{prefix}"
        sid = bytes.fromhex(f"0500220001001e00fd0000020002000000000000000000000000{code:02x}00010006201010001030")
        nh = "2001:db8:66::1" if code == 62 else ip(21)
        routes.append((family, key, attrs(nh=nh, ext=[RT], unknown=[[0xC0, 40, sid.hex()]])))
    v4_attrs = attrs(origin=rng.randrange(3), nh=ip(rng.randrange(20, 40)),
                     unknown=[[0x80, 29, _ls_attribute(rng, tag).hex()]])
    marks['v4'] = len(routes)
    routes.append(('v4', f'10.{tag}.{rng.randrange(1, 250)}.0/24', v4_attrs))
    for family, key, a in routes: source.put(family, key, a)
    expected = [_expected_attrs(f, k, a, source_no, router) for f, k, a in routes]
    primary, other = (links[n] for n in receiver_nos)
    primary.expect(expected, rule='opaque.bgpls-attribute', mutant=_flip(expected, marks['ls-1'], 29))
    unknown_nlri = [r for i, r in enumerate(expected) if i != marks['ls-5']]
    primary.expect(expected, rule='opaque.bgpls-unknown-nlri', mutant=unknown_nlri)
    primary.expect(expected, rule='opaque.srv6-prefix-sid', mutant=_flip(expected, marks['vpn'], 40))
    v4_row = expected[marks['v4']]
    leaked = v4_row[2] | {'unknown': [[0x80, 29, v4_attrs['unknown'][0][2]]]}
    leaked_v4 = [(f, k, leaked if i == marks['v4'] else a) for i, (f, k, a) in enumerate(expected)]
    primary.expect(expected, rule='opaque.bgpls-family-filter', mutant=leaked_v4)
    other.expect(expected)
