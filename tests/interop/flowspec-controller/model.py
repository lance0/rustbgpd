"""Generated subset of the API grammar and RFC 8955/8956/10085 encodings."""

from ipaddress import ip_address, ip_network
from struct import pack

import rustbgpd_pb2 as pb


def rule(i, variant=0):
    family = (3, 4, 13, 14)[i % 4]
    v6, vpn = family in (4, 14), family >= 13
    q, t = divmod(i // 4, 8)
    net = f'2001:db8:{q:x}::/48' if v6 else f'198.51.{100 + q}.0/24'
    if v6 and t in (2, 3):
        net = '::1234:5678:9a00:0/104'
    elif t == 4:
        net = '2001:db8::/32' if v6 else '198.51.0.0/16'
    r = pb.AddFlowSpecRequest(afi_safi=family, communities=[64512 << 16 | (1 + variant)])
    r.components.add(type=1, prefix=str(ip_network(net)), offset=65 if v6 and t == 3 else 0)
    if t in (1, 5, 7):
        r.components.add(type=2, prefix='2001:db8:1::/48' if v6 else '203.0.113.0/24')
    fields = {
        0: {}, 1: {3: '==6', 4: '==443', 5: '==443', 6: '>=1024 & <=65535'},
        2: {3: '==58' if v6 else '==1', 7: '==128' if v6 else '==8', 8: f'=={q}'},
        3: {4: f'=={8000+q}', 9: '0x0012/any & !0x0004/match', 10: '>=64 & <=1500', 11: '==46'},
        4: {4: f'=={8000+q}', 5: '>=1024 & <=65535', 12: '0x0004/any & !0x0008/match'},
        5: {3: '==17', 5: '==53', 11: f'=={q}'}, 6: {4: f'=={30000+q}'}, 7: {3: '==17', 5: '==123'},
    }[t]
    if v6 and t in (5, 7):
        fields[13] = f'=={100000+q}'
    for code, value in fields.items():
        r.components.add(type=code, value=value)
    if t in (0, 2, 5) or variant:
        r.actions.add().traffic_rate.rate = 1000 if variant else (0 if t == 0 else 2500)
    if t in (1, 7):
        r.actions.add().traffic_rate_packets.rate = 5000
    if t in (1, 2, 5, 7):
        r.actions.add(traffic_action=dict(sample=t in (2, 7), terminal=t in (5, 7)))
        r.actions.add().traffic_marking.dscp = 46
    if t in (3, 4):
        for rt in (('64512:100', '192.0.2.10:200') if t == 3 else ('70000:300', '0.64512:400')):
            r.actions.add().redirect.route_target = rt
        r.actions.add(redirect_ip=dict(address='2001:db8::50' if v6 else '192.0.2.50', copy=t == 4))
    if vpn:
        r.rd = ('64512:40', '192.0.2.1:40', '70000:40', '0x00020000fde80028')[t // 2]
        if t != 6:
            r.route_targets.append(('64512:777', '192.0.2.10:777', '70000:777', '0.64512:779')[t // 2])
    if t == 6:
        raw = 0x0002fc000000030a if vpn else 0x4000000000000001
        r.extended_communities.extend([raw, 0x4000000000000002, raw])
        r.ipv6_extended_communities.append(bytes.fromhex('0009' + '11' * 18))
    return r


def admin(text, kind):
    if not text:
        return b''
    if text.startswith('0x'):
        return bytes.fromhex(text[2:])
    a, value = text.split(':')
    if a.count('.') == 3:
        form, data = 1, pack('!4sH', ip_address(a).packed, int(value))
    elif '.' in a or int(a) > 65535:
        form, data = 2, pack('!IH', int(a.removeprefix('0.')), int(value))
    else:
        form, data = 0, pack('!HI', int(a), int(value))
    return (pack('!H', form) if kind == 'rd' else pack('!H', kind | (form << 8))) + data


def bits(c):
    net = ip_network(c.prefix)
    return f'{int(net.network_address):0{net.max_prefixlen}b}'[c.offset:net.prefixlen]


def component(c):
    data = bytes([c.type])
    if c.type <= 2:
        net = ip_network(c.prefix)
        pattern = bits(c)
        data += bytes([net.prefixlen]) + (bytes([c.offset]) if net.version == 6 else b'')
        return data + int(pattern + '0' * (-len(pattern) % 8), 2).to_bytes((len(pattern)+7)//8, 'big')
    terms = c.value.split(' & ')
    for i, term in enumerate(terms):
        if c.type in (9, 12):
            op = 2 * term.startswith('!') + term.endswith('/match')
            value = int(term.lstrip('!').split('/')[0], 16)
        else:
            op = {'==': 1, '>=': 3, '<=': 5}[term[:2]]
            value = int(term[2:])
        size = 0 if value < 256 else 1 if value < 65536 else 2
        op |= (0x40 if i else 0) | (0x80 if i == len(terms)-1 else 0) | (size << 4)
        data += bytes([op]) + value.to_bytes(1 << size, 'big')
    return data


def key(r):
    return r.afi_safi, admin(r.rd, 'rd') + b''.join(map(component, r.components))


def order(r):
    # A terminator greater than any digit, octet or type puts longer equal-prefix
    # patterns, byte strings and component lists first (RFC 8955 §5.1, 8956 §4).
    parts = [(c.type, c.offset, bits(c) + '2' if c.type <= 2 else (*component(c), 256)) for c in r.components]
    return r.afi_safi, admin(r.rd, 'rd'), [*parts, (256,)]


def community(a):
    kind = a.WhichOneof('action')
    v = getattr(a, kind)
    if kind in ('traffic_rate', 'traffic_rate_packets'):
        return pack('!HHf', 0x8006 if kind == 'traffic_rate' else 0x800c, 0, v.rate)
    if kind == 'traffic_action':
        return pack('!H5xB', 0x8007, 2 * v.sample + v.terminal)
    if kind == 'traffic_marking':
        return pack('!H5xB', 0x8009, v.dscp)
    if kind == 'redirect':
        return admin(v.route_target, 0x8008)
    ip = ip_address(v.address)
    return bytes([int(ip.version == 4), 12]) + ip.packed + pack('!H', v.copy)


def attrs(r):
    actions = list(map(community, r.actions))
    standard = b''.join(pack('!I', v) for v in r.communities)
    # VPN scope RTs move to a sorted suffix, preserving duplicates.
    raw = [pack('!Q', v) for v in r.extended_communities]
    scope = [v for v in raw if r.rd and v[0] <= 2 and v[1] == 2]
    ext = b''.join(v for v in raw if v not in scope) + b''.join(v for v in actions if len(v) == 8)
    ext += b''.join(sorted(scope + [admin(rt, 2) for rt in r.route_targets]))
    return standard, ext, b''.join(r.ipv6_extended_communities) + b''.join(v for v in actions if len(v) == 20)


def check_row(r, row):
    assert key(r) == key(row) and row.rd == r.rd, (r, row)
    assert row.peer_address == '0.0.0.0' and not row.as_path and not row.stale and not row.llgr_stale, row
    assert sorted(map(community, r.actions)) == sorted(map(community, row.actions)), (r, row)
    assert list(row.route_targets) == (list(r.route_targets) or (['64512:778'] * 2 if r.rd else [])), row
    _, ext, ipv6 = attrs(r)
    assert row.communities == r.communities and b''.join(pack('!Q', v) for v in row.extended_communities) == ext, (r, row)
    assert b''.join(row.ipv6_extended_communities) == ipv6, row
