"""Raw-peer attribute relay and encoding checks against rustbgpd."""
import ipaddress
import json
import struct
from contextlib import ExitStack
from pathlib import Path

import lab

HERE = Path(__file__).resolve().parent
MARKER = b'\xff' * 16


def msg(mtype, body=b''):
    return MARKER + struct.pack('!HB', len(body) + 19, mtype) + body


def attr(flags, code, value, force_ext=False):
    if force_ext or len(value) > 255:
        return bytes([flags | 0x10, code]) + struct.pack('!H', len(value)) + value
    return bytes([flags, code, len(value)]) + value


def v4_nlri(prefixes):
    out = b''
    for p in prefixes:
        n = ipaddress.IPv4Network(p)
        out += bytes([n.prefixlen]) + n.network_address.packed[:(n.prefixlen + 7) // 8]
    return out


def v6_nlri(prefixes):
    out = b''
    for p in prefixes:
        n = ipaddress.IPv6Network(p)
        out += bytes([n.prefixlen]) + n.network_address.packed[:(n.prefixlen + 7) // 8]
    return out


def update(attrs, nlri=b'', withdrawn=b''):
    body = struct.pack('!H', len(withdrawn)) + withdrawn + struct.pack('!H', len(attrs)) + attrs + nlri
    return msg(2, body)


def parse_attrs(raw):
    attrs = {}
    cursor = 0
    while cursor < len(raw):
        flags = raw[cursor]
        code = raw[cursor + 1]
        cursor += 2
        if flags & 0x10:
            length = int.from_bytes(raw[cursor:cursor + 2], 'big')
            cursor += 2
        else:
            length = raw[cursor]
            cursor += 1
        value = raw[cursor:cursor + length]
        assert len(value) == length
        attrs[code] = (flags, value)
        cursor += length
    return attrs


def parse_update(body):
    wlen = int.from_bytes(body[:2], 'big')
    withdrawn = body[2:2 + wlen]
    alen = int.from_bytes(body[2 + wlen:4 + wlen], 'big')
    attrs = parse_attrs(body[4 + wlen:4 + wlen + alen])
    nlri = body[4 + wlen + alen:]
    return withdrawn, attrs, nlri


def decode_v4(raw):
    out = set()
    cur = 0
    while cur < len(raw):
        bits = raw[cur]
        cur += 1
        octets = (bits + 7) // 8
        data = raw[cur:cur + octets] + b'\0' * (4 - octets)
        out.add(str(ipaddress.IPv4Network((data, bits), strict=False)))
        cur += octets
    return out


def decode_v6(raw):
    out = set()
    cur = 0
    while cur < len(raw):
        bits = raw[cur]
        cur += 1
        octets = (bits + 7) // 8
        data = raw[cur:cur + octets] + b'\0' * (16 - octets)
        out.add(str(ipaddress.IPv6Network((data, bits), strict=False)))
        cur += octets
    return out


def parse_mp_reach(value):
    afi, safi, nhlen = struct.unpack('!HBB', value[:4])
    nh = value[4:4 + nhlen]
    cur = 4 + nhlen + 1
    nlri_raw = value[cur:]
    return afi, safi, nh, nlri_raw


def simple_attrs(a, extra=(), origin_flags=0x40, aspath_flags=0x40, nexthop_flags=0x40, force_ext=False):
    seq = bytes([2, 1]) + struct.pack('!I', a.asn)
    return [
        attr(origin_flags, 1, b'\x00', force_ext),
        attr(aspath_flags, 2, seq, force_ext),
        attr(nexthop_flags, 3, ipaddress.IPv4Address(a.ip).packed, force_ext),
        *extra,
    ]


def make_messages(a):
    asns = [a.asn] + [65000 + i for i in range(99)]
    as_path = bytes([2, len(asns)]) + b''.join(struct.pack('!I', n) for n in asns)
    comp = struct.pack(f'!{1000}I', *[((64500 << 16) | (i & 0xffff)) for i in range(1000)])
    large = b''.join(struct.pack('!III', 64500, i, i + 1000) for i in range(100))
    ext = b''.join(struct.pack('!Q', 0x0002006400000000 | (i + 1)) for i in range(5))
    unknown = b'unknown-transitive-attr-0123456789'
    aggregator = struct.pack('!I', 65000) + ipaddress.IPv4Address('192.0.2.9').packed
    base_attrs = [
        attr(0x40, 1, b'\x00'),
        attr(0x40, 2, as_path),
        attr(0x80, 4, struct.pack('!I', 42)),
        attr(0xC0, 8, comp),
        attr(0xC0, 16, ext),
        attr(0xC0, 32, large),
        attr(0xC0, 200, unknown),
        attr(0xC0, 7, aggregator),
    ]
    v4_attrs = [attr(0x40, 3, ipaddress.IPv4Address(a.ip).packed)] + base_attrs
    v4_attrs.sort(key=lambda raw: raw[1])  # keep wire order ascending by code
    yield update(b''.join(v4_attrs), nlri=v4_nlri(['198.18.0.0/24']))

    prefixes = ['2001:db8:2::/64', '2001:db8:1::/48', '2001:db8:3::/128']
    mp = struct.pack('!HBB', 2, 1, 16) + ipaddress.IPv6Address(a.local6).packed + b'\x00' + v6_nlri(prefixes)
    v6_attrs = [attr(0x80, 14, mp)] + base_attrs
    v6_attrs.sort(key=lambda raw: raw[1])
    yield update(b''.join(v6_attrs))

    # Zero-length unknown optional-transitive attribute.
    yield update(b''.join(simple_attrs(a, [attr(0xC0, 210, b'')])), nlri=v4_nlri(['198.18.5.0/24']))
    # Unknown optional non-transitive attribute must be dropped on relay.
    yield update(b''.join(simple_attrs(a, [attr(0x80, 211, b'\x01\x02\x03\x04')])), nlri=v4_nlri(['198.18.6.0/24']))
    # Short extended-length attributes on recognized and opaque attributes.
    yield update(b''.join(simple_attrs(a, [attr(0xC0, 212, b'\xaa\xbb', force_ext=True)],
                                       origin_flags=0x50, aspath_flags=0x50, nexthop_flags=0x50,
                                       force_ext=True)), nlri=v4_nlri(['198.18.7.0/24']))
    # Duplicate recognized attribute: first occurrence wins.
    duplicate_attrs = simple_attrs(a) + [attr(0x40, 1, b'\x01')]
    yield update(b''.join(duplicate_attrs), nlri=v4_nlri(['198.18.8.0/24']))
    # Legal zero-length well-known attribute.
    yield update(b''.join(simple_attrs(a, [attr(0x40, 6, b'')])), nlri=v4_nlri(['198.18.12.0/24']))
    # AS_SET is prohibited on receipt by RFC 9774: treat-as-withdraw.
    as_set = bytes([2, 1]) + struct.pack('!I', a.asn) + bytes([1, 2]) + struct.pack('!II', 65001, 65002)
    yield update(b''.join([
        attr(0x40, 1, b'\x00'), attr(0x40, 2, as_set),
        attr(0x40, 3, ipaddress.IPv4Address(a.ip).packed),
    ]), nlri=v4_nlri(['198.18.13.0/24']))
    # Unrecognized well-known attribute: treat-as-withdraw.
    yield update(b''.join(simple_attrs(a, [attr(0x40, 213, b'\x00')])), nlri=v4_nlri(['198.18.9.0/24']))
    # Zero-length COMMUNITIES: malformed, treat-as-withdraw.
    yield update(b''.join(simple_attrs(a, [attr(0xC0, 8, b'')])), nlri=v4_nlri(['198.18.10.0/24']))
    yield update(b''.join(simple_attrs(a, [attr(0xC0, 8, b'')])), nlri=v4_nlri(['198.18.14.0/24']))
    # IPv4 unicast carried in MP_REACH_NLRI instead of the body NLRI.
    mp4 = (struct.pack('!HBB', 1, 1, 4) + ipaddress.IPv4Address(a.ip).packed + b'\x00'
           + v4_nlri(['198.18.11.0/24']))
    yield update(b''.join(simple_attrs(a, [attr(0x80, 14, mp4)])), nlri=b'')

    yield update(b'')  # IPv4 unicast End-of-RIB
    yield update(attr(0x80, 15, struct.pack('!HB', 2, 1)))  # IPv6 End-of-RIB

    yield update(b'', withdrawn=v4_nlri(['198.18.0.0/24']))
    yield update(attr(0x80, 15, struct.pack('!HB', 2, 1) + v6_nlri(prefixes)))
    # Unknown AFI/SAFI End-of-RIB style MP_UNREACH marker.
    yield update(attr(0x80, 15, struct.pack('!HB', 999, 99)))


def main():
    results = []
    with ExitStack() as stack:
        net, subnet, prefix, r = lab.network(stack, 'raw')
        r.exec('mkdir -m700 /state; chmod 700 /lab')
        lab.docker('exec', '-d', r.name, 'sh', '-c', 'exec python /wire.py >/tap 2>/tap-error')
        lab.settle(lambda: r.exec('grep -q ready /tap'), 4)
        peers = []
        for n, asn in ((3, 64513), (4, 64514)):
            x = lab.Node(stack, net, n, subnet, prefix, lab.BASE)
            x.ip, x.local6 = x.local, x.local6
            x.server, x.remote6 = x.remote, x.remote6
            x.asn, x.other = asn, 64512
            x.families = ['ipv4_unicast', 'ipv6_unicast']
            x.password, x.gtsm = '', False
            x.write((HERE / 'raw_peer.py').read_text(), '/lab/raw.py')
            peers.append(x)
        a, b = peers
        r.write(lab.rustbgpd_config(peers, role='rs', peers_open=True, add_path=False))
        r.start_rustbgpd()
        # start receiver
        b.launch(f'exec python3 /lab/raw.py recv {b.server} {b.asn} {b.ip} {b.local6}')
        try:
            lab.settle(lambda: b.exec('test -f /lab/ready'), 12)
        except Exception:
            print('R_LOG', r.exec('cat /log | tail -80'), flush=True)
            print('B_LOG', b.exec('cat /log'), flush=True)
            print('TAP', r.exec('cat /tap | tail -20'), flush=True)
            raise
        a.write('\n'.join(m.hex() for m in make_messages(a)), '/lab/send.hex')
        a.launch(f'exec python3 /lab/raw.py send {a.server} {a.asn} {a.ip} {a.local6}')
        lab.settle(lambda: b.exec('grep -q DONE /lab/rx.log'), 20)
        rx = b.exec('cat /lab/rx.log')
        updates = []
        notifs = []
        for line in rx.splitlines():
            if line == 'DONE' or line == 'EOF' or not line:
                continue
            parts = line.split(' ', 1)
            mtype = parts[0]
            body = parts[1] if len(parts) > 1 else ''
            if int(mtype) == 2:
                updates.append(bytes.fromhex(body))
            elif int(mtype) == 3:
                notifs.append(body)
        results.append(('notifications_to_receiver', len(notifs)))
        v4_by_prefix = {}
        v6_seen = None
        mp4_by_prefix = {}
        eor_v4_count = 0
        eor_v6_count = 0
        withdraw_v4 = set()
        withdraw_v6 = set()
        mp_unreach_seen = []
        for body in updates:
            wdraw, attrs, nlri = parse_update(body)
            if not wdraw and not attrs and not nlri:
                eor_v4_count += 1
            if not wdraw and set(attrs) == {15}:
                detail = attrs[15][1]
                if len(detail) >= 3:
                    afi, safi = struct.unpack('!HB', detail[:3])
                    mp_unreach_seen.append((afi, safi, len(detail) - 3))
                    if (afi, safi) == (2, 1) and len(detail) == 3:
                        eor_v6_count += 1
                    elif (afi, safi) == (2, 1):
                        withdraw_v6 |= decode_v6(detail[3:])
            if nlri:
                for prefix in decode_v4(nlri):
                    v4_by_prefix[prefix] = attrs
            if wdraw:
                withdraw_v4 |= decode_v4(wdraw)
            if 14 in attrs:
                afi, safi, nh, nlri_raw = parse_mp_reach(attrs[14][1])
                if (afi, safi) == (2, 1):
                    v6_seen = (attrs, nh, nlri_raw)
                elif (afi, safi) == (1, 1):
                    for prefix in decode_v4(nlri_raw):
                        mp4_by_prefix[prefix] = (attrs, nh)

        def attr_summary(attrs, codes):
            return {str(code): [hex(attrs[code][0]), len(attrs[code][1]), attrs[code][1].hex()[:80]]
                    for code in codes if code in attrs}

        v4_attrs = v4_by_prefix.get('198.18.0.0/24')
        if v4_attrs is not None:
            checks = {
                'v4_prefixes': ['198.18.0.0/24'],
                'origin': v4_attrs.get(1, (0, b''))[1],
                'as_path': v4_attrs.get(2, (0, b''))[1],
                'next_hop': v4_attrs.get(3, (0, b''))[1],
                'med': v4_attrs.get(4, (0, b''))[1],
                'communities_len': len(v4_attrs.get(8, (0, b''))[1]),
                'large_len': len(v4_attrs.get(32, (0, b''))[1]),
                'ext_len': len(v4_attrs.get(16, (0, b''))[1]),
                'unknown_flags': hex(v4_attrs.get(200, (0, b''))[0]),
                'unknown_value': v4_attrs.get(200, (0, b''))[1],
                'aggregator': v4_attrs.get(7, (0, b''))[1],
                'attr_codes': sorted(v4_attrs),
            }
            results.append(('v4_reflected', checks))
        else:
            results.append(('v4_reflected', None))
        if v6_seen:
            attrs, nh, nlri_raw = v6_seen
            results.append(('v6_reflected', {
                'prefixes': sorted(decode_v6(nlri_raw)),
                'next_hop': nh.hex(),
                'communities_len': len(attrs.get(8, (0, b''))[1]),
                'as_path': attrs.get(2, (0, b''))[1].hex(),
                'unknown_value': attrs.get(200, (0, b''))[1].hex(),
            }))
        else:
            results.append(('v6_reflected', None))

        zero_unknown = v4_by_prefix.get('198.18.5.0/24')
        results.append(('zero_len_unknown_transitive', None if zero_unknown is None else {
            'reflected': True,
            'attr210': [hex(zero_unknown[210][0]), len(zero_unknown[210][1])] if 210 in zero_unknown else None,
            'codes': sorted(zero_unknown),
        }))
        non_trans = v4_by_prefix.get('198.18.6.0/24')
        results.append(('unknown_non_transitive', None if non_trans is None else {
            'reflected': True,
            'has_attr211': 211 in non_trans,
            'codes': sorted(non_trans),
        }))
        short_ext = v4_by_prefix.get('198.18.7.0/24')
        results.append(('short_extended_length', None if short_ext is None else {
            'reflected': True,
            'attrs': attr_summary(short_ext, (1, 2, 3, 212)),
        }))
        dup = v4_by_prefix.get('198.18.8.0/24')
        results.append(('duplicate_origin', None if dup is None else {
            'reflected': True,
            'origin': dup.get(1, (0, b''))[1].hex(),
            'codes': sorted(dup),
        }))
        atomic = v4_by_prefix.get('198.18.12.0/24')
        results.append(('zero_len_atomic_aggregate', None if atomic is None else {
            'reflected': True,
            'attr6': [hex(atomic[6][0]), len(atomic[6][1])] if 6 in atomic else None,
            'codes': sorted(atomic),
        }))
        results.append(('as_set_reflected', '198.18.13.0/24' in v4_by_prefix))
        results.append(('unrecognized_well_known_reflected', '198.18.9.0/24' in v4_by_prefix))
        results.append(('zero_len_communities_reflected', '198.18.10.0/24' in v4_by_prefix))
        results.append(('zero_len_communities_second_reflected', '198.18.14.0/24' in v4_by_prefix))
        mp4 = mp4_by_prefix.get('198.18.11.0/24')
        results.append(('mp_reach_ipv4', {
            'body_reflected': '198.18.11.0/24' in v4_by_prefix,
            'mp_reach_reflected': mp4 is not None,
            'nh': mp4[1].hex() if mp4 else None,
            'codes': sorted(mp4[0]) if mp4 else None,
        }))
        results.append(('eor_v4_count', eor_v4_count))
        results.append(('eor_v6_count', eor_v6_count))
        results.append(('withdraw_v4', sorted(withdraw_v4)))
        results.append(('withdraw_v6', sorted(withdraw_v6)))
        results.append(('mp_unreach_seen', mp_unreach_seen))
        results.append(('updates_received', len(updates)))
        rlog = r.exec('cat /log')
        results.append(('rustbgpd_notifications', [line for line in rlog.splitlines() if 'BGP NOTIFICATION' in line]))
        print('RESULTS', json.dumps(results, indent=2, default=str), flush=True)
        interesting = [line for line in rlog.splitlines()
                       if any(word in line for word in (
                           'malformed', 'treat-as-withdraw', 'received End-of-RIB',
                           'unrecognized', 'NOTIFICATION', 'session established'))]
        print('R_WARNINGS', json.dumps(interesting, indent=2), flush=True)
        print('B_LOG', b.exec('cat /log'), flush=True)
        print('A_LOG', a.exec('cat /log'), flush=True)
        print('RESULTS', json.dumps(results, indent=2, default=str), flush=True)


if __name__ == '__main__':
    main()
