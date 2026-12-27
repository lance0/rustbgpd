"""Check selected non-unicast rows before and after withdrawal."""
import struct

import mp
import wire

PEER, ROUTER = '127.77.0.5', '10.254.0.1'
NH, NH6 = '192.0.2.5', 'fd42:1234::42:5'
RT = '0002fde800000001'
FAMILIES = dict(vpn='l3vpn_ipv4_unicast', vpn6='l3vpn_ipv6_unicast', lu4='ipv4_labeled_unicast',
                lu6='ipv6_labeled_unicast', evpn='l2vpn_evpn', ls='linkstate', lsvpn='linkstate_vpn')


def config():
    return f'''
[[neighbors]]
address = "{PEER}"
remote_asn = 65000
route_reflector_client = true
disable_ipv4_unicast = true
families = {list(FAMILIES.values())}
'''


def run(lab):
    sock = lab.connect(PEER, 65000, FAMILIES)
    sends, expected = [], {'rib vpn': [], 'rib labeled': [], 'rib bgpls': [], 'evpn': []}
    base = dict(nh=NH, path=[65101, 64496], origin=0, lp=200, comm=[65000 << 16 | 100])

    def add(command, afi, key, attrs, **row):
        sends.append((afi, key, base | attrs))
        ext = ['RT:65000:1' if e == RT else '0x' + e for e in attrs.get('ext', [])]
        expected[command].append(dict(next_hop=attrs.get('nh', NH), peer_address=PEER,
                                      as_path=base['path'], communities=['65000:100'],
                                      extended_communities=ext, **row))

    # RFC 4456 section 8: neither loop may appear in the VPN view.
    for i, loop in enumerate([dict(oid=ROUTER), dict(cluster=[ROUTER])], 8):
        sock.sendall(wire.update('vpn', [(f'65000:{i}|108|10.70.{i}.0/24', 0)], [], base | loop))
    for i, f in enumerate(('vpn', 'vpn6', 'lu4', 'lu6'), 1):
        vpn = f.startswith('vpn')
        prefix = f'2001:db8:70:{i}::/64' if f.endswith('6') else f'10.70.{i}.0/24'
        rd = f'65000:{i}'
        key = (rd + '|' if vpn else '') + f'{100+i}|{prefix}'
        fields = dict(route_distinguisher=rd, route_distinguisher_bytes=f'0000fde8{i:08x}') if vpn else {}
        add('rib vpn' if vpn else 'rib labeled', f, key,
            dict(nh=NH6 if ':' in prefix else NH, ext=[RT] if vpn else []),
            afi_safi=FAMILIES[f], prefix=prefix, labels=[100+i], **fields)
    for i, f in enumerate(('ls', 'lsvpn'), 1):
        key = mp._route(f, 73, i, 'a')
        attr = struct.pack('!HH', 1026, 4).hex() + b'node'.hex()
        rd = key[8:24] if i == 2 else ''
        payload = key[8+len(rd):]
        add('rib bgpls', f, key, dict(ext=[RT] if rd else [], unknown=[[0x80, 29, attr]]),
            family=FAMILIES[f], nlri_type=1, route_distinguisher=rd, payload=payload,
            descriptor=payload[18:], bgp_ls_attribute=attr)
    for i in range(1, 6):
        attrs = dict(ext=[RT] if i != 4 else ['0602020000000004'])
        if i == 3:
            attrs['unknown'] = [[0xc0, 22, '0006003eb0c6336403']]
        detail = {
            1: dict(esi='03:02:00:00:00:00:01:00:00:01', ethernet_tag='1', label=1001 << 4),
            2: dict(mac='02:00:00:00:00:02', ip='192.0.2.2', ethernet_tag='2', label=1002 << 4),
            3: dict(ip='198.51.100.3', ethernet_tag='3'),
            4: dict(esi='03:02:00:00:00:00:04:00:00:01', ip='198.51.100.4'),
            5: dict(prefix='10.5.5.0/24', gateway='0.0.0.0', ethernet_tag='5', label=1005 << 4),
        }[i]
        add('evpn', 'evpn', f'{i}:{i}', attrs, route_type=i, rd=f'65000:{i}', **detail)

    def check():
        for command, rows in expected.items():
            got = lab.cli(*command.split())
            assert len(got) == len(rows), (command, got, rows)
            for actual, want in zip(got, rows, strict=True):
                assert want.items() <= actual.items(), (command, actual, want)

    for f, key, attrs in sends:
        sock.sendall(wire.update(f, [(key, 0)], [], attrs))
    for f in FAMILIES:
        sock.sendall(wire.eor(f))
    lab.until(check)
    if 'mrt' in lab.readers:
        lab.readers['mrt'].archive(sends)
    for f, key, _ in sends:
        sock.sendall(wire.update(f, [], [(key, 0)], {}))
    for rows in expected.values():
        rows.clear()
    lab.until(check)
    sock.close()
