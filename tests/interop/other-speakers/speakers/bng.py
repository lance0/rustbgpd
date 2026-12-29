"""BNG Blaster 1.3.0 BGP neighbor adapter."""
import ipaddress
import json
import struct

VERSION = '1.3.0'
IMAGE = 'rustbgpd-older-bng:1.3.0'
FAMILIES = ['ipv4_unicast']
SINGLE_PEER = True
TIMEOUT = 40


def image(_version):
    return IMAGE


def _attr(flags, code, value):
    if len(value) > 255:
        flags |= 0x10
        return bytes([flags, code]) + struct.pack('!H', len(value)) + value
    return bytes([flags, code, len(value)]) + value


def raw_update(x):
    v6 = any(':' in prefix for prefix in x.routes) or 'ipv6_unicast' in x.families
    med = 7
    asn = 64496 if x.asn == x.other else x.asn
    attrs = [
        (1, _attr(0x40, 1, b'\x00')),
        (2, _attr(0x40, 2, b'\x02\x01' + struct.pack('!I', asn))),
        (4, _attr(0x80, 4, struct.pack('!I', med))),
        (8, _attr(0xC0, 8, struct.pack('!II', 64500 << 16 | 1, 64500 << 16 | 2))),
        (16, _attr(0xC0, 16, struct.pack('!Q', 0x000200640000000c))),
        (32, _attr(0xC0, 32, struct.pack('!III', 64500, 1, 1) + struct.pack('!III', 64500, 2, 2))),
        (200, _attr(0xC0, 200, b'other-speakers')),
    ]
    if v6:
        nlri = b''
        for prefix in sorted(x.routes):
            net = ipaddress.IPv6Network(prefix)
            nlri += bytes([net.prefixlen]) + net.network_address.packed[:(net.prefixlen + 7) // 8]
        mp = (struct.pack('!HBB', 2, 1, 16) + ipaddress.IPv6Address(x.local6).packed
              + b'\x00' + nlri)
        attrs.append((14, _attr(0x80, 14, mp)))
    else:
        nlri = b''
        for prefix in sorted(x.routes):
            net = ipaddress.IPv4Network(prefix)
            nlri += bytes([net.prefixlen]) + net.network_address.packed[:(net.prefixlen + 7) // 8]
        attrs.append((3, _attr(0x40, 3, ipaddress.IPv4Address(x.ip).packed)))
    attrs.sort(key=lambda item: item[0])
    attrs_bytes = b''.join(raw for _, raw in attrs)
    body = struct.pack('!H', 0) + struct.pack('!H', len(attrs_bytes)) + attrs_bytes
    if not v6:
        body += nlri
    return b'\xff' * 16 + struct.pack('!HB', len(body) + 19, 2) + body


def config(x):
    v6 = ':' in x.ip
    family = []
    for name, wire in (('ipv4_unicast', 'ipv4-unicast'), ('ipv6_unicast', 'ipv6-unicast')):
        if name in x.families and wire not in family:
            family.append(wire)
    entry = {
        'local-as': x.asn,
        'peer-as': x.other,
        'hold-time': 30,
        'id': x.local,
        'family': family,
        'learn-routes': True,
    }
    if v6:
        entry['local-ipv6-address'] = x.ip
        entry['peer-ipv6-address'] = x.server
    else:
        entry['local-ipv4-address'] = x.ip
        entry['peer-ipv4-address'] = x.server
    if x.routes:
        entry['raw-update-file'] = '/lab/raw.bgp'
    if x.password:
        entry['tcp-ao-algorithm'] = 'md5'
        entry['tcp-ao-key'] = x.password
    network = {
        'interface': 'eth0',
        'address': x.local + '/24',
        'gateway': x.remote,
        'gratuitous-arp': True,
    }
    if v6:
        network['address-ipv6'] = x.local6 + '/64'
        network['gateway-ipv6'] = x.remote6
    return json.dumps({
        'interfaces': {
            'io-mode': 'packet_mmap_raw',
            'network': network,
        },
        'bgp': [entry],
    }, indent=2) + '\n'


def start(x):
    x.write(config(x))
    if x.routes:
        x.write(raw_update(x).hex(), '/lab/raw.hex')
        x.exec("python3 -c \"import binascii; open('/lab/raw.bgp','wb').write(binascii.unhexlify(open('/lab/raw.hex').read().strip()))\"")
    x.exec('ip addr flush dev eth0; ip link set eth0 up')
    x.launch('exec bngblaster -C /lab/peer.conf -S /lab/run.sock -l bgp -L /lab/bng.log -b -f')
    x.exec('i=0; until test -S /lab/run.sock && bngblaster-cli /lab/run.sock bgp-sessions >/dev/null 2>&1; do '
           'kill -0 $(cat /pid) || { cat /lab/bng.log 2>/dev/null; cat /log; exit 1; }; '
           'i=$((i+1)); [ $i -lt 400 ] || exit 1; sleep .05; done')


def _cli(x, args):
    out = x.exec(f'bngblaster-cli /lab/run.sock {args}')
    start = out.find('{')
    return json.loads(out[start:]) if start >= 0 else {}


def routes(x):
    family = 'ipv6-unicast' if any(':' in p for p in x.routes) or 'ipv6_unicast' in x.families else 'ipv4-unicast'
    doc = _cli(x, f'bgp-routes family {family}')
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ('prefix', 'nlri') and isinstance(value, str):
                    try:
                        found.add(str(ipaddress.ip_network(value, strict=False)))
                    except ValueError:
                        pass
                else:
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(doc)
    return found - set(x.routes)
