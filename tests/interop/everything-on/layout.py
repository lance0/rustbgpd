"""Numbering and comparison fields shared by the lab and the reference."""

from ipaddress import ip_address, ip_network
from struct import pack


def _rd(text):
    if text.startswith(('0x', '0X')):
        return bytes.fromhex(text[2:])
    admin, local = text.split(':')
    if '.' in admin:
        return pack('!H4sH', 1, ip_address(admin).packed, int(local))
    if int(admin) > 65535:
        return pack('!HIH', 2, int(admin), int(local))
    return pack('!HHI', 0, int(admin), int(local))


def _esi(text):
    raw = bytes.fromhex(text.replace(':', ''))
    assert len(raw) == 10, text
    return raw


def _tag(text):
    return 0xFFFFFFFF if text in ('MAX_ET', 'max_et', '4294967295') else int(text)


def evpn_key(e):
    """Rebuild the wire key `type:hex` from an EvpnRouteEntry."""
    rd = _rd(e.rd)
    if e.route_type == 1:
        return '1:' + (rd + _esi(e.esi) + pack('!I', _tag(e.ethernet_tag))).hex()
    if e.route_type == 2:
        mac = bytes.fromhex(e.mac.replace(':', ''))
        rawhop = ip_address(e.ip).packed if e.ip else b''
        return '2:' + (rd + pack('!I', _tag(e.ethernet_tag)) + b'\x30' + mac
                       + bytes([len(rawhop) * 8]) + rawhop).hex()
    if e.route_type == 3:
        rawhop = ip_address(e.ip).packed
        return '3:' + (rd + pack('!I', _tag(e.ethernet_tag))
                       + bytes([len(rawhop) * 8]) + rawhop).hex()
    if e.route_type == 4:
        rawhop = ip_address(e.ip).packed
        return '4:' + (rd + _esi(e.esi) + bytes([len(rawhop) * 8]) + rawhop).hex()
    if e.route_type == 5:
        net = ip_network(e.prefix)
        return '5:' + (rd + pack('!I', _tag(e.ethernet_tag))
                       + bytes([net.prefixlen]) + net.network_address.packed).hex()
    raise ValueError(e.route_type)


def ip(i):
    return f'127.83.0.{i}'


def asn(i):
    return 65000 if i >= 5 else 65100 + i


def families(i):
    if i in (11, 12):
        return ('v6',)
    if i in (7, 8):
        return ('v4', 'vpn', 'vpn6', 'rtc', 'evpn', 'lu4', 'lu6')
    if i == 9:
        return ('v4', 'flow')
    if i == 10:
        return ('v4', 'flow', 'ls')
    return ('v4',)


def add(i):
    return i in (5, 6)


def gr(i):
    return i in (2, 7)


def row(f, key, attrs):
    return (f, key, attrs.get('nh', ''), tuple(attrs['path']), 0xffff0000 in attrs.get('comm', ()),
            attrs.get('label'), tuple(sorted(int(x, 16) for x in attrs.get('ext', ()))))
