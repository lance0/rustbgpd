"""Numbering and comparison fields shared by the lab and the reference."""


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
