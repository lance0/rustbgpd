"""IPv4 over IPv6, with and without Extended Next Hop in the member OPEN."""

from ipaddress import IPv6Address
import json
import subprocess

import wire
from cases import server
from features import add, net
from inputs import context
from lab import run


def configure(c, data):
    data['cfg']['rfc8950'] = True
    for client in data['clients']:
        client['cfg']['rfc8950'] = True


def export(c, target, route, out, prefix):
    return out if ':' in prefix or target.ip in c.enhe else None


def refusal(lab, c):
    rtr = f'127.0.0.1:{lab.cache.port}'
    data = context(c, rtr)
    configure(c, data)
    mixed = data['clients'][-1]
    mixed['ip'] = server(4, 25)
    mixed['cfg']['rfc8950'] = False
    mixed['cfg']['filtering']['max_prefix'].update(limit_ipv4=100, limit_ipv6=0)
    data['list_ip_vers'] = [4, 6]
    src = lab.root / 'mixed.json'
    src.write_text(json.dumps(data))
    try:
        run('rs-config-render', '--context', src, '--out-dir', lab.root / 'mixed', '--rtr-cache', rtr)
    except subprocess.CalledProcessError as error:
        assert 'rfc8950' in error.stderr and 'next-hop translation' in error.stderr, error.stderr
        return
    raise AssertionError('mixed IPv4/IPv6 rfc8950 fleet was rendered')


def mp_update(prefix, attrs):
    nlri = wire._routes('v4', [(prefix, 0)], False, False)
    reach = b'\x00\x01\x01\x10' + IPv6Address(attrs['nh']).packed + b'\x00' + nlri
    return wire._update(b'', wire._attr(0x80, 14, reach) + wire._attributes(attrs, False), b'')


def history(c, rng):
    c.v = 6
    c.routes.clear()
    for i, m in enumerate(c.members):
        m.ip, m.prefixes = server(6, 11 + i), set()
        c.routes[m.ip] = {}
        add(c, m, net(c, 10 + i))
    capable = rng.sample(c.members, rng.choice((2, 3)))
    c.enhe = {m.ip for m in capable}
    for i, m in enumerate(capable):
        add(c, m, f'45.20.{i}.0/24')
    a, b = capable[:2]
    p = '45.20.100.0/24'
    add(c, a, p, nh=b.ip)  # registered, but the next hop belongs to another member
    yield 'initial', ()
    c.routes[a.ip][p]['nh'] = a.ip
    yield 'update', (a.ip,)
    del c.routes[a.ip][p]
    yield 'update', (a.ip,)
