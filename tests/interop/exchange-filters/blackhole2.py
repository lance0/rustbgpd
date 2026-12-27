"""Blackhole requests: selected recipients, route targeting, and next-hop rewrite."""

from ipaddress import ip_network

from features import add, net
from oracle import marked

BLACKHOLE = 65535 << 16 | 666


def _host(cover, rng):
    network = ip_network(cover)
    bits = 32 if network.version == 4 else 128
    offset = rng.randint(1, min(250, network.num_addresses - 1))
    return str(ip_network((int(network.network_address) + offset, bits)))


def _request(c, member, cover, host, **attrs):
    member.prefixes.add(cover)
    add(c, member, host, **attrs)
    member.prefixes.discard(host)


def configure(c, data):
    rewrite = c.bh_rewrite
    policy = 'rewrite-next-hop' if rewrite else 'propagate-unchanged'
    blackhole = data['cfg']['blackhole_filtering']
    blackhole['announce_to_client'] = True
    for version in (4, 6):
        active = version == c.v
        blackhole[f'policy_ipv{version}'] = policy if active else None
        blackhole[f'rewrite_next_hop_ipv{version}'] = rewrite if active else None
    clients = {client['ip']: client for client in data['clients']}
    for member in c.members:
        settings = clients[member.ip]['cfg']['blackhole_filtering']
        settings['announce_to_client'] = member.blackholes


def bird(c, member):
    if not c.bh_rewrite:
        return '', ''
    return '', f'if marked() then bgp_next_hop = {c.bh_rewrite};'


def export(c, target, route, out, prefix=None):
    if out is not None and c.bh_rewrite and marked(route):
        out = dict(out)
        out['nh'] = c.bh_rewrite
    return out


def history(c, rng):
    a, b, d, e = c.members
    rewrite = '192.0.2.66' if c.v == 4 else '2001:db8::66'
    alternate = '198.51.100.66' if c.v == 4 else '2001:db8:1::66'
    covers = [net(c, n) for n in rng.sample(range(10, 201), 3)]
    hosts = [_host(cover, rng) for cover in covers]
    a.blackholes, b.blackholes, d.blackholes, e.blackholes = True, True, True, False
    c.bh_rewrite = rewrite
    _request(c, a, covers[0], hosts[0], comm=[BLACKHOLE])
    _request(c, b, covers[1], hosts[1], comm=[BLACKHOLE, d.asn])
    _request(c, e, covers[2], hosts[2], comm=[BLACKHOLE])
    yield 'initial', ()

    b.blackholes, e.blackholes = False, True
    yield 'bh-select-swap', ()

    _request(c, b, covers[1], hosts[1], comm=[BLACKHOLE])
    yield 'update', (b.ip,)

    c.bh_rewrite = None
    yield 'bh-propagate', ()

    c.bh_rewrite = alternate
    yield 'bh-rewrite-alt', ()

    del c.routes[a.ip][hosts[0]]
    yield 'update', (a.ip,)

    _request(c, e, covers[2], hosts[2], large=[[60001, 666, 0]])
    yield 'update', (e.ip,)

    b.blackholes, d.blackholes = True, False
    yield 'bh-select-again', ()
