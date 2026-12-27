"""Extra origins, prefixes and origin-bound routes; live ROAs as route objects."""

from ipaddress import ip_network

from features import add, net
from inputs import _entry
from oracle import INVALID, VALID, covers, rpki


def history(c, rng):
    a, b, d, e = c.members
    x, y = rng.sample(range(4000, 6000), 2)
    length = 24 if c.v == 4 else 48
    for m in c.members:
        m.extra = set()
        m.cover = m.exception = None
    a.extra.add(x)
    add(c, a, net(c, 10), [a.asn, x])
    a.origins.remove(x)
    for m, n in ((a, 32), (b, 64), (d, 96), (e, 128)):
        p = net(c, n)
        parent = str(ip_network(p).supernet(prefixlen_diff=4))
        add(c, m, p, [m.asn, y] if m is b else [m.asn])
        m.prefixes.remove(p)
        if m is a:
            a.cover = parent
        elif m is b:
            b.origins.remove(y)
            b.exception = (p, y)
        elif m is d:
            d.prefixes.add(parent)
        else:
            c.roas = {(parent, length, e.asn)}
    c.objects, c.bounded = True, True
    yield 'initial', ()
    c.bounded = False
    yield 'exact', ()
    c.longer, c.objects = True, False
    a.extra.clear()
    b.exception = (b.exception[0], x)
    yield 'widen', ()
    c.objects = True
    yield 'objects', ()
    c.roas = {(parent, length - 1, e.asn)}
    yield 'rpki', ()
    c.roas = {(parent, length, e.asn)}
    yield 'rpki', ()


def configure(c, data):
    data['cfg']['filtering']['irrdb']['use_rpki_roas_as_route_objects']['enabled'] = c.objects
    for m, client in zip(c.members, data['clients']):
        irr = client['cfg']['filtering']['irrdb']
        irr['white_list_asn'] = sorted(m.extra)
        if m.cover:
            # Resolved ARouteServer input carries max_length even for a bare site entry.
            parent = ip_network(m.cover)
            entry = dict(prefix=str(parent.network_address), length=parent.prefixlen, exact=False)
            if c.bounded:
                entry['max_length'] = parent.max_prefixlen
            irr['white_list_pref'] = [entry]
        if m.exception:
            p, asn = m.exception
            irr['white_list_route'] = [dict(_entry(p, False), asn=asn)]


def accept(c, m, prefix, route, state):
    # These ordinary paths pass shared hygiene. Exceptions never override Invalid.
    origin = route['path'][-1]
    network = ip_network(prefix)
    validation = rpki(network, origin, c.roas)
    if validation == INVALID:
        return None
    if m.exception == (prefix, origin):
        return validation
    extra = m.cover and covers(m.cover, network) and (c.bounded or c.longer or m.cover == prefix)
    if origin in m.origins | m.extra and (prefix in m.prefixes or extra or c.objects and validation == VALID):
        return validation
    return state


def bird(c, m):
    origins = ', '.join(map(str, sorted(m.origins | m.extra)))
    tests = []
    if c.objects:
        tests.append('roa_check(RPKI) = ROA_VALID')
    if m.cover:
        suffix = '+' if c.bounded or c.longer else ''
        tests.append(f'net ~ [ {m.cover}{suffix} ]')
    if m.extra:
        tests.append('net ~ [ ' + ', '.join(sorted(m.prefixes)) + ' ]')
    lines = ['if roa_check(RPKI) = ROA_INVALID then reject;']
    if tests:
        lines.append(f"if bgp_path.last ~ [ {origins} ] && ({' || '.join(tests)}) then accept;")
    if m.exception:
        p, asn = m.exception
        lines.append(f'if net = {p} && bgp_path.last = {asn} then accept;')
    return '\n'.join(lines), ''
