"""Preference chooses the survivors, not their identifiers or packet order."""

from cases import Member, RS, server
from features import add, net


def configure(c, data):
    for m, client in zip(c.members, data['clients']):
        client['cfg']['add_path'] = hasattr(m, 'cap')


def history(c, rng):
    receivers = c.members[-2:]
    receivers[0].cap, receivers[1].cap = 2, 12
    sources = c.members[:2]
    for i in range(8):
        m = Member(server(c.v, 15 + i), 5000 + i, set(), set(), False)
        c.members.append(m)
        c.routes[m.ip] = {}
        sources.append(m)
    rng.shuffle(sources)
    p = net(c, 20)
    for i, m in enumerate(sources):
        # The first route is ineligible for the small receiver. Compact before limiting.
        add(c, m, p, med=i + 1, large=[] if i else [[RS, 0, receivers[0].asn]])
    yield 'initial', ()
    m = sources[2]
    c.routes[m.ip][p]['med'] = 0
    yield 'update', (m.ip,)
    del c.routes[m.ip][p]
    yield 'update', (m.ip,)
