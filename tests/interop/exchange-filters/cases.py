"""Deterministic random exchanges and the changes an operator makes to them."""

import copy
from dataclasses import dataclass, field
from ipaddress import ip_network
import os
import random

from oracle import Reference

RS = 60000
BLACKHOLE = 65535 << 16 | 666
NO_EXPORT, NO_ADVERTISE = 0xFFFFFF01, 0xFFFFFF02
MARKERS = {'comm': 60001 << 16 | 666, 'large': [60001, 666, 0], 'ext': '0002ea610000029a'}
PUBLIC_ASNS = 101, 202, 303, 404, 505, 606, 707, 808, 200001
BAD_ORIGIN, PRIVATE = 9999, 65100
TRANSIT = 174, 3356
# Prefixes at the edges of the reference's lists, both accepted and rejected.
UNUSUAL = {
    4: ('12.0.0.0/7', '64.0.0.0/6', '128.0.0.0/1', '224.0.0.0/3', '224.1.0.0/16', '240.1.0.0/16',
        '45.0.0.0/8', '45.1.1.0/24', '45.1.1.1/32', '10.0.0.0/8', '10.1.0.0/16', '100.64.1.0/24'),
    6: ('2400::/11', '2000::/3', '200::/16', '3ffe:1::/32', 'fec0:1::/32', '64:ff9b::/48', '64:ff9b::/96',
        '100::/48', '4000::/16', '2600::/32', 'fc00::/7', 'fd99::/48', 'ff0e::/16', '2001:db8:1::/48',
        '2002:a00::/24', '2002:a01::/32', '2002:c0a8:1::/48'),
}


def server(v, host=1):
    return (os.getenv('LAN4', '10.77.0.') if v == 4 else os.getenv('LAN6', 'fd77::')) + str(host)


def host(ip):
    return ip.replace(':', '.').rsplit('.', 1)[1]


@dataclass
class Member:
    ip: str
    asn: int
    origins: set[int]
    prefixes: set[str]
    open: bool  # the prefix list is not enforced
    limit: int = 100
    blackholes: bool = True
    down: bool = False  # the prefix limit closed the session


@dataclass
class Case:
    v: int
    ixp: bool      # IXP Manager instead of ARouteServer
    longer: bool   # prefix lists include more specific routes
    received: bool  # the prefix limit counts rejected routes too
    block: bool    # a full limit withholds routes instead of closing the session
    members: list[Member] = field(default_factory=list)
    routes: dict[str, dict[str, dict]] = field(default_factory=dict)
    roas: set[tuple[str, int, int]] = field(default_factory=set)  # prefix, maximum length, ASN


class Generator:
    """Random edits of one exchange; `history` pairs each state with the expected tables."""

    def __init__(self, seed):
        self.reference = Reference()
        self.rng = rng = random.Random(seed)
        ixp = seed // 2 % 4 == 3
        self.c = Case(4 if seed % 2 == 0 else 6, ixp, rng.random() < .3,
                      not ixp and rng.random() < .5, not ixp and rng.random() < .7)
        self.asns = rng.sample(PUBLIC_ASNS, rng.randint(2, 5))
        self.open = {asn for asn in self.asns if rng.random() < .25}
        self.count = self.nets = 0
        self.used = []
        self.started = False
        for _ in range(rng.randint(4, 11)):
            self.join()
        if self.c.block:
            self.c.members[-1].limit = rng.randint(2, 4)

    def join(self):
        rng, c = self.rng, self.c
        asn = self.asns[self.count] if self.count < 2 else rng.choice(self.asns)
        same = next((m for m in c.members if m.asn == asn), None)
        origins = set(same.origins) if same else {asn, rng.choice(self.asns)}
        # IXP Manager requires the same filter flags on all interfaces of an AS.
        is_open = asn in self.open and (c.ixp or rng.random() < .7)
        m = Member(server(c.v, 11 + self.count), asn, origins, set(), is_open,
                   blackholes=c.ixp or rng.random() < .7)
        self.count += 1
        c.members.append(m)
        self.announce(m)

    def announce(self, m):
        """Give a member a new set of announcements; its registered prefixes grow."""
        self.c.routes[m.ip] = {}
        self.add(m, self.net(), [m.asn], {}, listed=True)
        for _ in range(self.rng.randint(3, 7)):
            self.route(m)

    def net(self):
        self.nets += 1
        return f'45.10.{self.nets}.0/24' if self.c.v == 4 else f'2600:1400:{self.nets:x}::/48'

    def route(self, m):
        rng, c = self.rng, self.c
        others = [x for x in c.members if x is not m] or [m]
        path, attrs, listed = [m.asn], {}, rng.random() < .85
        p = rng.choice(self.used) if self.used and rng.random() < .4 else self.net()
        self.used.append(p)
        if rng.random() < .3:
            path += [rng.choice(sorted(m.origins))] * rng.randint(1, 2)
        fault = rng.choice(('first', 'origin', 'hop', 'own-hop', 'private', 'transit', 'loop', 'set', 'leak',
                            'long', 'longer', 'size', 'special', *[None] * 8,
                            *([] if c.ixp else ['blackhole'] * 4)))
        if fault == 'first':
            path.insert(0, rng.choice([a for a in self.asns if a != m.asn]))
        elif fault == 'origin':
            path.append(BAD_ORIGIN)
        elif fault in ('hop', 'own-hop'):
            attrs['nh'] = rng.choice([x.ip for x in others if (x.asn == m.asn) == (fault == 'own-hop')]
                                     or [others[0].ip])
        elif fault in ('private', 'transit', 'loop'):
            path[1:1] = [{'private': PRIVATE, 'transit': rng.choice(TRANSIT), 'loop': RS}[fault]]
            path.append(m.asn)
        elif fault == 'set':
            attrs['aset'] = [m.asn]
        elif fault == 'leak':  # already sent to a customer, RFC 9234
            attrs['unknown'] = [[0xC0, 35, '00000065']]
        elif fault == 'long':
            path += [m.asn] * (rng.choice((64, 65) if c.ixp else (32, 33)) - len(path))
        elif fault == 'longer':  # covered by the list, but not equal to an entry
            self.register(m, str(ip_network(p).supernet(new_prefix=(20, 44)[c.v == 6])), listed)
            listed = False
        elif fault == 'size':
            p = f'46.10.{self.nets}.0/25' if c.v == 4 else f'2600:1401:{self.nets:x}:8000::/49'
        elif fault == 'special':
            # BIRD drops multicast routes before its received-prefix limit counts them.
            p = rng.choice([p for p in UNUSUAL[c.v] if not (c.received and ip_network(p).is_multicast)])
        elif fault == 'blackhole':
            kind = rng.choice((*MARKERS, 'comm'))
            attrs[kind] = [rng.choice((BLACKHOLE, MARKERS[kind])) if kind == 'comm' else MARKERS[kind]]
            if rng.random() < .8:  # else a marked route of ordinary length
                self.register(m, p, listed)
                listed = False
                p = str(rng.choice((ip_network(p)[rng.randint(1, 250)],
                                    next(ip_network(p).subnets(new_prefix=(25, 64)[c.v == 6])))))
                p = str(ip_network(p))
        for name, value in rng.sample(self.communities(others), rng.choice((0, 0, 1, 1, 2, 3))):
            attrs.setdefault(name, [])
            if value not in attrs[name]:
                attrs[name].append(value)
        self.add(m, p, path, attrs, listed)

    def register(self, m, prefix, listed):
        if listed:
            m.prefixes.add(prefix)

    def communities(self, others):
        """Control requests for other members or everybody, and unrelated values."""
        rng = self.rng
        asn = rng.choice(others).asn
        low = asn if asn < 65536 else 4242
        n = rng.choice((101, 102, 103))
        return [('comm', low), ('large', [RS, 0, asn]), ('comm', RS), ('large', [RS, 0, 0]),
                ('comm', RS << 16 | low), ('large', [RS, 1, asn]), ('large', [RS, n, asn]),
                ('large', [RS, rng.choice((101, 102, 103)), 0]), ('large', [RS, 101, asn]),
                ('comm', 12345 << 16 | 100), ('large', [12345, 200, 300]), ('ext', '0002303900000064'),
                ('large', [RS, 555, 7]), ('large', [RS, 1000, 1]), ('ext', '0002ea6000000065'),
                ('comm', rng.choice((NO_EXPORT, NO_ADVERTISE)))]

    def add(self, m, p, path, attrs, listed):
        self.register(m, p, listed)
        self.c.routes[m.ip][p] = {'origin': 0, 'path': path, 'nh': m.ip,
                                  'med': self.rng.choice((0, 10, 100)), **attrs}
        # Later RPKI changes are their own step: with new filters they would be two changes.
        if not self.started and self.rng.random() < .4 and ip_network(p).prefixlen >= 8:
            self.roa(p, path[-1])

    def fixed(self, p):
        """Would a change here make a limited member's admitted set depend on refresh order?"""
        return any(ip_network(p).overlaps(ip_network(q)) for m in self.limited()
                   for q in self.c.routes[m.ip])

    def roa(self, p, origin):
        net, rng = ip_network(p), self.rng
        parent = str(net.supernet(new_prefix=max(net.prefixlen - rng.choice((0, 0, 4)), 1)))
        size = ip_network(parent).prefixlen
        if not self.fixed(parent):
            self.c.roas.add((parent, rng.choice((net.prefixlen, net.prefixlen, size)),
                             rng.choice((origin, origin, 8888))))

    def limited(self):
        return [m for m in self.c.members if m.limit < 100 and not m.down]

    def lists(self, up):
        """Registry data, export flags and authorized origins of one or two members."""
        rng = self.rng
        for m in rng.sample(up, min(2, len(up))):
            m.blackholes = self.c.ixp or rng.random() < .7
            if m in self.limited():
                continue
            m.prefixes.discard(rng.choice(sorted(m.prefixes)))
            m.prefixes.add(rng.choice(sorted(self.c.routes[m.ip])))
            if not self.c.ixp:
                m.origins = {m.asn, rng.choice(self.asns)}

    def limit(self, up):
        rng, limited = self.rng, self.limited()
        if self.c.block:
            m = limited[0] if limited else rng.choice(up)
            m.limit = max(1, m.limit + rng.choice((-1, 1, 2))) if limited else 2
        elif len(up) > 3:
            rng.choice(up).limit = 1

    def rpki(self, _up):
        rng, roas = self.rng, self.c.roas
        free = [r for r in sorted(roas) if not self.fixed(r[0])]
        for prefix, size, asn in rng.sample(free, min(3, len(free))):
            roas.discard((prefix, size, asn))
            if rng.random() < .6:
                roas.add((prefix, size, rng.choice(self.asns) if asn == 8888 else 8888))
        for p in rng.sample(self.used, 3):
            self.roa(p, rng.choice(self.asns))

    def state(self, change, moved=()):
        """Copy the exchange with its expected tables; the reference marks closed sessions."""
        expected = self.reference.tables(self.c)
        return change, moved, copy.deepcopy(self.c), expected

    def history(self):
        """Yield (change, members whose session or routes change, exchange, expected tables)."""
        rng, c = self.rng, self.c
        yield self.state('initial')
        self.started = True
        for change in rng.sample(('lists', 'limit', 'rpki', 'restart', 'join', 'leave', 'mixed', 'update'),
                                 rng.randint(3, 6)):
            up = [m for m in c.members if not m.down]
            moved = ()
            if change in ('restart', 'mixed'):  # may come back with other routes
                m = rng.choice(up)
                moved = m.ip,
                routes, c.routes[m.ip] = c.routes[m.ip], {}
                yield self.state('drop', moved)
                c.routes[m.ip] = routes
                if change == 'mixed':
                    self.announce(m)
                    self.lists([x for x in up if x is not m])
            elif change == 'update':  # without a new session
                m = rng.choice([m for m in up if m not in self.limited()])
                moved = m.ip,
                self.announce(m)
            elif change == 'join':
                self.join()
                moved = c.members[-1].ip,
            elif change == 'leave':
                gone = rng.choice(up)
                c.members.remove(gone)
                del c.routes[gone.ip]
            else:
                getattr(self, change)(up)
            yield self.state(change, moved)
