"""Independent route-server reference, written from the documentation listed in README.md."""

import copy
from ipaddress import ip_network

RS, RS_BLACKHOLE = 60000, 60001 << 16 | 666
BLACKHOLE, NO_EXPORT, NO_ADVERTISE = 0xFFFF029A, 0xFFFFFF01, 0xFFFFFF02
TRANSIT_FREE = {174, 3356}
BOGONS = ip_network('10.0.0.0/8'), ip_network('fc00::/7')
CONTROLS = {0, 1, 101, 102, 103}
VALID, NOT_FOUND, INVALID = range(3)  # in order of preference


def covers(outer, net):
    outer = ip_network(outer)
    return outer.version == net.version and net.subnet_of(outer)


def rpki(net, origin, roas):
    """RFC 6811 origin validation."""
    found = [asn == origin and net.prefixlen <= size
             for prefix, size, asn in roas if covers(prefix, net)]
    return VALID if any(found) else INVALID if found else NOT_FOUND


def marked(route):
    return (BLACKHOLE in route.get('comm', ()) or RS_BLACKHOLE in route.get('comm', ())
            or [60001, 666, 0] in route.get('large', ())
            or '0002ea610000029a' in route.get('ext', ()))


def private(asn):
    # 0, AS_TRANS, documentation, private and reserved numbers.
    return asn in (0, 23456) or 64496 <= asn <= 65551 or asn >= 4200000000


def accept(c, m, prefix, route):
    """Return the origin validation state of an accepted route, None for a rejected one."""
    net, path = ip_network(prefix), route['path']  # 'unknown' holds an Only to Customer attribute
    shortest, longest = (8, 24) if net.version == 4 else (12, 48)
    blackhole = not c.ixp and marked(route)
    if ('aset' in route or 'unknown' in route or path[0] != m.asn or RS in path or route['nh'] != m.ip
            or TRANSIT_FREE.intersection(path) or any(covers(b, net) for b in BOGONS)):
        return None
    if net.prefixlen > longest and not blackhole:
        return None
    # Only the ARouteServer context sets these three.
    if not c.ixp and (net.prefixlen < shortest or len(path) > 32 or any(map(private, path))):
        return None
    state = rpki(net, path[-1], c.roas)
    listed = any(covers(p, net) if blackhole or c.longer else ip_network(p) == net for p in m.prefixes)
    if blackhole:  # skips the ordinary length and origin validation rules
        return state if listed and path[-1] in m.origins else None
    if state == INVALID:
        return None
    if m.open:  # IXP Manager then skips the origin check as well
        return state if c.ixp or path[-1] in m.origins else None
    if path[-1] in m.origins and (listed or c.ixp and state == VALID):
        return state
    return None


def prepends(route, asn):
    """Number of copies toward this member, None if the member sent no permission for it."""
    comm, large = route.get('comm', ()), route.get('large', ())
    short = asn < 65536  # a standard form exists
    if short and asn in comm or [RS, 0, asn] in large:
        return None
    if ((RS in comm or [RS, 0, 0] in large)
            and not (short and RS << 16 | asn in comm or [RS, 1, asn] in large)):
        return None
    for target in (asn, 0):
        counts = [n - 100 for admin, n, who in large if admin == RS and n > 100 and n < 104 and who == target]
        if counts:
            return max(counts)
    return 0


def export(c, target, route):
    """Return the attributes this member receives, or None."""
    comm, blackhole = route.get('comm', ()), not c.ixp and marked(route)
    copies = prepends(route, target.asn)
    if (copies is None or NO_ADVERTISE in comm or c.ixp and NO_EXPORT in comm
            or blackhole and not target.blackholes):
        return None
    out = dict(route, path=[route['path'][0]] * copies + route['path'],
               unknown=[[0xC0, 35, f'{RS:08x}']])  # RFC 9234: Only to Customer
    out['comm'] = {x for x in comm if x >> 16 not in (0, RS)}
    out['large'] = [x for x in route.get('large', ())
                    if x[0] != RS or not c.ixp and x[1] not in CONTROLS]
    if blackhole:
        out['comm'] = out['comm'] - {RS_BLACKHOLE} | {BLACKHOLE}
        out['large'] = [x for x in out['large'] if x != [60001, 666, 0]]
        out['ext'] = [x for x in route.get('ext', ()) if x != '0002ea610000029a']
    return out


def signature(route):
    """The compared attributes, in a form that can go into a set."""
    return (route['origin'], tuple(route['path']), route['nh'], route.get('med'),
            *(tuple(sorted(map(str, route.get(name, ())))) for name in ('comm', 'large', 'ext')),
            *(tuple(row[1:]) for row in route.get('unknown', ())))  # without the Partial flag


class Reference:
    def __init__(self):
        self.held = {}  # what a member's prefix limit has admitted so far
        self.last = [], []
        self.sent = {}  # the routes members announced before the change

    def admitted(self, c, m):
        """Accepted routes within the prefix limit: {prefix: origin validation state}."""
        routes = {} if m.down else c.routes[m.ip]
        states = {p: accept(c, m, p, route) for p, route in routes.items()}
        counted = [p for p in states if c.received or states[p] is not None]
        if not c.block and len(counted) > m.limit:
            m.down = True
            # The routes up to the limit pass before the next one closes the session.
            self.early += [(m.ip, p, routes[p]) for p in counted[:m.limit] if states[p] is not None]
            return {}
        # A full limit keeps what it has and withholds new prefixes.
        held = [p for p in self.held.get(m.ip, ()) if p in counted]
        held += [p for p in counted if p not in held][:max(0, m.limit - len(held))]
        self.held[m.ip] = held
        return {p: states[p] for p in held if states[p] is not None}

    def tables(self, c):
        """Return the best routes {(peer, prefix)}, {member: {prefix: route}} and passing routes.

        A policy change reaches accepted routes only when the peer has sent them again. Until
        then an old route may meet new export rules, so the passing routes combine both. A
        member's old routes may also meet its new import rules before it replaces them.
        """
        candidates, self.early = {}, []
        for m in c.members:
            self.early += [(m.ip, p, route) for p, route in self.sent.get(m.ip, {}).items()
                           if accept(c, m, p, route) is not None]
            for p, state in self.admitted(c, m).items():
                route = c.routes[m.ip][p]
                rank = state, len(route['path']), route['med'], c.members.index(m)
                candidates.setdefault(p, []).append((rank, m, route))
        best, tables = set(), {m.ip: {} for m in c.members if not m.down}
        for p, rows in candidates.items():
            rows.sort(key=lambda row: row[0])
            best.add((rows[0][1].ip, p))
            for target in c.members:
                if target.ip in tables:
                    # Split horizon excludes the source session, not its whole AS.
                    routes = [export(c, target, route) for _, m, route in rows if m.ip != target.ip]
                    if any(routes):
                        tables[target.ip][p] = next(filter(None, routes))
        now = [(m.ip, p, route) for p, rows in candidates.items() for _, m, route in rows], c.members
        passing = {(target.ip, p, *signature(out))
                   for target in [*self.last[1], *now[1]]
                   for ip, p, route in self.last[0] + now[0] + self.early
                   if ip != target.ip and (out := export(c, target, route))}
        self.last, self.sent = copy.deepcopy((now, c.routes))
        return best, tables, passing
