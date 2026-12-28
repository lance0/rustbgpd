"""Same resolved member data for both servers, the wire senders and the control."""

import random

from cases import Case, Member, server

SERVERS = (2, 3)
NATIVE = (11, 12, 13)
GUEST = 41
# Each triple includes a bulk replay, filter change or server replacement.
HEAVY = ('gr', 'cold', 'irr', 'roa', 'upgrade')
OTHERS = ('join', 'leave', 'offline', 'limit', 'shutdown', 'blackhole', 'deny', 'only', 'expire', 'slow')


def schedule(seed):
    rng = random.Random(seed)
    heavy, others = list(HEAVY), list(OTHERS)
    while True:
        rng.shuffle(heavy)
        rng.shuffle(others)
        groups = [[event, *others[i * 2 : i * 2 + 2]] for i, event in enumerate(heavy)]
        # One configuration writer per server. Don't restart a server while
        # testing its cache, prefix latch or suspended socket.
        conflicts = ({'join', 'irr', 'expire', 'limit'}, {'offline', 'roa'},
                     {'upgrade', 'offline'}, {'upgrade', 'slow'}, {'upgrade', 'limit'},
                     {'upgrade', 'join'}, {'roa', 'limit'})
        if all(len(c.intersection(g)) < 2 for c in conflicts for g in groups):
            return groups


def prefix(v, i, j=0):
    if v == 4:
        return f'{45 + j // 256}.{i}.{j % 256}.0/24'
    return f'2600:{i}:{j:x}::/48' if j else f'2600:{i}::/48'


def routes(v, i, size):
    count = size if i in (14, 15) else 1 if i in NATIVE else 2
    for j in range(count):
        yield prefix(v, i, j)


def exchange(size, change=None):
    c = Case(4, False, False, False, False)
    for v in (4, 6):
        length = 24 if v == 4 else 48
        for i in range(11, GUEST + int(change == 'join')):
            asn = 20000 + i
            registered = set(routes(v, i, size))
            if i == 25 and change == 'irr':
                registered.remove(prefix(v, i))
            if i == 27:
                registered.add(prefix(v, i, 3))  # listed, wrong ROA; .2 is unlisted
                c.roas.add((prefix(v, i, 3), length, 21000))
            if i in (16, 19):
                registered.add(prefix(v, i, 2))  # marker and over-limit route
            origin = 21000 if change == 'roa' and i == 26 else asn
            c.roas.add((prefix(v, i), length, origin))
            c.members.append(Member(server(v, i), asn, {asn}, registered, False,
                                    limit=2 if i == 19 else max(10, size + 1)))
    return c
