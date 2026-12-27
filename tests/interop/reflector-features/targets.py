"""RT-Constrain membership changes for VPN routes across two route reflectors."""
from struct import pack
from lab import Router, attrs, ip, reflect
CLIENTS = {'a': 11, 'b': 12, 'c': 13}
RTC = ('a', 'b')

def rt_hex(rt):
    asn, local = map(int, rt.split(':'))
    return pack('!BBHI', 0, 2, asn, local).hex()
def run(rng):
    family = rng.choice(('vpn', 'vpn6'))
    attach = {c: rng.choice((1, 2)) for c in CLIENTS}
    if len(set(attach.values())) == 1:
        attach[rng.choice(tuple(CLIENTS))] = 3 - attach['a']
    fams = {c: (family if c == 'c' else f'{family} rtc') for c in CLIENTS}
    rrs = {rr: Router(rr, {3 - rr: f'{family} rtc'} |
            {n: fams[c] for c, n in CLIENTS.items() if attach[c] == rr},
            {3 - rr: 'route_reflector_client = false'}) for rr in (1, 2)}
    peers = {c: rrs[attach[c]].peer(n) for c, n in CLIENTS.items()}
    mems = {c: {} for c in RTC}
    rtc_routes, vpn = {}, {}

    rts = [f'{rng.randrange(65000, 65006)}:{i + 1}' for i in range(3)]
    specs = [('a', [rts[0]]), ('b', [rts[1]]), ('c', [rts[0], rts[2]]), ('a', [])]
    keys = []
    for i, (src, route_rts) in enumerate(specs):
        rd, label = f'{65000 + i}:{rng.randrange(1, 10000)}', rng.randrange(16, 1 << 20)
        if family == 'vpn':
            prefix, nh = f'10.{rng.randrange(1, 250)}.{i}.0/24', f'192.0.2.{rng.randrange(1, 250)}'
        else:
            prefix = f'2001:db8:{rng.randrange(1, 4096):x}:{i + 1:x}::/64'
            nh = f'2001:db8:ffff::{rng.randrange(1, 250):x}'
        ext = sorted([rt_hex(rt) for rt in route_rts] or [pack('!BBHI', 0, 3, 65100, 1).hex()])
        send = attrs(origin=rng.randrange(3), path=[rng.randrange(65100, 65500)],
                     lp=rng.choice((90, 100, 110)), med=rng.randrange(1000), nh=nh,
                     comm=sorted([(64512 << 16) + rng.randrange(1, 999)]),
                     large=sorted([[64512, rng.randrange(1, 99), rng.randrange(1, 99)]]), ext=ext)
        keys.append(key := f'{rd}|{prefix}')
        vpn[key] = (src, send | {'label': label}, route_rts)
        peers[src].put(family, f'{rd}|{label}|{prefix}', send)

    def path(src, obs):
        a, b = attach[src], attach[obs]
        return [a] if a == b else [a, b]

    def vpn_row(obs, key):
        src, base, _ = vpn[key]
        return (family, key, reflect(base, CLIENTS[src], *[rrs[r] for r in path(src, obs)]))

    def table(obs, mode=None, rewrite=True):
        rows = []
        if obs in RTC:
            # The locally originated default wins, even while a client's
            # wildcard membership below opens that client's VPN filter.
            rows.append(('rtc', '*', attrs(path=[], nh=ip(attach[obs]))))
            for key, (src, origin_as, base) in rtc_routes.items():
                if src == obs:
                    continue
                hop = path(src, obs)
                row = reflect(base, CLIENTS[src], *[rrs[r] for r in hop])
                if rewrite and origin_as == 65000:
                    row = row | {'oid': ip(hop[-1]), 'nh': ip(hop[-1])}
                rows.append(('rtc', key, row))
        for key, (src, _, route_rts) in vpn.items():
            if src == obs:
                continue
            if obs in RTC:
                m = mems[obs]
                want = {rt for rt in m.values() if rt}
                ok = (mode != 'no-default' and '*' in m) or bool(want & set(route_rts))
                ok = True if mode == 'open' else False if mode == 'closed' else ok
                if not ok:
                    continue
            rows.append(vpn_row(obs, key))
        return rows

    def verify(controls=None):
        for obs in CLIENTS:
            expected = table(obs)
            if controls and obs in controls:
                rule, mutant = controls[obs]
                peers[obs].expect(expected, rule=rule, mutant=mutant)
            else:
                peers[obs].expect(expected)

    def add(c, origin_as, rt=None):
        route = '*' if rt is None else f'{origin_as}|{rt}'
        base = attrs(origin=rng.randrange(3), path=[], lp=rng.choice((100, 120)),
                     med=rng.randrange(100), nh=f'192.0.2.{rng.randrange(1, 250)}')
        peers[c].put('rtc', route, base)
        if rt is None:
            mems[c]['*'] = None
        else:
            mems[c][route], rtc_routes[route] = rt, (c, origin_as, base)

    def drop(c, route):
        peers[c].put('rtc', route, None)
        mems[c].pop(route, None)
        rtc_routes.pop(route, None)

    verify({'a': ('rtc-strict-empty-fail-open', table('a', 'open')),
            'c': ('rtc-no-capability-unfiltered', [])})
    ra, rb, ra2 = f'65000|{rts[1]}', f'65002|{rts[2]}', f'65003|{rts[0]}'
    add('a', 65000, rts[1])
    add('b', 65002, rts[2])
    verify({'a': ('rtc-membership-match', table('a', 'closed')),
            'b': ('rtc-originator-rewrite', table('b', rewrite=False))})
    drop('a', ra)
    add('a', 65003, rts[0])
    drop('b', rb)
    add('b', 65002)
    verify({'a': ('rtc-leave-withdraws', table('a') + [vpn_row('a', keys[1])]),
            'b': ('rtc-default-wildcard', table('b', 'no-default'))})
    drop('a', ra2)
    drop('b', '*')
    verify({'b': ('rtc-default-withdraws', table('b') + [vpn_row('b', keys[0])])})
