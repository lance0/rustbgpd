"""Conditional advertisements, receive-side prefix ORF and outbound prefix limits."""
import ipaddress
import struct
import time
from lab import Router, attrs, reflect, wire

ADD, REMOVE, CLEAR, DEFER, IMMEDIATE = 0, 0x40, 0x80, 2, 1

def inside(base, plen, offset=0):
    n = ipaddress.ip_network(base)
    return str(ipaddress.ip_network((int(n.network_address) + (offset << (n.max_prefixlen - plen)), plen)))

def route_attrs(rng, family):
    a = attrs(origin=rng.randrange(3), path=[65100 + rng.randrange(20)], lp=rng.choice((100, 200)),
              med=rng.randrange(1000), nh='192.0.2.1' if family == 'v4' else '2001:db8::1')
    if rng.random() < .5: a['comm'] = [65000 << 16 | rng.randrange(1, 1000)]
    if rng.random() < .5: a['large'] = [[65000, rng.randrange(1, 1000), rng.randrange(1, 1000)]]
    if rng.random() < .5: a['ext'] = ['0002ea6100000064']
    return a

def orf_caps(family):
    return bytes([3, 7]) + struct.pack('!HBB', 1 if family == 'v4' else 2, 0, 1) + b'\x01\x40\x02'

def orf_entry(action, deny, seq, prefix, lo=0, hi=0):
    head = action | (0x20 if deny else 0)
    if action == CLEAR: return bytes([head])
    net = ipaddress.ip_network(prefix); plen = net.prefixlen
    return bytes([head]) + struct.pack('!IBBB', seq, lo, hi, plen) + net.network_address.packed[:(plen + 7) // 8]

def orf_update(family, entries, when):
    group = b''.join(orf_entry(*e) for e in entries)
    body = (struct.pack('!HBB', 1 if family == 'v4' else 2, 0, 1)
            + bytes([when, 64]) + struct.pack('!H', len(group)) + group)
    return b'\xff' * 16 + struct.pack('!HB', 19 + len(body), 5) + body

def orf_permits(entries, prefix):
    if not entries: return True
    route = ipaddress.ip_network(prefix)
    for _, deny, _, p, lo, hi in sorted(entries, key=lambda e: e[2]):
        net = ipaddress.ip_network(p)
        if not route.subnet_of(net): continue
        low, high = (net.prefixlen, net.prefixlen) if not (lo or hi) else (
            max(net.prefixlen, lo), route.max_prefixlen if not hi else hi)
        if low <= route.prefixlen <= high: return not deny
    return False

def run(rng):
    fam = rng.choice(('v4', 'v6')); tag = rng.randrange(1, 250)
    if fam == 'v4':
        cbase, payload, distract = f'10.{tag}.0.0/16', f'203.2.{tag}.0/24', f'203.3.{tag}.0/24'
        obase, extra = f'172.{16 + tag % 16}.0.0/16', f'198.51.{tag}.0/24'
    else:
        cbase, payload, distract = f'2001:db8:{tag:x}::/48', f'2001:db8:aaaa:{tag:x}::/64', f'2001:db8:bbbb:{tag:x}::/64'
        obase, extra = f'2001:db8:cccc:{tag:x}::/64', f'2001:db8:dddd:{tag:x}::/64'
    clen, olen = ipaddress.ip_network(cbase).prefixlen, ipaddress.ip_network(obase).prefixlen
    if rng.random() < .5:
        ge, le = clen + 4, clen + 8
        croute, cpfx = inside(cbase, ge, 1), f'[{{ prefix = "{cbase}", ge = {ge}, le = {le} }}]'
    else:
        croute = inside(cbase, clen + 8, 1); cpfx = f'["{croute}"]'
    advertise_if = rng.choice(('present', 'absent'))
    oroutes = [inside(obase, olen + d) for d in (0, 4, 8, 12)]
    allowed, denied = inside(obase, olen + 6, 1), inside(obase, olen + 10, 1)
    limit = len(oroutes) + 5
    opts = {21: 'conditional_advertisements = ["gate"]', 22: 'prefix_orf_receive = true',
            23: f'max_prefixes_out_{"ipv4" if fam == "v4" else "ipv6"}_unicast = {limit}'}
    extra_toml = (
        '[policy.definitions.controlled]\ndefault_action = "deny"\n'
        '[[policy.definitions.controlled.statements]]\naction = "permit"\n'
        f'prefix = "{payload}"\n\n[policy.conditional_advertisements.gate]\n'
        'advertise_policy = "controlled"\n'
        f'advertise_if = "{advertise_if}"\ncondition_prefixes = {cpfx}\nsettle_time = 0\n')
    peers = {n: fam for n in (11, 12, 13, 21, 22, 23, 24)}
    r = Router(1, peers, options=opts, extra=extra_toml)
    c = {n: r.peer(n, caps=orf_caps(fam) if n == 22 else b'') for n in peers}
    routes = {}

    def rows(inc=None):
        return [(fam, p, reflect(a, src, r)) for p, (src, a) in routes.items() if inc is None or inc(p)]

    def advertise(src, p, a=None):
        a = a or route_attrs(rng, fam); c[src].put(fam, p, a); routes[p] = (src, a); return a

    def withdraw(src, p):
        c[src].put(fam, p, None); del routes[p]

    def cond_expect(rule):
        open_ = (croute in routes) == (advertise_if == 'present')
        c[21].expect(rows(lambda p: p != payload or open_), rule=rule,
                     mutant=rows(lambda p: p != payload or not open_))

    try:
        ca = advertise(11, croute); advertise(12, payload); advertise(12, distract)
        c[24].expect(rows(), rule='filters.conditional-control', mutant=rows(lambda p: p != payload))
        time.sleep(.1); cond_expect('filters.conditional-initial')
        withdraw(11, croute); cond_expect('filters.conditional-flip')
        advertise(11, croute, ca); cond_expect('filters.conditional-return')
        for p in oroutes: advertise(13, p)
        c[24].expect(rows())
        first = [(ADD, True, 5, oroutes[2], 0, 0), (ADD, False, 10, obase, olen + 4, olen + 8)]
        gate = lambda p: orf_permits(first, p)
        if rng.choice((IMMEDIATE, DEFER)) == DEFER:
            c[22].send(orf_update(fam, first, DEFER)); time.sleep(.15)
            c[22].expect([], timeout=0, rule='filters.orf-defer-gate', mutant=rows(gate))
            c[22].send(wire.refresh(fam))
        else:
            c[22].send(orf_update(fam, first, IMMEDIATE))
        c[22].expect(rows(gate), rule='filters.orf-filter', mutant=rows())
        advertise(13, allowed); advertise(13, denied); c[24].expect(rows()); time.sleep(.1)
        old_filtered = rows(gate)
        c[22].expect(old_filtered, rule='filters.orf-dynamic', mutant=rows())
        # Remove the exact exception, not the overlapping length range.
        c[22].send(orf_update(fam, [(REMOVE, *first[0][1:])], IMMEDIATE))
        remaining = rows(lambda p: orf_permits(first[1:], p))
        c[22].expect(remaining, rule='filters.orf-remove-one', mutant=rows())
        replaced = (ADD, False, 1, oroutes[0], 0, 0)
        c[22].send(orf_update(fam, [(CLEAR, False, 0, None), replaced], IMMEDIATE))
        c[22].expect(rows(lambda p: orf_permits([replaced], p)), rule='filters.orf-replace', mutant=remaining)
        cleared = rows(lambda p: orf_permits([replaced], p))
        c[22].send(orf_update(fam, [(CLEAR, False, 0, None)], IMMEDIATE))
        c[22].expect(rows(), rule='filters.orf-clear', mutant=cleared)
        c[23].expect(rows(), rule='filters.limit-admit', mutant=[])
        advertise(12, extra); c[24].expect(rows()); time.sleep(.15)
        c[23].expect(rows(lambda p: p != extra), timeout=0, rule='filters.limit-block', mutant=rows())
        withdraw(12, distract); c[24].expect(rows())
        c[23].expect(rows(), rule='filters.limit-recover', mutant=rows(lambda p: p != extra))
    finally:
        for peer in c.values(): peer.close()
        r.stop()
