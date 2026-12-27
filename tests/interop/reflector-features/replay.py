"""Check replay contents and boundaries, then separate GR retention from LLGR."""

import json
from lab import Router, attrs, check, eventually, ip, reflect, wire
from mp import _route


def refresh(peer, family, enhanced, rows):
    peer.send(wire.refresh(family))
    trace = []
    end = wire.refresh(family, 2) if enhanced else wire.eor(family)

    def complete():
        for kind, body in peer.read():
            if kind == 5:
                trace.append(wire.msg(kind, body))
            elif kind == 2:
                for f, k, _, a in wire.parse_update(body):
                    trace.append((f, k, a) if k else wire.eor(f))
        return end in trace

    eventually(complete)
    begin = [wire.refresh(family, 1)] if enhanced else []
    payload = [row for row in rows if row[0] == family]
    assert payload
    assert trace[:len(begin)] == begin and trace[-1] == end, trace
    check(f'{family} {"enhanced" if enhanced else "plain"} refresh',
          sorted(trace[len(begin):-1], key=lambda row: row[1]),
          sorted(payload, key=lambda row: row[1]), [])


def run(rng):
    # Keep RTC separate so a membership change cannot hide a VPN replay error.
    profiles = {n: ' '.join(f for f in wire.FAMILIES if f != 'rtc') if n < 20 else 'rtc'
                for n in (11, 12, 13, 21, 22, 23)}
    opts = 'graceful_restart = true\nllgr_stale_time = 15'
    r = Router(1, profiles, {n: opts for n in profiles})
    tag = rng.randrange(1, 220)
    for source in (11, 21):
        families = profiles[source].split()
        tx = r.peer(source, restart=2, llgr=3)
        plain, enhanced = (r.peer(n, restart=2, llgr=3, enhanced=n == source+2)
                           for n in (source+1, source+2))
        default = [('rtc', '*', attrs(path=[], nh=ip(1)))] if source == 21 else []
        rows = default.copy()
        for f in families:
            key = {'v4': f'10.{tag}.1.0/24', 'v6': f'2001:db8:{tag:x}::/48',
                   'vpn': f'65000:1|100|10.{tag}.2.0/24', 'evpn': '2:1',
                   'rtc': f'65100|65000:{tag}'}.get(f) or _route(f, tag, 1, 'a')
            a = attrs(nh='2001:db8::1' if f in ('v6', 'lu6', 'vpn6') else ip(source),
                      med=tag, path=[] if f == 'rtc' else [65100])
            if f in ('vpn', 'vpn6', 'evpn'):
                a['ext'] = ['0002fde800000001']
            tx.put(f, key, a)
            tx.send(wire.eor(f))
            # Decode just the input key and label, never the daemon's selection.
            _, dest, _, values = wire.parse_update(wire.update(f, [(key, 0)], [], a)[19:])[0]
            rows.append((f, dest, reflect(values, source, r)))
        for p in (plain, enhanced):
            p.expect(rows)
            for f in families:
                refresh(p, f, p is enhanced, rows)
            p.expect(rows)
        tx.close()
        eventually(lambda source=source: any(p['address'] == ip(source) and p['state'] != 'Established'
                               for p in json.loads(r.cli('-j', 'neighbor'))))
        enhanced.expect(rows, rule='GR retention', mutant=default)
        stale = default + [(f, k, a | dict(comm=[0xffff0006])) for f, k, a in rows if k != '*']
        enhanced.expect(stale, rule='LLGR promotion', mutant=rows)
        plain.expect(stale)
        enhanced.expect(default, rule='LLGR expiry', mutant=stale, timeout=6)
        plain.expect(default)
