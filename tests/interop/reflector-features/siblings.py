"""Compare a negotiated Add-Path feed and a single-best feed across source loss."""

import json

from lab import Router, attrs, ip, reflect, wire
from lifecycle import LLGR_STALE


def verify(router, n, peer, prefix, paths, rule, wrong):
    def rows(values):
        return [('v4', prefix, a) for a in values]

    peer.expect(rows(paths), timeout=8, rule=rule, mutant=rows(wrong))
    sent = json.loads(router.cli('-j', 'rib', 'advertised', ip(n)))
    advertised = sorted((a['prefix'], a.get('path_id', 0), a['med']) for a in sent)
    received = sorted((key, pid, a['med']) for (_, key, pid), a in peer.table.items())
    assert advertised == received, (rule, advertised, received)


def run(rng):
    restart = 'graceful_restart = true\nllgr_stale_time = 15\n'
    send = restart + 'add_path = { send = true, send_max = 2 }'
    r = Router(1, {11: 'v4', 12: 'v4', 13: 'v4'},
               {11: restart + 'add_path = { receive = true }', 12: send, 13: send})
    source = r.peer(11, add=True, restart=2, llgr=5)
    multi = r.peer(12, add=True, restart=2, llgr=5)
    plain = r.peer(13, restart=2)
    prefix = f'10.{rng.randrange(1, 224)}.1.0/24'

    def announce(pid, med):
        a = attrs(nh=ip(11), med=med)
        source.put('v4', prefix, a, pid)
        return reflect(a, 11, r)

    def compare(n, peer, paths, rule, wrong):
        verify(r, n, peer, prefix, paths, rule, wrong)

    def events():
        rows = [json.loads(line) for line in r.cli('-j', 'events').splitlines()]
        return [(row['event_type'], row['path_id']) for row in sorted(rows, key=lambda e: e['event_id'])
                if row['prefix'] == prefix]

    a = announce(41, 10)
    b = announce(42, 20)
    c = announce(43, 30)
    source.send(wire.eor('v4'))
    compare(12, multi, [a, b], 'siblings.limit', [a, b, c])
    compare(13, plain, [a], 'siblings.negotiation', [a, b])
    c = announce(43, 5)
    compare(12, multi, [c, a], 'siblings.new-best', [a, b])
    compare(13, plain, [c], 'siblings.replace', [a])
    source.put('v4', prefix, None, 43)
    compare(12, multi, [a, b], 'siblings.refill', [a])
    compare(13, plain, [a], 'siblings.restore', [c])
    # The event feed follows the selected path, not every wire withdrawal.
    history = events()
    assert history[-2:] == [('best_changed', 43), ('best_changed', 41)], history
    assert not any(kind == 'withdrawn' for kind, _ in history)

    source.close()
    stale = [p | dict(comm=[LLGR_STALE]) for p in (a, b)]
    compare(12, multi, stale, 'siblings.promotion', stale[:1])
    # RFC 9494 section 4.6: a non-LLGR internal peer gets the compatibility form.
    fallback = a | dict(lp=0, comm=[LLGR_STALE, 0xffffff01])
    compare(13, plain, [fallback], 'siblings.compatibility', stale[:1])
    compare(12, multi, [], 'siblings.expiry', stale[1:])
    compare(13, plain, [], 'siblings.single-expiry', [fallback])
    assert events()[-1][0] == 'withdrawn'

    # With no LLGR tuple on the new session, both paths expire at GR timeout.
    source = r.peer(11, add=True, restart=2)
    a, b = announce(41, 10), announce(42, 20)
    source.send(wire.eor('v4'))
    compare(12, multi, [a, b], 'siblings.return', [a])
    source.close()
    compare(12, multi, [], 'siblings.gr-expiry', [b])
