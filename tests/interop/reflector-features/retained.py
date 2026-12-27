"""Family-scoped GR retention beside a watched receiver and neighbor counters."""

import json

from lab import Router, attrs, check, eventually, ip, reflect, wire


def neighbor(r, n):
    return json.loads(r.cli('-j', 'neighbor', ip(n)))


def retention(row):
    return {entry['family']: (entry['phase'], entry.get('stale_routes'))
            for entry in row.get('gr_retention', [])}


def wait_row(r, n, ready, timeout=8):
    def read():
        row = neighbor(r, n)
        return row if ready(row) else None
    return eventually(read, timeout)


def run(rng):
    source, watcher, counted = rng.sample(range(11, 39), 3)
    tag, count_tag = rng.sample(range(1, 200), 2)
    gr = 'graceful_restart = true\n'
    r = Router(1, {n: 'v4 v6' for n in (source, watcher, counted)}, {
        source: gr + 'gr_stale_routes_time = 2',
        counted: gr + 'gr_stale_routes_time = 8',
    })

    # A re-established dual-stack GR peer sends only IPv4 EOR.
    # The watcher loses IPv4 at once, keeps IPv6 after the EOR, and loses
    # IPv6 only when its own stale timer expires without an IPv6 EOR.
    v4 = f'10.{tag}.1.0/24'
    v6 = f'2001:db8:{tag:x}::/48'
    a4 = attrs(med=1)
    a6 = attrs(nh='2001:db8::1', med=2)
    src = r.peer(source, restart=10, forwarding=('v4', 'v6'))
    watch = r.peer(watcher)
    src.put('v4', v4, a4)
    src.put('v6', v6, a6)
    rows = [('v4', v4, reflect(a4, source, r)),
            ('v6', v6, reflect(a6, source, r))]
    watch.expect(rows)

    src.close()
    wait_row(r, source, lambda row: row['state'] != 'Established' and retention(row))
    watch.expect(rows)
    src = r.peer(source, restart=10, restarting=True, forwarding=('v4', 'v6'))
    awaited = {'ipv4_unicast': ('gr_awaiting_eor', 1),
               'ipv6_unicast': ('gr_awaiting_eor', 1)}
    wait_row(r, source, lambda row: row['state'] == 'Established'
             and retention(row) == awaited)
    src.send(wire.eor('v4'))
    v6_only = [('v6', v6, reflect(a6, source, r))]
    watch.expect(v6_only, rule='retained.v4-eor-scope', mutant=rows)
    wait_row(r, source, lambda row: retention(row) == {
        'ipv6_unicast': ('gr_awaiting_eor', 1)})
    watch.expect(v6_only, rule='retained.v6-still-stale', mutant=[])
    watch.expect([], timeout=6, rule='retained.v6-stale-expiry', mutant=v6_only)

    # The RIB-owned neighbor retention rows carry per-family
    # stale counts while the session is down, keep them while the
    # reconnected session awaits End-of-RIB, and clear family by family.
    v4s = [f'10.{count_tag}.10.0/24', f'10.{count_tag}.11.0/24']
    v6s = [f'2001:db8:{count_tag:x}:1::/64', f'2001:db8:{count_tag:x}:2::/64',
           f'2001:db8:{count_tag:x}:3::/64']
    peer = r.peer(counted, restart=10, forwarding=('v4', 'v6'))
    for i, prefix in enumerate(v4s):
        peer.put('v4', prefix, attrs(nh=ip(counted), med=10 + i))
    for i, prefix in enumerate(v6s):
        peer.put('v6', prefix, attrs(nh='2001:db8::1', med=20 + i))
    live = wait_row(r, counted, lambda row: row['state'] == 'Established'
                    and row['prefixes_received'] == 5
                    and row['prefixes_received_ipv4'] == 2
                    and row['prefixes_received_ipv6'] == 3)
    assert 'gr_retention' not in live and live['gr_retention_available'] is True

    peer.close()
    down = wait_row(r, counted, lambda row: row['state'] != 'Established'
                    and retention(row))
    down_counts = {'ipv4_unicast': ('gr_restart', 2),
                   'ipv6_unicast': ('gr_restart', 3)}
    check('retained.down-counts', retention(down), down_counts,
          {'ipv4_unicast': ('gr_restart', 0),
           'ipv6_unicast': ('gr_restart', 0)})
    assert all(row['remaining_seconds'] > 0 for row in down['gr_retention'])

    peer = r.peer(counted, restart=10, restarting=True, forwarding=('v4', 'v6'))
    awaiting = {'ipv4_unicast': ('gr_awaiting_eor', 2),
                'ipv6_unicast': ('gr_awaiting_eor', 3)}
    reconnected = wait_row(r, counted, lambda row: row['state'] == 'Established'
                           and retention(row) == awaiting)
    assert reconnected['gr_retention_available'] is True
    peer.send(wire.eor('v4'))
    after_v4 = wait_row(r, counted, lambda row: retention(row) == {
        'ipv6_unicast': ('gr_awaiting_eor', 3)})
    v6_row = retention(after_v4)
    check('retained.v4-eor-clears', v6_row,
          {'ipv6_unicast': ('gr_awaiting_eor', 3)}, awaiting)
    peer.send(wire.eor('v6'))
    cleared = wait_row(r, counted, lambda row: not retention(row))
    assert cleared['gr_retention_available'] is True
    check('retained.cleared', retention(cleared), {}, v6_row)
