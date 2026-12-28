"""Identical attributes are not a reason to coalesce distinct Add-Path IDs."""

import json

from lab import Router, attrs, check, eventually, ip, reflect, wire


def run(rng):
    count = 2000
    r = Router(1, {11: 'v4', 12: 'v4'}, {
        11: f'add_path = {{ receive = true, receive_max = {count} }}',
        12: 'add_path = { send = true }',
    })
    tx, rx = r.peer(11, add=True), r.peer(12, add=True)
    prefix = f'10.{rng.randrange(1, 224)}.0.0/16'
    a = attrs(nh=ip(11))
    expected = reflect(a, 11, r)
    ids = [(prefix, i) for i in range(1, count + 1)]
    for start in range(0, count, 250):
        tx.send(wire.update('v4', ids[start:start + 250], [], a, True))

    def complete(peer, rule):
        def full():
            peer.read()
            return len(peer.table) >= count

        eventually(full, timeout=15)
        check(rule, len(peer.table), count, 1)
        assert all(f == 'v4' and key == prefix and route == expected
                   for (f, key, _), route in peer.table.items())

    complete(rx, 'fanout.distinct')
    rx.close()
    eventually(lambda: any(row['address'] == ip(12) and row['state'] != 'Established'
                           for row in json.loads(r.cli('-j', 'neighbor'))))
    rx = r.peer(12, add=True)
    complete(rx, 'fanout.reconnect')
    # Identify one path by a replacement; inbound and outbound IDs can differ.
    marked = a | dict(med=42)
    reflected = reflect(marked, 11, r)
    tx.put('v4', prefix, marked, count)

    def replaced():
        rx.read()
        return [key for key, route in rx.table.items() if route == reflected]

    target, = eventually(replaced)
    before = set(rx.table)
    assert len(before) == count
    tx.put('v4', prefix, None, count)

    def withdrawn():
        rx.read()
        return len(rx.table) < count

    eventually(withdrawn)
    assert len(rx.table) == count - 1 and rx.table.keys() < before
    check('fanout.withdraw', target in rx.table, False, True)
