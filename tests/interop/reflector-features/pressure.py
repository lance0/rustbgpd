"""A slow client beside fast ones: bounded queues, isolation and recovery."""

import json
import socket

from lab import Router, attrs, check, eventually, ip, reflect

SENT, RECEIVED = 0xC0, 0xE0  # optional transitive, then Partial after reflection


def big_attrs(tag):
    """Fill an UPDATE near 4 KiB with opaque transitive attributes."""
    sent = [[SENT, 200 + j, f'{tag:04x}{j:02x}' * 60] for j in range(15)]
    seen = [[RECEIVED, code, value] for _, code, value in sent]
    a = attrs(med=tag, unknown=sent)
    return a, a | {'unknown': seen}


def peer_row(router, n):
    rows = json.loads(router.cli('-j', 'neighbor'))
    return next((row for row in rows if row['address'] == ip(n)), {})


def run(rng):
    src, slow, fast, fast2 = rng.sample(range(11, 39), 4)
    options = {
        slow: ('slow_peer_duration = 1\n'
               'slow_peer_threshold_pct = 1\n'
               'slow_peer_isolation = true'),
    }
    router = Router(1, {n: 'v4' for n in (src, slow, fast, fast2)}, options=options)
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    peers = {
        src: router.peer(src),
        slow: router.peer(slow, sock=sock),  # pause this reader
        fast: router.peer(fast),
        fast2: router.peer(fast2),
    }

    count = rng.randint(1600, 1700)
    keys = [f'10.{i // 200}.{i % 200 + 1}.0/24' for i in range(count)]
    rng.shuffle(keys)
    expected = {}
    for key in keys:
        send, received = big_attrs(rng.randrange(1 << 16))
        expected[key] = reflect(received, src, router)
        peers[src].put('v4', key, send)
    initial = [('v4', key, a) for key, a in expected.items()]

    # The slow reader is paused; both fast clients must still get everything.
    for p in (peers[fast], peers[fast2]):
        p.expect(initial, timeout=10, rule='pressure.fast', mutant=[])

    # Queue changes behind the paused client; fast clients keep up.
    changes = rng.sample(keys, 5)
    for key in changes[:2]:
        peers[src].put('v4', key, None)
        del expected[key]
    for key in changes[2:]:
        while True:
            send, received = big_attrs(rng.randrange(1 << 16))
            changed = reflect(received, src, router)
            if changed != expected[key]:
                break
        peers[src].put('v4', key, send)
        expected[key] = changed
    for key in (f'10.200.{i}.0/24' for i in (1, 2)):
        send, received = big_attrs(rng.randrange(1 << 16))
        expected[key] = reflect(received, src, router)
        peers[src].put('v4', key, send)
    final = [('v4', key, a) for key, a in expected.items()]
    for p in (peers[fast], peers[fast2]):
        p.expect(final, timeout=10, rule='pressure.fast-changes', mutant=initial)

    # Backpressure must be live and persistent enough to flag and isolate slow.
    flagged = eventually(lambda: peer_row(router, slow).get('slow_peer'), 8)
    check('pressure.flagged', bool(flagged), True, False)

    # Resume it: queued and coalesced updates end in the exact final table.
    peers[slow].expect(final, timeout=20, rule='pressure.recovery', mutant=initial)

    # The flag clears and the peer regroups once its backlog drains.
    cleared = eventually(lambda: not peer_row(router, slow).get('slow_peer'), 8)
    check('pressure.cleared', bool(cleared), True, False)
