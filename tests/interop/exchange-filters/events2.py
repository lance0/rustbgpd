"""Cache loss, cold restart, timed recovery and a combined limit/filter edit."""

import socket

from features import add, net


def history(c, rng):
    a, b = c.members[:2]
    p, q = net(c, 1), net(c, 2)
    if c.event == 'cache':
        length = 24 if c.v == 4 else 48
        c.roas = {(p, length, b.asn)}
        yield 'initial', ()
        yield 'offline', ()  # retain the last accepted table until expiry
        c.roas = {(q, length, a.asn)}
        yield 'rpki', ()
        yield 'cold', ()
        yield 'planned', ()
    elif c.event == 'timer':
        c.ixp, c.block, c.restart_seconds = True, False, 2
        a.limit = 1
        a.prefixes.add(net(c, 10))
        yield 'initial', ()
        add(c, a, net(c, 10))
        a.down = True
        yield 'update', (a.ip,)
        a.down = False
        del c.routes[a.ip][p]
        yield 'resume', (a.ip,)
    else:
        add(c, a, net(c, 10))
        add(c, a, net(c, 12))
        a.prefixes.remove(net(c, 12))
        yield 'initial', ()
        a.limit = 1
        a.prefixes.add(net(c, 12))  # old filter and new limit both forbid this route
        b.prefixes = {net(c, 11)}
        yield 'combined', ()  # block keeps accepted routes already over the new limit
        del c.routes[a.ip][p]
        del c.routes[a.ip][net(c, 10)]
        yield 'free', (a.ip,)
        yield 'reload-bird', (a.ip,)


def offline(cache):
    with cache.lock:
        assert cache.sessions
        cache.offline = True
        for stream, _ in cache.sessions:
            stream.shutdown(socket.SHUT_RDWR)
