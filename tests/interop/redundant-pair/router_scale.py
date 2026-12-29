"""Exercise slow convergence and missed multicast wakes with a full table."""

import json
import time
from collections import Counter

from neighbors import wait_for
from router_config import ROUTERS
import router_peers
import router_views as views

OVER = 'bgp_netlink_subscription_overruns_total{actor="general_fib"}'


def sessions(n):
    peers = json.loads(n.cli('neighbor'))
    assert len(peers) == 4 and all(p['state'] == 'Established' for p in peers), peers
    return {p['address']: p['flap_count'] for p in peers}


def memory(n):
    text = n.exec("grep -E '^(VmRSS|VmHWM):' /proc/$(cat /pid)/status")
    return {key.rstrip(':'): int(value) for key, value, _ in map(str.split, text.splitlines())}


def overflow(n, deleted):
    # Check the kernel's drop counter while the process is stopped, before
    # the socket can be retired. Groups 1, 7 and 11 are link and both routes.
    def drops():
        rows = n.exec('cat /proc/net/netlink').splitlines()[1:]
        return sum(int(cols[8]) for cols in map(str.split, rows)
                   if cols[1] == '0' and int(cols[3], 16) == 0x441)

    before = views.metrics(n).get(OVER, 0)
    batch = ''.join(f'route add 192.0.2.1/32 dev lo table 1999 metric {i}\n' for i in range(1, 5001))
    batch += ''.join(f'route del {p} table 1000 proto bgp metric 100\n' for p in deleted)
    n.exec('cat >/lab/burst', batch)
    initial = drops()
    started = time.monotonic()
    try:
        n.exec('''p=$(cat /pid)
            (sleep 5; kill -CONT "$p") >/dev/null 2>&1 </dev/null &
            kill -STOP "$p"
            timeout 4 ip -4 -batch /lab/burst''')
        delta = drops() - initial
        assert delta > 0, f'{n.name}: no netlink receive queue loss'
    finally:
        n.exec('kill -CONT $(cat /pid)')
    paused = time.monotonic() - started
    assert paused < 5, paused
    n.exec('ip -4 route flush table 1999')
    wait_for(lambda: views.metrics(n).get(OVER, 0) > before, seconds=10, label='general_fib overrun')
    return dict(paused_seconds=paused, kernel_drops=delta, overrun_reports=views.metrics(n)[OVER] - before)


def run(lab):
    source = lab.nodes[21]
    bulk = {f'10.{244 + (i >> 16)}.{(i >> 8) & 255}.{i & 255}/32' for i in range(100_000)}
    routers = {i: lab.nodes[i] for i in ROUTERS}
    original = {i: sessions(n) for i, n in routers.items()}
    lab.record(phase='baseline', memory_kib={i: memory(n) for i, n in routers.items()}, flaps=original)

    def settle(phase, prefixes, start):
        def verify(i):
            n = routers[i]
            base = lab.projection(i)[0]
            count = sum(':' not in row[3] for row in base) + len(prefixes)

            def complete():
                rows = int(n.exec('ip -o -4 route show table 1000 | wc -l'))
                assert rows == count, (rows, count)
                return True

            wait_for(complete, seconds=240, interval=.5, label=f'{phase} {i}')
            elapsed = time.monotonic() - start
            expected = Counter(base)
            expected.update((1000, 100, 'bgp', p, (source.local,)) for p in prefixes)
            actual = Counter(views.kernel(n, lab.ids | {1999}))
            if actual != expected:
                raise AssertionError((phase, i, (expected - actual).most_common(5),
                                      (actual - expected).most_common(5)))

            def published():
                page = json.loads(n.cli('rib fib --state installed --limit 1'))
                assert page['total_count'] == len(base) + len(prefixes), page
                return True

            wait_for(published, seconds=30, interval=.5, label='installed count')
            assert sessions(n) == original[i], f'{i}: session flap during {phase}'
            stats = views.metrics(n)
            assert not any(v for k, v in stats.items() if 'failures' in k), stats
            return dict(complete_seconds=elapsed, verified_seconds=time.monotonic() - start,
                        memory_kib=memory(n), installed=stats['bgp_fib_routes_installed_total'],
                        withdrawn=stats['bgp_fib_routes_withdrawn_total'], flaps=original[i])

        lab.record(phase=phase, bulk=len(prefixes),
                   routers=dict(zip(ROUTERS, lab.pool.map(verify, ROUTERS), strict=True)))

    def change(phase, prefixes):
        start = time.monotonic()
        router_peers.announce(source, lab.routes[21] | prefixes)
        settle(phase, prefixes, start)

    change('install', bulk)
    deleted = sorted(bulk)[::500]
    start = time.monotonic()
    loss = {i: overflow(n, deleted) for i, n in routers.items()}
    lab.record(phase='overflow', deleted=len(deleted), loss=loss)
    # No RIB or config change until the periodic backstop has repaired the damage.
    settle('repair', bulk, start)
    change('half-withdraw', set(sorted(bulk)[::2]))
    change('refill', bulk)
    change('withdraw', set())
    lab.check()
    lab.forwarding()
