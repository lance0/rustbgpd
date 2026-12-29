#!/usr/bin/env python3
"""A seeded day with two Linux forwarding tables in front of a cluster."""

import argparse
import json
import os
import random
import shlex
import signal
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from neighbors import BASE, HERE, Node, bird_adapter, docker, frr_adapter, wait_for
from router_config import CLUSTER, DEFAULTS, ROUTERS, UPSTREAM, Router, table
import router_packets as packets
import router_peers as peers
import router_views as views
import router_scale


def service(i):
    return {f'198.51.100.{i}/32', f'2001:db8:100::{i}/128'}


def gateway(n, prefix):
    return n.local6 if ':' in prefix else n.local


class TimedNode(Node):
    def exec(self, cmd, text=None):
        try:
            return super().exec(f'timeout -k 2 45 sh -ec {shlex.quote(cmd)}', text)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f'{self.name}: {cmd[:250]}: {exc.output[-1000:]}') from exc


def expect(label, actual, wanted):
    if actual != wanted:
        raise AssertionError(f'{label}: got {actual}, want {wanted}')


class Lab:
    def __init__(self, stack, args):
        self.out = args.out.resolve()
        self.out.mkdir(mode=0o700)
        self.rng = random.Random(args.seed)
        self.nodes = {}
        self.routes = {i: service(1) | service(i) for i in CLUSTER}
        self.offline = set()
        self.foreign = {}  # (router, prefix) -> (protocol, gateway, expected rejection)
        self.uncovered = set()
        self.frozen = {}
        self.ids = {1000}
        self.stats = Counter()
        net = 'kday-' + os.urandom(5).hex()
        lan, v6 = f'198.18.{args.lan}.', f'fd00:{args.lan}::'
        bird = bird_adapter.image('bird3.4.1')
        frr = frr_adapter.image('frr10.7')
        docker('network', 'create', '--internal', '--ipv6', '--subnet', lan + '0/24',
               '--subnet', v6 + '/64', net)
        stack.callback(docker, 'network', 'rm', net)
        self.record(seed=args.seed, network=net, groups=args.groups, scale=args.scale)
        for i in (*CLUSTER, UPSTREAM, *ROUTERS):
            options = ['-v', f'{self.out}:/work', '-v', f'{HERE.parent}:/interop:ro']
            if args.scale:
                options += ['--memory=3g']
            if i in ROUTERS:
                image = BASE
                for name in ('rustbgpd', 'rbgp'):
                    path = (args.bin / name).resolve(strict=True)
                    options += ['-v', f'{path}:/usr/local/bin/{name}:ro']
                for setting in ('net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1',
                                'net.ipv4.conf.all.send_redirects=0', 'net.ipv4.conf.default.send_redirects=0',
                                'net.ipv4.fib_multipath_hash_policy=1', 'net.ipv6.fib_multipath_hash_policy=1'):
                    options += ['--sysctl', setting]
            elif i in (UPSTREAM, 22):
                image = frr
                options += ['--cap-add=SYS_ADMIN', '--sysctl', 'net.ipv4.conf.all.accept_redirects=0',
                            '--sysctl', 'net.ipv4.conf.default.accept_redirects=0']
            else:
                image = bird
                options += ['--sysctl', 'net.ipv4.ip_local_port_range=49152 65535']
            self.nodes[i] = TimedNode(stack, net, i, lan, v6, image, options)
        self.routers = {i: Router(self.nodes[i], self.nodes) for i in ROUTERS}
        stack.callback(self.logs)
        self.pool = stack.enter_context(ThreadPoolExecutor(max_workers=len(self.nodes)))
        # The Python image lacks ip. Use the pinned BIRD image's iproute2, not host tools.
        self.nodes[21].exec('''tar -chf /work/ip.tar /usr/sbin/ip /etc/iproute2 \
            $(ldd /usr/sbin/ip | awk '/=> \\// && $1 !~ /^libc\\./ {print $3}')''')
        try:
            list(self.pool.map(self.start, self.nodes))
        finally:
            (self.out / 'ip.tar').unlink(missing_ok=True)
        self.check()
        self.probes()

    def record(self, **data):
        line = json.dumps(dict(time=time.time(), **data), separators=(',', ':'))
        with (self.out / 'events.jsonl').open('a') as f:
            print(line, file=f)
        print(line[:1600], flush=True)

    def logs(self):
        for i, n in self.nodes.items():
            subprocess.run(['docker', 'cp', n.name + ':/log', str(self.out / f'{i}.log')],
                           capture_output=True, timeout=15)

    def start(self, i):
        n = self.nodes[i]
        if i in ROUTERS:
            n.exec('''tar -xf /work/ip.tar -C /; mkdir -m700 /state; chmod 700 /lab
                ip -4 rule add pref 100 lookup 1000; ip -6 rule add pref 100 lookup 1000
                echo '# empty' >/lab/blocked.list; cat >/lab/filter.rpol''', '''dataset prefix-set blocked
policy filter {
    term blocked { if route.prefix in blocked { reject } }
}
''')
            self.routers[i].render()
            n.start()
        else:
            if i in CLUSTER:
                n.exec('ip addr add 198.51.100.1/32 dev lo; ip -6 addr add 2001:db8:100::1/128 dev lo nodad')
            peers.start(n, i == UPSTREAM, self.routes.get(i, set()))

    def probes(self):
        n = self.nodes[UPSTREAM]
        for v, target in packets.TARGET.items():
            for i in ROUTERS:
                hop = gateway(self.nodes[i], target)
                n.exec(f'ip -{v} route add table {i} {target} via {hop} dev eth0; '
                       f'ip -{v} rule add pref {i} fwmark {i} lookup {i}')
        docker('exec', '-d', n.name, 'sh', '-ec',
               'exec python3 -B /interop/redundant-pair/router_packets.py >/work/probe.log 2>&1')
        wait_for(lambda: (self.out / 'replies').stat().st_size > 12 * packets.SAMPLE.size,
                 label='initial echo replies')
        self.forwarding()

    def forwarding(self):
        cursors = packets.offsets(self.out)
        start = time.monotonic_ns()
        time.sleep(.35)
        report = packets.measure(self.out, start, time.monotonic_ns(), cursors)
        if any(v['lost'] for v in report.values()):
            raise AssertionError(f'loss after convergence: {report}')

    def candidates(self, i):
        router = self.routers[i]
        paths = {}
        for peer in CLUSTER:
            if peer not in self.offline | router.disabled:
                for p in self.routes[peer] - router.deny:
                    paths.setdefault(p, []).append(gateway(self.nodes[peer], p))
        return {p: tuple(sorted(hops)) for p, hops in paths.items()}

    def projection(self, i):
        wanted = []
        status = {}
        for name, spec in self.routers[i].tables.items():
            number, metric = spec['table_id'], spec['metric']
            paths = self.candidates(i)
            frozen = len(paths) > spec.get('max_routes', len(paths))
            for p, hops in paths.items():
                if name == 'k8s' and (i, p) in self.foreign:
                    state = self.foreign[i, p][2]
                elif i in self.uncovered and ':' in p:
                    state = 'next_hop_unresolved'
                elif frozen and p not in self.frozen:
                    state, hops = 'route_limit_exceeded', hops[:1]
                else:
                    if frozen:
                        hops = self.frozen[p]
                    state = 'installed'
                    wanted.append((number, metric, 'bgp', p, hops))
                status[name, p] = state, hops
        for (owner, p), (proto, via, _) in self.foreign.items():
            if owner == i:
                wanted.append((1000, 100, proto, p, (via,)))
        return sorted(wanted), status

    def inspect(self, i):
        n = self.nodes[i]
        if i in ROUTERS:
            router = self.routers[i]
            rows, status = self.projection(i)
            expect(f'{i} kernel', sorted(views.kernel(n, self.ids)), rows)
            live = {*CLUSTER, UPSTREAM} - self.offline - router.disabled
            sessions = {self.nodes[j].local for j in live}
            return views.operator(n, router.tables, status, sessions)
        expected = {}
        for j, router in self.routers.items():
            if i in self.offline | router.disabled or UPSTREAM in router.disabled:
                prefixes = ()
            else:
                prefixes = self.candidates(j) if i == UPSTREAM else DEFAULTS
            expected[j] = {p: gateway(router.node, p) for p in prefixes}
        expect(f'{i} native paths', peers.received(n), expected)
        return sum(map(len, expected.values()))

    def check(self):
        def settled(i):
            started = time.monotonic()
            reported = False

            def snapshot():
                nonlocal reported
                try:
                    return (self.inspect(i),)
                except (AssertionError, KeyError, ValueError, RuntimeError) as error:
                    if not reported and time.monotonic() - started > 5:
                        self.record(waiting=i, reason=repr(error)[:2500])
                        reported = True
                    raise

            return wait_for(snapshot, seconds=40, interval=.25, label=f'node {i}')[0]
        results = dict(zip(self.nodes, self.pool.map(settled, self.nodes), strict=True))
        self.record(views=results)

    def announce(self, i, routes):
        peers.announce(self.nodes[i], routes)
        self.routes[i] = routes

    def move(self):
        a, b, c = self.rng.sample(CLUSTER, 3)
        pair = service(self.rng.randrange(40, 99))
        for peer in (a, b, c, a, b, c):
            self.announce(peer, self.routes[peer] ^ pair)
            self.check()

    def overlap(self, i):
        # Exercise selection changes while one router refilters the paths
        # and the other one builds or retires a second table.
        j, k = self.rng.sample(CLUSTER, 2)
        new = service(self.rng.randrange(40, 99))
        number = self.rng.randrange(4000, 5000)
        self.ids.add(number)
        left, right = self.routers[i], self.routers[21 - i]
        for active in (True, False):
            futures = [
                self.pool.submit(left.change_policy, service(j) if active else set(), 'reload'),
                self.pool.submit(right.change_table, 'copy', table(number, 150) if active else None, 'api'),
                self.pool.submit(self.announce, j, self.routes[j] ^ new),
                self.pool.submit(self.announce, k, self.routes[k] ^ new),
            ]
            for future in futures:
                future.result(timeout=50)
            self.check()

    def policy(self, i, method):
        r = self.routers[i]
        if method == 'dataset':
            r.dataset = True
            r.reload()
        r.change_policy(service(self.rng.choice(CLUSTER)), method)
        self.check()
        r.change_policy(set(), method)
        if method == 'dataset':
            self.check()
            r.dataset = False
            r.reload()

    def tables(self, i, method):
        r = self.routers[i]
        number = self.rng.randrange(2000, 4000)
        self.ids.update((number, number + 1))
        for cap in (2, 8):
            r.change_table('copy', table(number, 42, max_routes=cap), method)
            self.check()
        # Cross the exact cap with a populated table. Growth must stop,
        # even as the uncapped primary installs the same announcements.
        self.frozen = self.candidates(i)
        peer = self.rng.choice(CLUSTER)
        before = self.routes[peer]
        self.announce(peer, before | service(99))
        self.check()
        self.announce(peer, before)
        self.frozen.clear()
        self.check()
        for options in (table(number + 1, 77), None):
            r.change_table('copy', options, method)
            self.check()
        r.change_table('k8s', None, method)
        self.check()
        r.change_table('k8s', table(), method)

    def neighbor(self, i, action):
        r = self.routers[i]
        j = self.rng.choice(CLUSTER)
        if action == 'away':
            peers.online(self.nodes[j], False)
            self.offline.add(j)
            self.check()
            peers.online(self.nodes[j], True)
            self.offline.clear()
        else:
            ip = self.nodes[j].local
            r.node.cli(f'neighbor {ip} disable --reason drain')
            r.disabled.add(j)
            self.check()
            r.node.cli(f'neighbor {ip} enable')
            r.disabled.clear()

    def bfd(self):
        for r in self.routers.values():
            r.bfd = True
            r.reload()
        for r in self.routers.values():
            def up(r=r):
                return [(x['peer_address'], x['state']) for x in json.loads(r.node.cli('bfd'))] == [
                    (self.nodes[21].local, 'up')]
            wait_for(up, label='BFD up')
        # A silent cut. Neither peer can send a BGP notification.
        n = self.nodes[21]
        start = time.monotonic()
        n.exec('tc qdisc add dev eth0 root netem loss 100%')
        try:
            def withdrawn():
                return all(not any(p in service(21) for _, _, _, p, _ in views.kernel(r.node, {1000}))
                           for r in self.routers.values())
            wait_for(withdrawn, seconds=6, label='BFD withdrawal before hold expiry')
            self.record(bfd_withdraw_seconds=time.monotonic() - start)
        finally:
            n.exec('tc qdisc del dev eth0 root')
        self.check()
        for r in self.routers.values():
            r.bfd = False
            r.reload()
            expect('BFD removed', json.loads(r.node.cli('bfd')), [])

    def drift(self, i):
        n = self.nodes[i]
        j = self.rng.choice(CLUSTER)
        pair = service(j)
        for p in sorted(pair):
            n.exec(f'ip route del {p} table 1000 proto bgp metric 100')
        self.check()
        for p in sorted(pair):
            hop = gateway(self.nodes[UPSTREAM], p)
            n.exec(f'ip route replace {p} table 1000 proto static metric 100 via {hop}')
            self.foreign[i, p] = 'static', hop, ('owned_route_drifted', 'foreign_route_exists')
        self.check()
        self.announce(j, self.routes[j] - pair)
        self.check()
        for p in pair:
            proto, hop, _ = self.foreign[i, p]
            self.foreign[i, p] = proto, hop, 'foreign_route_exists'
        self.announce(j, self.routes[j] | pair)
        self.check()
        for p in sorted(pair):
            n.exec(f'ip route del {p} table 1000 proto static metric 100')
            del self.foreign[i, p]
        # A foreign delete alone need not wake the FIB. Also change a wanted row.
        self.announce(j, self.routes[j] | service(99))
        self.check()
        self.announce(j, self.routes[j] - service(99))

    def link(self, i):
        n = self.nodes[i]
        n.exec('ip -4 neigh flush dev eth0; ip -6 neigh flush dev eth0')
        self.check()
        n.exec(f'ip -6 addr del {n.local6}/64 dev eth0; ip -6 route flush table 1000 proto bgp')
        self.uncovered.add(i)
        self.check()
        n.exec(f'ip -6 addr add {n.local6}/64 dev eth0 nodad')
        self.uncovered.clear()
        self.check()
        n.exec('ip link set eth0 down')
        try:
            wait_for(lambda: not views.kernel(n, {1000}), seconds=25, label='link down')
        finally:
            n.exec(f'ip link set eth0 up; ip -6 addr replace {n.local6}/64 dev eth0 nodad')

    def restart(self, i, mode):
        r = self.routers[i]
        n = r.node
        if mode == 'cold':
            r.gr = False
            r.reload()
            self.check()
        if mode in ('prepared', 'drain'):
            receipt = json.loads(n.cli('prepare-restart'))
            assert receipt['prepared'] and len(receipt['neighbors']) == 4, receipt
            for peer in receipt['neighbors']:
                assert peer['kernel_routes'] and not peer['without_notification'], peer
            self.record(prepared=i, reasons={p['address']: p['reason'] for p in receipt['neighbors']})
        if mode == 'admin':
            r.admin_down = True
            r.render()
        if mode == 'kill':
            n.exec('p=$(cat /pid); kill -KILL $p; while kill -0 $p 2>/dev/null; do sleep .05; done')
            expect('crash leaves kernel intact', sorted(views.kernel(n, self.ids)), self.projection(i)[0])
        else:
            n.stop()
            expect('small table drained', views.kernel(n, self.ids), [])
        n.start()
        if mode == 'drain':
            # First command after the socket opens. Even a neighbor query
            # here would lengthen the unmarked advertisement window.
            n.cli('gshut --all --yes')
        else:
            wait_for(lambda: n.cli('neighbor'), label='new daemon')
        if mode == 'admin':
            r.disabled.add(UPSTREAM)
            self.check()
            n.cli(f'neighbor {self.nodes[UPSTREAM].local} enable')
            r.disabled.clear()
            r.admin_down = False
            r.reload()
        if mode == 'cold':
            self.check()
            r.gr = True
            r.reload()

    def maintenance(self, mode):
        for i in ROUTERS:
            standby = self.nodes[21 - i]
            expected = {p: gateway(standby, p) for p in self.candidates(i)}
            n = self.nodes[i]
            n.cli('gshut --all --yes')

            def shifted(expected=expected):
                upstream = self.nodes[UPSTREAM]
                expect('selected path', peers.best(upstream), expected)
                for v, dst in packets.TARGET.items():
                    route = json.loads(upstream.exec(f'ip -j -{v} route get {dst}'))[0]
                    expect('forwarding path', route['gateway'], expected[f'{dst}/{32 if v == 4 else 128}'])
                return True

            wait_for(shifted, label='standby selected')
            self.restart(i, mode)
            self.check()
            if mode == 'drain':
                wait_for(shifted, label='restarted router still drained')
                n.cli('gshut --all --clear --yes')
                self.check()

    def group(self, action):
        i = self.rng.choice(ROUTERS)
        self.record(action=action, router=i)
        cursors = packets.offsets(self.out)
        start = time.monotonic_ns()
        if action == 'move':
            self.move()
        elif action == 'overlap':
            self.overlap(i)
        elif action.startswith('policy-'):
            self.policy(i, action.split('-')[1])
        elif action.startswith('tables-'):
            self.tables(i, action.split('-')[1])
        elif action in ('away', 'disable'):
            self.neighbor(i, action)
        elif action == 'bfd':
            self.bfd()
        elif action == 'drift':
            self.drift(i)
        elif action == 'link':
            self.link(i)
        elif action in ('admin', 'drain'):
            self.maintenance(action)
        else:
            self.restart(i, action)
        self.check()
        self.forwarding()
        end = time.monotonic_ns()
        results = packets.measure(self.out, start, end, cursors)
        for stream, values in results.items():
            for key in ('sent', 'lost'):
                self.stats[stream + '-' + key] += values[key]
        self.record(group=action, start_ns=start, end_ns=end, seconds=(end - start) / 1e9, packets=results)


ACTIONS = ('move', 'overlap', 'policy-api', 'policy-reload', 'policy-dataset', 'tables-api', 'tables-reload',
           'away', 'disable', 'bfd', 'drift', 'link', 'kill', 'cold', 'stop', 'prepared', 'drain', 'admin')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--bin', type=Path, default=Path('target/debug'))
    parser.add_argument('--lan', type=int, default=147, choices=range(1, 255), metavar='N')
    parser.add_argument('--seed', type=int, default=7117)
    parser.add_argument('--groups', type=int, default=108)
    parser.add_argument('--scale', action='store_true')
    parser.add_argument('--actions', nargs='+', choices=ACTIONS, help='replay just these groups, in order')
    args = parser.parse_args()
    if args.groups < 0 or not __debug__:
        parser.error('use nonnegative groups and enable Python assertions')
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        lab = Lab(stack, args)
        order = args.actions or []
        if not order:
            schedule = random.Random(args.seed)
            while len(order) < args.groups:
                order.extend(schedule.sample(ACTIONS, len(ACTIONS)))
            order = order[:args.groups]
        lab.record(order=order)
        for action in order:
            lab.group(action)
        if args.scale:
            router_scale.run(lab)
        lab.record(completed=len(order), totals=lab.stats)


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(error.stdout, error.stderr, flush=True)
        raise
