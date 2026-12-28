"""Manual older-neighbor lab. See docs/reference/older-neighbors.md."""
import argparse
import json
import os
import random
import re
import subprocess
from contextlib import ExitStack
from pathlib import Path
from shlex import quote
from uuid import uuid4

import bird, exa, extras, frr, gopeer, openbgp, wire

VENDORS = {key: m for m in (bird, exa, frr, gopeer, openbgp) for key in m.VERSIONS}

HERE = Path(__file__).resolve().parent
BIN = Path(os.environ.get('BIN_DIR', HERE.parents[2] / 'target/debug')).resolve()
BASE = 'python@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d'
CLI = 'rbgp --addr unix:///state/grpc.sock -j '


def docker(*args, text=None):
    return subprocess.run(['docker', *args], input=text, text=True, capture_output=True,
                          timeout=360 if args[0] in ('rm', 'run', 'network') else 90, check=True).stdout


class Node:
    def __init__(self, stack, net, n, subnet, prefix, image, mounts=()):
        self.name = net + '-' + str(n)
        self.local, self.local6 = subnet + str(n), prefix + str(n)
        self.remote, self.remote6 = subnet + '2', prefix + '2'
        docker('run', '-d', '--init', '--name', self.name, '--network', net, '--user=0',
               '--ip', self.local, '--ip6', self.local6, '--cap-add=NET_ADMIN', '--memory=512m',
               '--pids-limit=128', '-e', 'TOKIO_WORKER_THREADS=2', *mounts, '--entrypoint', 'sh',
               image, '-ec', 'mkdir -p /lab; exec sleep infinity')
        stack.callback(docker, 'rm', '-f', self.name)
        self.shell = subprocess.Popen(['docker', 'exec', '-i', self.name, 'sh'], text=True,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        stack.callback(self.shell.wait, timeout=10)
        stack.callback(self.shell.stdin.close)

    def exec(self, cmd, text=None):
        # Keep one shell per node. Each isolated command consumes just its own input.
        marker = uuid4().hex
        self.shell.stdin.write(f"printf %s {quote(text or '')} | sh -ec {quote(cmd)}; echo {marker}$?\n")
        self.shell.stdin.flush()
        lines = []
        for line in self.shell.stdout:
            if marker in line:
                last, status = line.rsplit(marker, 1)
                output = ''.join(lines) + last
                if int(status):
                    raise subprocess.CalledProcessError(int(status), cmd, output)
                return output
            lines.append(line)
        raise RuntimeError(f'{self.name}: shell exited during {cmd}')

    def write(self, text):
        self.exec('umask 077; cat >/lab/peer.conf', text)

    def launch(self, cmd):
        docker('exec', '-d', self.name, 'sh', '-ec', 'echo $$ >/pid; exec >>/log 2>&1; ' + cmd)

    def stop(self):
        self.exec('p=$(cat /pid); kill -TERM $p; while kill -0 $p 2>/dev/null; do sleep .05; done')

    def cli(self, cmd):
        return self.exec(CLI + cmd)

    def start(self):
        self.launch('exec rustbgpd /lab/peer.conf')
        self.exec('until test -S /state/grpc.sock; do kill -0 $(cat /pid); sleep .05; done')


def config(peers, denied=(), limit=0):
    a = peers[0]
    text = f'''config_epoch = 2
[global]
ebgp_requires_policy = true
asn = {a.other}
router_id = "{a.remote}"
listen_port = 179
runtime_state_dir = "/state"
{'cluster_id = "192.0.2.99"' if a.rr else ''}
[global.telemetry]
log_format = "text"
[policy.definitions.allow]
default_action = "permit"
[policy.definitions.filter]
default_action = "permit"
'''
    for prefix in sorted(denied):
        text += f'[[policy.definitions.filter.statements]]\nprefix = "{prefix}"\naction = "deny"\n'
    for x in peers:
        text += f'''[[neighbors]]
address = "{x.ip}"
remote_asn = {x.asn}
hold_time = 30
families = {json.dumps(x.families)}
local_ipv6_nexthop = "{x.remote6}"
import_policy_chain = ["allow"]
export_policy_chain = ["filter"]
graceful_restart = true
gr_restart_time = 10
llgr_stale_time = 30
add_path = {{ receive = true, send = true, send_max = 4 }}
ttl_security = {str(x.gtsm).lower()}
'''
        text += 'route_reflector_client = true\n' if x.rr else 'route_server_client = true\nrole = "route_server"\n'
        if x.password:
            text += f'md5_password = "{x.password}"\n'
        if limit and x is a:
            text += f'max_prefixes_{x.families[0]} = {limit}\n'
    return text


def same(label, got, want):
    assert got == want, (label, len(got), len(want), sorted(want - got)[:5], sorted(got - want)[:5])


def exercise(r, peers, vendor, full, seed, mp):
    a, b = peers
    denied = set()
    expected = set(a.routes)
    injected = {}

    def check(step, down=False):
        def probe():
            best, sent = map(json.loads, r.cli('rib; echo ===; ' + CLI + 'rib advertised ' + b.ip).split('===\n'))
            want = set() if down else expected | injected.keys()
            same('best', {row['prefix'] for row in best if not row.get('stale')}, want)
            for row in best:
                prefix = row['prefix']
                if prefix in want:
                    med = injected[prefix] if prefix in injected else a.routes[prefix]
                    assert row['med'] == med, (prefix, row['med'], med)
            want -= denied
            same('advertised', {row['prefix'] for row in sent}, want)
            same('received', vendor.routes(b), want)
        extras.settle(probe)
        print(step, len(expected - denied) + len(injected) if not down else 0, flush=True)

    def reload(limit=0):
        r.exec('cat >/lab/peer.conf; ' + CLI + 'reload --timeout 12', config(peers, denied, limit))

    def session(x):
        state = json.loads(r.cli('neighbor ' + x.ip))
        assert state['state'] == 'Established', state
        return state['negotiated_session']

    for x in peers:
        x.vendor.start(x)
    r.write(config(peers))
    r.start()
    for x in peers:
        state = extras.settle(lambda x=x: session(x))
        add_send = wire.verify(r.exec('cat /tap'), x, state)
    if mp:
        extras.delivery(a, b, r, state['families'], add_send)
        return
    check('initial')
    denied.update(list(a.routes)[::4])
    reload()
    before = json.loads(r.cli('neighbor ' + a.ip))
    if before['negotiated_session']['peer_route_refresh']:
        r.cli('neighbor ' + a.ip + ' refresh-in')
    check('filtered')
    assert json.loads(r.cli('neighbor ' + a.ip))['flap_count'] == before['flap_count']
    denied.clear()
    reload()
    check('restored')
    if not full:
        return
    if vendor is gopeer and a.rr:
        extras.exercise(a, b, r.cli)
        check('multiprotocol')
    r.cli('neighbor ' + a.ip + ' disable')
    check('disabled', True)
    r.cli('neighbor ' + a.ip + ' enable')
    check('enabled')
    a.stop()
    expected.remove(next(iter(a.routes)))
    a.routes = {key: val + 50 for key, val in a.routes.items() if key in expected}
    vendor.start(a)
    check('peer restart and change')
    for planned in (False, True):
        if planned:
            r.cli('prepare-restart')
        r.stop()
        r.start()
        check('planned' if planned else 'restart')
        for x in peers:
            wire.verify(r.exec('cat /tap'), x, session(x))
    for i in range(6):
        rng = random.Random(seed + i + 6 * a.rr)
        for j in range(30):
            k = rng.randrange(8)
            v6 = a.v6 or ('ipv6_unicast' in a.families and k % 2)
            key = f'2001:db8:f00:{k+1}::/64' if v6 else f'198.19.{k}.0/24'
            if key in injected and rng.randrange(2):
                r.cli('rib delete ' + key)
                del injected[key]
            else:
                injected[key] = rng.randint(1, 65535)
                hop = a.remote6 if v6 else a.remote
                # A transparent route server does not supply an origin AS.
                r.cli(f'rib add {key} --next-hop {hop} --as-path 64496 --med {injected[key]} --communities 64500:{k}')
            check(f'{seed + i + 6 * a.rr}:{j}')
        r.exec('; '.join(CLI + 'rib delete ' + key for key in injected))
        injected.clear()
        check('withdraw history')
    reload(50)
    check('limit', True)
    n = json.loads(r.cli('neighbor ' + a.ip))
    assert 'max-prefix limit exceeded' in n['last_error'].lower(), n
    print(n['last_error'])
    cease = bytes.fromhex('060100020100000032' if a.v6 else '060100010100000032')
    assert any(src == a.server and dst == a.ip and kind == 3 and body.removeprefix(b'\x06\x09') == cease
               for src, dst, _, kind, body in wire.events(r.exec('cat /tap')))


def separate(version, rr):
    return version == 'bird1.6.8' or (not rr and version in ('openbgp7.5', 'openbgp8.1'))


def network(stack, label):
    net = label + '-' + uuid4().hex[:10]
    subnet = f'10.{random.randrange(1,255)}.{random.randrange(256)}.'
    prefix = f'2001:db8:{random.randrange(1,65536):x}::'
    docker('network', 'create', '--internal', '--ipv6', '--subnet', subnet + '0/24', '--subnet', prefix + '/64', net)
    stack.callback(docker, 'network', 'rm', net)
    mounts = [arg for name in ('rustbgpd', 'rbgp') for arg in ('-v', f'{BIN/name}:/bin/{name}:ro')]
    r = Node(stack, net, 2, subnet, prefix, BASE, mounts + ['-v', f'{HERE}/wire.py:/wire.py:ro'])
    return net, subnet, prefix, r


def recipes():
    import recipe_members

    bird_image = 'bird:v2.19.3-m104'
    for case, image, v6 in [('reflector', bird_image, False), ('hosting', bird_image, False),
                            ('shadow', bird_image, False), ('rtbh', bird_image, False),
                            ('flowspec', openbgp.image('openbgp9.3'), False),
                            ('openbgp9.3', openbgp.image('openbgp9.3'), False),
                            ('evpn', 'gobgp:v4.12.0-m104', False),
                            ('gobgp4.12', 'gobgp:v4.12.0-m104', False),
                            ('gobgp4.12', 'gobgp:v4.12.0-m104', True)]:
        print(case, 'IPv6' if v6 else 'IPv4', 'transport', flush=True)
        with ExitStack() as stack:
            net, subnet, prefix, r = network(stack, 'rrn')
            a = Node(stack, net, 3, subnet, prefix, image)
            b = Node(stack, net, 4, subnet, prefix, bird_image)
            for x in (r, a, b):
                x.ip = x.local6 if v6 else x.local
            r.exec('mkdir -m700 /var/lib/rustbgpd; chmod 700 /lab')
            try:
                if case == 'reflector':
                    docker('run', '--rm', '--name', net + '-lo', '--network', 'container:' + r.name,
                           '--cap-add=NET_ADMIN', '--entrypoint', 'ip', bird_image,
                           'addr', 'add', '192.0.2.1/32', 'dev', 'lo')
                    recipe_members.reflector(r, a, b)
                elif case in ('flowspec', 'evpn'):
                    docker('exec', '-d', r.name, 'sh', '-c', 'exec python /wire.py >/tap')
                    extras.settle(lambda r=r: r.exec('grep -q ready /tap'), 4)
                    if case == 'evpn':
                        recipe_members.evpn(r, a, b)
                    else:
                        recipe_members.flowspec(r, a, b)
                elif case == 'rtbh':
                    recipe_members.rtbh(r, a, b)
                else:
                    recipe_members.exercise(r, a, b, case, v6)
            except (AssertionError, subprocess.CalledProcessError):
                for node in (r, a, b):
                    print(node.name, node.exec('tail -30 /log 2>/dev/null || :'))
                raise


def run(vendor, version, rr, v6, full, seed, mp=False):
    image = vendor.image(version)
    with ExitStack() as stack:
        net, subnet, prefix, r = network(stack, 'older')
        print(version, 'RR' if rr else 'RS', subnet, prefix, flush=True)
        r.exec('mkdir -m700 /state; chmod 700 /lab')
        docker('exec', '-d', r.name, 'sh', '-c', 'exec python /wire.py >/tap 2>/tap-error')
        extras.settle(lambda: r.exec('grep -q ready /tap'), 4)
        peers = []
        for i in (3, 4):
            source = mp and i == 3
            module = gopeer if source else vendor
            key = 'gobgp4.12' if source else version
            x = Node(stack, net, i, subnet, prefix, module.image(key) if source else image)
            peers.append(x)
            x.vendor, x.version, x.rr, x.v6 = module, key, rr, v6
            x.ip, x.server = (x.local6, x.remote6) if v6 else (x.local, x.remote)
            x.other = 4200000001 if rr else 64512
            x.asn = x.other if rr else 64512 + i
            x.password = '' if rr or version in ('openbgp7.5', 'openbgp8.1') else 'fixture-key'
            x.gtsm = not rr
            x.families = ['ipv6_unicast'] if v6 else ['ipv4_unicast', 'ipv6_unicast']
            if separate(version, rr) and not v6:
                x.families.pop()
            if i == 3 and not mp:
                x.routes = {p: j % 4 + 1 for j in range(200 // len(x.families)) for p in
                            ([f'198.18.{j}.0/24'] if not v6 else []) +
                            ([f'2001:db8:feed:{j+1:x}::/64'] if 'ipv6_unicast' in x.families else [])}
            else:
                x.routes = {}
            if mp or (vendor is gopeer and rr and full):
                x.families.extend(extras.FAMILIES)
        try:
            exercise(r, peers, vendor, full, seed, mp)
        finally:
            for node in [r, *peers]:
                log = node.exec('test ! -f /log || cat /log')
                print(node.name, '\n'.join(line for line in log.splitlines() if re.search(
                    'warn|error|notification|fail|cease|established|down|closed', line, re.I)) or log[-500:])
            for src, dst, _, kind, body in wire.events(r.exec('cat /tap')):
                if kind == 3:
                    print('NOTIFICATION', src, dst, body.hex())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('versions', nargs='*')
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--mp', action='store_true', help='probe non-unicast reflection from GoBGP')
    parser.add_argument('--recipes', action='store_true', help='check shipped recipes against real peers')
    parser.add_argument('--seed', type=int, default=4711)
    parser.add_argument('--role', choices=['rs', 'rr'])
    args = parser.parse_args()
    if args.mp and args.role == 'rs':
        parser.error('--mp requires a reflector')
    if not __debug__:
        parser.error('assertions must be enabled')
    if args.recipes:
        if args.versions or args.role or args.mp or args.full:
            parser.error('--recipes runs a fixed set of member pairs')
        recipes()
        raise SystemExit
    for version in args.versions or ['bird2.0.12', 'frr8.4']:
        if version not in VENDORS:
            parser.error('choose from: ' + ', '.join(VENDORS))
        vendor = VENDORS[version]
        if args.mp and version == 'bird1.6.8':
            parser.error('BIRD 1.6.8 has no VPN, EVPN or FlowSpec channels')
        try:
            if not args.mp:
                for role in [args.role] if args.role else ['rs', 'rr']:
                    rr = role == 'rr'
                    run(vendor, version, rr, False, args.full, args.seed)
                    if separate(version, rr):
                        run(vendor, version, rr, True, args.full, args.seed)
            if args.mp or (args.full and args.role != 'rs' and vendor is not gopeer and version != 'bird1.6.8'):
                run(vendor, version, True, False, False, args.seed, True)
        except subprocess.CalledProcessError as err:
            print(err.stdout, err.stderr)
            raise
