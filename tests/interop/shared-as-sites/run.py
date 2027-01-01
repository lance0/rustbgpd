"""Two sites in one AS behind a provider, with FRR on the other side.

`as_override`: rustbgpd is the provider and the two FRR sites have no setting
of their own. `allow_own_as`: FRR is the provider, and one site runs rustbgpd.
Build rustbgpd and rbgp in target/debug (or set BIN_DIR) and load both
images. The network is internal and no port is published.

    python3 run.py [provider] [site]
"""

import json
import os
import secrets
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from shlex import quote
from uuid import uuid4

FRR = 'quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2'
UBUNTU = 'ubuntu:24.04'
CLI = '/bin/rbgp --addr unix:///state/grpc.sock '
SITE, PROVIDER, OTHER = 65010, 64500, 64510
# What each site originates, and the path it adds in front of its own AS.
PLAIN, MIXED, TWICE, FOUR = '0', '16', '32', '48'
PREPEND = {MIXED: f'{SITE} 3333', TWICE: f'{SITE}', FOUR: f'{SITE} {SITE} {SITE}'}


def docker(*args, text=None, timeout=20):
    done = subprocess.run(['docker', *args], text=True, input=text, capture_output=True, timeout=timeout)
    if done.returncode:
        raise RuntimeError(f'{args}: {done.stderr}{done.stdout}')
    return done.stdout


class Lab(ExitStack):
    def __init__(self):
        super().__init__()
        self.net = 'sites-' + uuid4().hex[:10]
        self.subnet = f'10.{secrets.randbelow(254) + 1}.{secrets.randbelow(256)}.'
        docker('network', 'create', '--internal', '--subnet', self.subnet + '0/24', self.net)
        self.callback(docker, 'network', 'rm', self.net, timeout=60)
        binaries = Path(os.getenv('BIN_DIR', Path(__file__).resolve().parents[3] / 'target/debug')).resolve()
        mounts = [x for b in ('rustbgpd', 'rbgp') for x in ('-v', f'{binaries / b}:/bin/{b}:ro')]
        self.ip = {}
        for last, node in enumerate('apbr', 11):
            self.ip[node] = f'{self.subnet}{last}'
            docker('run', '-d', '--pull=never', '--init', '--user=0', '--network', self.net, '--ip', self.ip[node],
                   '--name', f'{self.net}-{node}', '--cap-add=NET_ADMIN', '--memory=384m', '--pids-limit=128',
                   '-e', 'TOKIO_WORKER_THREADS=2', *mounts, '--entrypoint', 'sh', UBUNTU if node == 'r' else FRR,
                   '-ec', 'mkdir -p /lab; mkdir -m 700 /state; exec sleep infinity')
            self.callback(docker, 'rm', '-f', f'{self.net}-{node}', timeout=60)

    def shell(self, node, command, text=None):
        return docker('exec', '-i', f'{self.net}-{node}', 'sh', '-ec', command, text=text)

    def spawn(self, node, command):
        self.shell(node, 'if test -e /pid; then p=$(cat /pid); kill $p; '
                         'while kill -0 $p 2>/dev/null; do sleep .05; done; fi')
        docker('exec', '-d', f'{self.net}-{node}', 'sh', '-ec', 'echo $$ >/pid; exec > /log 2>&1; exec ' + command)

    def frr(self, node, asn, neighbors, family, routes=''):
        sessions = '\n'.join(f' neighbor {self.ip[n]} remote-as {remote}\n neighbor {self.ip[n]} timers connect 1\n'
                             f' neighbor {self.ip[n]} advertisement-interval 0' for n, remote in neighbors.items())
        text = f'''router bgp {asn}
 bgp router-id {self.ip[node]}
 no bgp ebgp-requires-policy
 no bgp network import-check
{sessions}
 address-family ipv4 unicast
{family}
 exit-address-family
!
{routes}
'''
        self.shell(node, 'cat >/lab/frr.conf; : >/lab/vtysh.conf', text)
        self.spawn(node, '/usr/lib/frr/bgpd -S -Z -n -f /lab/frr.conf')

    def frr_site(self, node, provider, provider_asn=PROVIDER, family=''):
        """A site with one plain route and three that carry its AS more often."""
        maps = ''.join(f'route-map {at} permit 10\n set as-path prepend {path}\n' for at, path in PREPEND.items())
        networks = '\n'.join(f'  network {prefix(node, at)}' + (f' route-map {at}' if at in PREPEND else '')
                             for at in (PLAIN, *PREPEND))
        family = '\n'.join(filter(None, (networks, family)))
        self.frr(node, SITE, {provider: provider_asn}, family, maps)

    def vty(self, node, *commands):
        return self.shell(node, 'timeout 5 vtysh --config_dir /lab -d bgpd' + ''.join(' -c ' + quote(c) for c in commands))

    def frr_paths(self, node):
        routes = json.loads(self.vty(node, 'show bgp ipv4 unicast json')).get('routes', {})
        return {p: r[0]['path'] for p, r in routes.items()}

    def rustbgpd(self, asn, body):
        config = f'''[global]
asn = {asn}
router_id = "{self.ip['r']}"
listen_port = 179
ebgp_requires_policy = false
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_uds]
path = "/state/grpc.sock"
principal = "lab"
[security.grpc.roles]
"lab" = "operator"
[policy.explain]
enabled = true
{body}'''
        running = self.shell('r', 'test -S /state/grpc.sock && echo yes || true').strip()
        self.shell('r', 'umask 077; cat >/lab/config.toml', config)
        if running:
            return self.shell('r', 'rustbgpd --diff /lab/config.toml /lab/running.toml || true; '
                                    'cp /lab/config.toml /lab/running.toml; ' + CLI + 'reload --timeout 8')
        self.shell('r', 'cp /lab/config.toml /lab/running.toml')
        self.spawn('r', '/bin/rustbgpd /lab/config.toml')
        self.shell('r', 'timeout 10 sh -c "until test -S /state/grpc.sock; do sleep .05; done"')

    def cli(self, command):
        return self.shell('r', CLI + command)


def prefix(node, at):
    return f'198.51.{100 if node == "a" else 101}.{at}/28'


def until(what, read, want):
    """Wait for `want`, then check that it holds."""
    deadline = time.monotonic() + 45
    while (got := read()) != want:
        assert time.monotonic() < deadline, f'{what}\n  want {want}\n  got  {got}'
        time.sleep(0.3)
    time.sleep(2)
    assert read() == want, f'{what}: did not hold'
    print('ok  ', what, flush=True)


def neighbor(lab, node, asn, options=''):
    return f'[[neighbors]]\naddress = "{lab.ip[node]}"\nremote_asn = {asn}\n{options}\n'


def learned(lab, site, other):
    """The paths FRR in `site` has for the routes of the other site."""
    return {p: path for p, path in lab.frr_paths(site).items() if p in {prefix(other, at) for at in (PLAIN, *PREPEND)}}


def provider(lab):
    def expect(front, ours):
        """Every AS of the site replaced by `ours`, behind the provider's `front`."""
        paths = {PLAIN: [], MIXED: [SITE, 3333], TWICE: [SITE], FOUR: [SITE] * 3}
        return {at: ' '.join(str(ours if asn == SITE else asn) for asn in [*front, SITE, *path])
                for at, path in paths.items()}

    def check(what, a, b):
        for site, other, paths in (('a', 'b', a), ('b', 'a', b)):
            want = {prefix(other, at): path for at, path in paths.items()} if paths else {}
            until(f'{what}: site {site}', lambda site=site, other=other: learned(lab, site, other), want)

    for site in 'ab':
        lab.frr_site(site, 'r')
    both = neighbor(lab, 'a', SITE) + neighbor(lab, 'b', SITE)
    lab.rustbgpd(PROVIDER, both)
    until('the provider has all routes', lambda: lab.cli('rib').count('198.51.'), 8)
    check('without as_override each site refuses the other', None, None)
    on = 'as_override = true'
    print(lab.rustbgpd(PROVIDER, neighbor(lab, 'a', SITE) + neighbor(lab, 'b', SITE, on)))
    check('as_override for one site', None, expect([PROVIDER], PROVIDER))
    print(lab.cli(f'rib advertised {lab.ip["b"]}'))
    print(lab.cli(f'rib --prefix {prefix("a", PLAIN)} advertised {lab.ip["b"]} --explain'))
    print(lab.cli(f'neighbor {lab.ip["b"]}'))
    lab.rustbgpd(PROVIDER, neighbor(lab, 'a', SITE, on) + neighbor(lab, 'b', SITE, on))
    check('as_override for both', expect([PROVIDER], PROVIDER), expect([PROVIDER], PROVIDER))
    removal = expect([PROVIDER], PROVIDER) | {PLAIN: f'{PROVIDER}', TWICE: f'{PROVIDER}', FOUR: f'{PROVIDER}',
                                              MIXED: f'{PROVIDER} 3333'}
    lab.rustbgpd(PROVIDER, neighbor(lab, 'a', SITE, on) +
                 neighbor(lab, 'b', SITE, on + '\nremove_private_as = "all"'))
    check('private AS numbers go first', expect([PROVIDER], PROVIDER), removal)
    for site in 'ab':
        lab.frr_site(site, 'r', OTHER)
    for mode, front in (('replace', [OTHER]), ('keep-global', [OTHER, PROVIDER]), ('prepend-both', [OTHER, PROVIDER])):
        options = f'{on}\nlocal_asn = {OTHER}\nlocal_asn_mode = "{mode}"'
        lab.rustbgpd(PROVIDER, neighbor(lab, 'a', SITE, options) + neighbor(lab, 'b', SITE, options))
        want = expect(front, OTHER)
        if mode == 'prepend-both':
            # Our own AS went in front of the stored path on import as well.
            want = {at: path.replace(f'{OTHER} {PROVIDER} ', f'{OTHER} {PROVIDER} {OTHER} ', 1) for at, path in want.items()}
        check(f'local_asn_mode {mode}', want, want)


def site(lab):
    raw = {PLAIN: [], MIXED: [SITE, 3333], TWICE: [SITE], FOUR: [SITE] * 3}
    lab.frr('p', PROVIDER, {n: SITE for n in 'abr'}, '')
    lab.frr_site('b', 'p', family=f'  neighbor {lab.ip["p"]} allowas-in')
    lab.frr_site('a', 'p')  # only to give FRR in b something to count

    def accepted(times):
        return {prefix('b', at) for at, path in raw.items() if path.count(SITE) + 1 <= times}

    until('FRR: allowas-in without a number is 3', lambda: set(learned(lab, 'b', 'a')),
          {p.replace('.101.', '.100.') for p in accepted(3)})
    peer = lab.ip['p']

    def routes(command):
        found = json.loads(lab.cli(f'-j {command}'))
        rows = found if isinstance(found, list) else next(v for v in found.values() if isinstance(v, list))
        return {r['prefix'] for r in rows if r['prefix'].startswith('198.51.101.')}

    for times in (0, 1, 2, 3, 10):
        option = f'allow_own_as = {times}' if times else ''
        out = lab.rustbgpd(SITE, neighbor(lab, 'p', PROVIDER, option))
        if times == 1:
            print(out)
        until(f'rustbgpd: allow_own_as = {times}', lambda: (routes('rib'), routes(f'rib received {peer} --rejected')),
              (accepted(times), {prefix('b', at) for at in raw} - accepted(times)))
        if times == 1:
            print(lab.cli(f'rib received {peer} --rejected'))
            print(lab.cli(f'rib --prefix {prefix("b", PLAIN)} --explain'))
            print(lab.cli(f'policy explain --direction import --neighbor {peer} --prefix {prefix("b", TWICE)}'))


if __name__ == '__main__':
    for name in sys.argv[1:] or ('provider', 'site'):
        with Lab() as lab:
            try:
                {'provider': provider, 'site': site}[name](lab)
            except BaseException:
                for node in 'apbr':
                    print(node, docker('exec', f'{lab.net}-{node}', 'sh', '-c', 'tail -5 /log || true')[-2000:])
                raise
