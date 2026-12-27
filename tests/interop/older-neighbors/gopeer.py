"""GoBGP neighbor adapter (official release binaries, checksum-pinned)."""
import json
from images import build, DEBIAN

# Upstream release and SHA-256 of gobgp_<release>_linux_amd64.tar.gz
VERSIONS = {
    'gobgp2.34': ('2.34.0', 'fe755211b7a7478347cd3f53a2df28da31f4eccade0a2d56ab81f335cb7c22de'),
    'gobgp3.0': ('3.0.0', '309a53511b547eb46087a9d55b1c94308f429230e8155ad2872d93ef80caf2d1'),
    'gobgp3.20': ('3.20.0', 'd45656b7e6e949c0e3db760b178e2175e3d06ac29690bb289ba815b92ace1356'),
    'gobgp4.12': ('4.12.0', 'd8c13378acab82f2c962b1dc865b431f0c3f111cd027099f3b8da3f0a5ec6e8c'),
}

FAMILIES = (
    'ipv4-unicast', 'ipv6-unicast', 'l3vpn-ipv4-unicast', 'l3vpn-ipv6-unicast',
    'l2vpn-evpn', 'ipv4-flowspec', 'ipv6-flowspec',
)


def image(version):
    release, sha = VERSIONS[version]
    archive = f'gobgp_{release}_linux_amd64.tar.gz'
    return build('gobgp:' + release, f'''FROM {DEBIAN}
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl
RUN set -eu; curl -fsSL https://github.com/osrg/gobgp/releases/download/v{release}/{archive} -o /tmp/go.tgz; \\
    echo "{sha}  /tmp/go.tgz" | sha256sum --check --strict; \\
    tar -xzf /tmp/go.tgz -C /usr/local/bin gobgp gobgpd; rm /tmp/go.tgz
''')


def _config(x):
    local, server = x.ip, x.server
    lines = [
        '[global.config]',
        f'as = {x.asn}',
        f'router-id = "{x.local}"',
        'port = 179',
        f'local-address-list = ["{x.local}", "{x.local6}"]',
        '',
        '[[neighbors]]',
        '[neighbors.config]',
        f'neighbor-address = "{server}"',
        f'peer-as = {x.other}',
    ]
    if x.password:
        lines.append(f'auth-password = "{x.password}"')
    lines += [
        '[neighbors.transport.config]',
        'passive-mode = true',
        f'local-address = "{local}"',
        '[neighbors.timers.config]',
        'connect-retry = 1',
        'hold-time = 30',
        'keepalive-interval = 10',
        '[neighbors.graceful-restart.config]',
        'enabled = true',
        'notification-enabled = true',
        'long-lived-enabled = true',
        'restart-time = 30',
    ]
    if x.gtsm:
        lines += ['[neighbors.ttl-security.config]', 'enabled = true', 'ttl-min = 255']
    for family in FAMILIES:
        lines += [
            '',
            '[[neighbors.afi-safis]]',
            '[neighbors.afi-safis.config]',
            f'afi-safi-name = "{family}"',
        ]
        if family in ('ipv4-unicast', 'ipv6-unicast'):
            lines += [
                '[neighbors.afi-safis.mp-graceful-restart.config]',
                'enabled = true',
                '[neighbors.afi-safis.long-lived-graceful-restart.config]',
                'enabled = true',
                'restart-time = 90',
            ]
    return '\n'.join(lines) + '\n'


def start(x):
    server = x.server
    x.write(_config(x))
    x.launch('exec gobgpd -f /lab/peer.conf --api-hosts=127.0.0.1:50051 --pprof-disable')
    x.exec(f'i=0; while ! gobgp neighbor {server} -j 2>/dev/null | grep -q {server}; do '
           'kill -0 $(cat /pid) || exit 1; i=$((i+1)); [ $i -lt 400 ] || exit 1; sleep .05; done')
    script = ['set -e']
    for prefix, med in sorted(x.routes.items()):
        if ':' in prefix:
            family, nexthop = 'ipv6', x.local6
        else:
            family, nexthop = 'ipv4', x.local
        script.append(f'gobgp global rib add -a {family} {prefix} origin igp '
                      f'nexthop {nexthop} med {med}')
    if len(script) > 1:
        x.exec('sh -s', '\n'.join(script) + '\n')


def routes(x):
    server = x.server
    found = set()
    for family in ('ipv4', 'ipv6'):
        doc = json.loads(x.exec(f'gobgp neighbor {server} adj-in -a {family} -j'))
        for prefix, paths in doc.items():
            if paths:
                found.add(prefix)
    return found - set(x.routes)
