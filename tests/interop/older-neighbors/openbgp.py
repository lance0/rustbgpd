"""OpenBGPD portable neighbor adapter (official openbgpd/openbgpd images)."""
import re

VERSIONS = {
    'openbgp7.5': 'openbgpd/openbgpd@sha256:3448491ba0c4b6a174c5af02b08efb974c41e2f40c2633b724b5e3a340805557',
    'openbgp8.1': 'openbgpd/openbgpd@sha256:9381ef66253fd001d2079873069df2ae1a943a0077ffa51d471e46111b8d1ffe',
    'openbgp9.3': 'openbgpd/openbgpd@sha256:376cbae443397809c6325e23b4292ed7cd22a297db6bc52136b4e2f74da09e9b',
}
SOCK = '/lab/bgpd.sock'
PREFIX = re.compile(r'^(?:[0-9A-Fa-f:.]+)/\d+$')


def image(version):
    return VERSIONS[version]


def _config(x):
    server = x.server
    routes = sorted(x.routes.items())
    version = tuple(int(part) for part in x.version.removeprefix('openbgp').split('.'))
    lines = [
        f'AS {x.asn}',
        f'router-id {x.local}',
        'fib-update no',
        f'socket "{SOCK}"',
        f'listen on {x.ip} port 179',
        'holdtime 30',
    ]
    if routes:
        lines.append('prefix-set own {')
        lines.extend(f'\t{p}' for p, _ in routes)
        lines.append('}')
    for prefix, med in routes:
        if ':' in prefix and version < (9, 0):
            lines.append(f'network {prefix} set {{ med {med}, nexthop {x.local6} }}')
        else:
            lines.append(f'network {prefix} set med {med}')
    lines += [f'neighbor {server} {{', '\tdescr "rustbgpd"', f'\tremote-as {x.other}']
    if version >= (9, 0):
        lines += [f'\tlocal-address {x.local}', f'\tlocal-address {x.local6}']
    lines += ['\tholdtime 30', '\tpassive']
    old_rs = version < (9, 0) and not x.rr
    for family, af in [('ipv4_unicast', 'IPv4'), ('ipv6_unicast', 'IPv6')]:
        if family in x.families:
            lines.append(f'\tannounce {af} unicast')
    if not old_rs:
        lines += ['\tannounce IPv4 vpn', '\tannounce IPv6 vpn']
        if version >= (8, 1):
            lines += ['\tannounce IPv4 flowspec', '\tannounce IPv6 flowspec']
        if version >= (9, 3):
            lines.append('\tannounce EVPN')
    if not x.rr:
        if version < (8, 1):
            lines.append('\tannounce policy rs-client')
        else:
            lines += ['\trole rs-client', '\tannounce policy yes']
        lines += ['\tenforce local-as no', '\tenforce neighbor-as no']
    if x.gtsm:
        lines.append('\tttl-security yes')
    if x.password:
        lines.append(f'\ttcp md5sig password {x.password}')
    lines += ['}', 'allow from any']
    if routes:
        lines.append('allow to any prefix-set own')
    else:
        lines.append('deny to any')
    return '\n'.join(lines) + '\n'


def start(x):
    x.write(_config(x))
    x.exec(f'rm -f {SOCK}')
    x.launch('exec bgpd -d -v -f /lab/peer.conf')
    x.exec(f'i=0; while ! test -S {SOCK}; do i=$((i+1)); '
           f'[ $i -lt 200 ] || exit 1; sleep .05; done')


def routes(x):
    out = x.exec(f'bgpctl -s {SOCK} show rib neighbor {x.server} in')
    return {token for token in out.split() if PREFIX.match(token)}
