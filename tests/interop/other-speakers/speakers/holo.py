"""Holo 0.9.0 neighbor adapter (ietf-bgp YANG configuration over holo-cli)."""
import json

VERSION = '0.9.0'
FIRST_AS_RECEIVER = True
IMAGE = 'ghcr.io/holo-routing/holo-bundle@sha256:09cc386bc0cd3289da1f31d7d684ba8a7b0cf5e44e95faa0d2db9d6eadc9c0fe'
ADDR = 'http://127.0.0.1:50051'
CLI = f'holo-cli -a {ADDR} --no-pager --no-colors '
P = 'routing control-plane-protocols control-plane-protocol ietf-bgp:bgp main bgp '
N = P + 'neighbors neighbor '

HOLOD = '''user = "holo"
group = "holoadm"
state_dir = "/var/opt/holo"

[logging.file]
enabled = true
dir = "/var/log/holo"
name = "holod.log"
rotation = "never"
style = "full"
colors = false

[logging.stdout]
enabled = true
style = "full"
colors = false

[northbound.grpc]
enabled = true
address = ["0.0.0.0:50051"]
insecure = true
'''


def image(_version):
    return IMAGE


def config(x):
    lines = [
        'interfaces interface eth0',
        'interfaces interface eth0 type iana-if-type:ethernetCsmacd',
        'interfaces interface eth0 enabled true',
        f'{P}global as {x.asn}',
        f'{P}global identifier {x.local}',
    ]
    for family, ident in [('ipv4', 'ipv4-unicast'), ('ipv6', 'ipv6-unicast')]:
        if f'{family}_unicast' in x.families:
            base = f'{P}global afi-safis afi-safi iana-bgp-types:{ident} '
            lines += [
                base + 'enabled true',
                base + 'apply-policy default-import-policy accept-route',
                base + 'apply-policy default-export-policy accept-route',
            ]
            if x.routes:
                lines.append(base + f'{ident} redistribution static')
    if x.routes:
        lines.append('routing control-plane-protocols control-plane-protocol ietf-routing:static main')
        for prefix in sorted(x.routes):
            af = 'ipv6' if ':' in prefix else 'ipv4'
            hop = x.remote6 if af == 'ipv6' else x.remote
            base = (f'routing control-plane-protocols control-plane-protocol ietf-routing:static main '
                    f'static-routes {af} route {prefix} ')
            lines += [base + 'next-hop outgoing-interface eth0',
                      base + f'next-hop next-hop-address {hop}']
    lines += [
        f'{N}{x.server} peer-as {x.other}',
        f'{N}{x.server} enabled true',
        f'{N}{x.server} transport local-address {x.ip}',
        f'{N}{x.server} timers hold-time 30',
    ]
    if x.ours_open:
        lines.append(f'{N}{x.server} transport passive-mode true')
    if x.password:
        lines += [f'{N}{x.server} transport secure-session enabled true',
                  f'{N}{x.server} transport secure-session options md5-key-string {x.password}']
    if x.gtsm:
        lines.append(f'{N}{x.server} transport ttl-security 1')
    for family, ident in [('ipv4', 'ipv4-unicast'), ('ipv6', 'ipv6-unicast')]:
        if f'{family}_unicast' in x.families:
            lines += [
                f'{N}{x.server} afi-safis afi-safi iana-bgp-types:{ident} enabled true',
                f'{N}{x.server} afi-safis afi-safi iana-bgp-types:{ident} apply-policy default-import-policy accept-route',
                f'{N}{x.server} afi-safis afi-safi iana-bgp-types:{ident} apply-policy default-export-policy accept-route',
            ]
    return '\n'.join(lines) + '\n'


def start(x):
    x.write(HOLOD, '/lab/holod.toml')
    x.exec('chmod 644 /lab/holod.toml')
    x.launch('exec holod -c /lab/holod.toml')
    x.exec(f'i=0; until {CLI}-c "show running" >/dev/null 2>&1; do '
           'kill -0 $(cat /pid) || { cat /log; exit 1; }; i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done')
    x.write(config(x))
    out = x.exec(f'{CLI}--file /lab/peer.conf')
    if 'unknown command' in out or 'failed' in out or '% ' in out:
        raise AssertionError(out)


def cli(x, cmd):
    from shlex import quote
    return x.exec(CLI + '-c ' + quote(cmd))


def routes(x):
    doc = json.loads(cli(x, 'show state format json'))
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == 'prefix' and isinstance(value, str):
                    found.add(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    routing = doc.get('ietf-routing:routing', {})
    for protocol in routing.get('control-plane-protocols', {}).get('control-plane-protocol', []):
        if protocol.get('type') == 'ietf-bgp:bgp':
            walk(protocol)
    return found - set(x.routes)
