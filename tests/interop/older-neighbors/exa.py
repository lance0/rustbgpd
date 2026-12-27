"""ExaBGP neighbor configurations for 4.2 and current 5.0."""
import json
from images import build

VERSIONS = {
    'exa4.2.25': 'sha256:df47e3bdeda6beb517c67b444ae69e5beb4bb437579e9239b1b5400ce6eb21eb',
    'exa5.0.9': 'ghcr.io/exa-networks/exabgp@sha256:5554ac053766e66ca3b99eb6b66e83e32113913729a184dcbaf0cc4abd2f4244',
}
BASE = 'python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016'
SDIST_URL = ('https://files.pythonhosted.org/packages/ec/b0/858e9386a92815babb68b3e0c7db4102eebb94dcca2e8b185'
             'decb50b21e8/exabgp-4.2.25.tar.gz')
RIB = '/lab/exa-rib'
HELPER = '''import json, os, sys
path = %r
routes = set()
def save():
    with open(path + '.new', 'w') as f:
        f.write(''.join(r + '\\n' for r in sorted(routes)))
    os.replace(path + '.new', path)
def nlris(o):
    if isinstance(o, str):
        return [o]
    if isinstance(o, dict):
        return [o['nlri']] if isinstance(o.get('nlri'), str) else [p for v in o.values() for p in nlris(v)]
    if isinstance(o, list):
        return [p for v in o for p in nlris(v)]
    return []
for line in sys.stdin:
    try:
        event = json.loads(line)
    except ValueError:
        continue
    kind = event.get('type')
    if kind == 'state':
        if event.get('neighbor', {}).get('state') in ('down', 'connected'):
            routes.clear()
            save()
    elif kind == 'update' and event.get('neighbor', {}).get('direction') == 'receive':
        update = event.get('neighbor', {}).get('message', {}).get('update', {})
        for family, by_hop in update.get('announce', {}).items():
            for value in by_hop.values() if isinstance(by_hop, dict) else [by_hop]:
                routes.update(nlris(value))
        for family, value in update.get('withdraw', {}).items():
            routes.difference_update(nlris(value))
        save()
''' % RIB


def image(version):
    ref = VERSIONS[version]
    if ref.startswith('ghcr.io/'):
        return ref
    return build('exa:' + version[3:], f'''FROM {BASE}
RUN pip install --no-cache-dir --no-deps "{SDIST_URL}#sha256={ref.split(':')[1]}"
''')


def _config(x):
    local, server = x.ip, x.server
    auth = []
    if x.password:
        auth += [f'    md5-password {json.dumps(x.password)};', '    md5-base64 false;']
    if x.gtsm:
        auth += ['    incoming-ttl 255;', '    outgoing-ttl 255;']
    refresh = 'disable' if x.version.startswith('exa4') else 'enable'
    routes = []
    for prefix, med in sorted(x.routes.items()):
        nexthop = x.local6 if ':' in prefix else x.local
        routes += [f'        route {prefix} {{', f'            next-hop {nexthop};',
                   f'            med {med};', '        }']
    static = '    static {\n' + '\n'.join(routes) + '\n    }' if routes else ''
    return f'''process exa-rib {{
    run /usr/bin/env python3 /lab/exa_rib.py;
    encoder json;
}}

neighbor {server} {{
    description "rustbgpd";
    router-id {x.local};
    local-address {local};
    local-as {x.asn};
    peer-as {x.other};
    hold-time 30;
    passive true;
    listen 179;
    adj-rib-in true;
    adj-rib-out true;
    group-updates false;
{chr(10).join(auth) + chr(10) if auth else ''}    capability {{
        add-path send/receive;
        asn4 enable;
        graceful-restart 12;
        route-refresh {refresh};
        extended-message enable;
        multi-session disable;
        operational disable;
    }}
    family {{
        ipv4 unicast;
        ipv6 unicast;
        ipv4 mpls-vpn;
        ipv6 mpls-vpn;
        l2vpn evpn;
        ipv4 flow;
        ipv6 flow;
    }}
    api {{
        processes [ exa-rib ];
        neighbor-changes true;
        receive {{
            parsed true;
            consolidate true;
            update true;
        }}
    }}
{static}
}}
'''


def start(x):
    config = _config(x)
    x.write(config)
    x.exec('umask 022; cat >/lab/exa_rib.py; chmod 644 /lab/exa_rib.py', HELPER)
    x.exec(f'rm -f {RIB} {RIB}.new')
    x.launch('exec env exabgp.daemon.user=root exabgp.api.cli=false '
             'exabgp.log.destination=stdout exabgp.log.level=INFO exabgp /lab/peer.conf')
    x.exec('i=0; while ! kill -0 $(cat /pid) 2>/dev/null; do '
           'i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done')


def routes(x):
    out = x.exec(f'cat {RIB}')
    return set(out.split()) - set(x.routes)
