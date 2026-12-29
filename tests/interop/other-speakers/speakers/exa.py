"""ExaBGP 4.2.25 and 5.x neighbor adapter."""
import json

VERSION = '5.0.15'
IMAGE = 'rustbgpd-older-exa:5.0.15'
RIB = '/lab/exa-rib'
HELPER = r'''import json, os, sys
path = '/lab/exa-rib'
routes = set()
def save():
    with open(path + '.new', 'w') as f:
        f.write(''.join(r + '\n' for r in sorted(routes)))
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
'''


def image(_version):
    return IMAGE


def config(x):
    local, server = x.ip, x.server
    auth = []
    if x.password:
        auth += [f'    md5-password {json.dumps(x.password)};', '    md5-base64 false;']
    if x.gtsm:
        auth += ['    incoming-ttl 255;', '    outgoing-ttl 255;']
    routes = []
    for prefix, med in sorted(x.routes.items()):
        nexthop = x.local6 if ':' in prefix else x.local
        routes += [f'        route {prefix} {{', f'            next-hop {nexthop};',
                   f'            med {med};', '        }']
    static = '    static {\n' + '\n'.join(routes) + '\n    }' if routes else ''
    passive = '    passive true;\n    listen 179;' if x.ours_open else ''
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
{passive}
    adj-rib-in true;
    adj-rib-out true;
    group-updates false;
{chr(10).join(auth) + chr(10) if auth else ''}    capability {{
        add-path send/receive;
        asn4 enable;
        graceful-restart 12;
        route-refresh {'disable' if x.version.startswith('4.') else 'enable'};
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
    x.write(config(x))
    x.exec('umask 022; cat >/lab/exa_rib.py; chmod 644 /lab/exa_rib.py', HELPER)
    x.exec('rm -f /lab/exa-rib /lab/exa-rib.new')
    launch = 'exabgp server /lab/peer.conf' if not x.version.startswith('4.') else 'exabgp /lab/peer.conf'
    x.launch('exec env exabgp.daemon.user=root exabgp.api.cli=false '
             'exabgp.log.destination=stdout exabgp.log.level=INFO ' + launch)
    x.exec('i=0; while ! kill -0 $(cat /pid) 2>/dev/null; do '
           'i=$((i+1)); [ $i -lt 200 ] || exit 1; sleep .05; done')


def routes(x):
    return set(x.exec(f'cat {RIB}').split()) - set(x.routes)
