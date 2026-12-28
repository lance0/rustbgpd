"""Three native members. Export only the local network in each family."""

import json

from cases import RS, server
import day_views
from neighbors import bird_adapter, frr_adapter, gopeer_adapter
from xd_inputs import NATIVE, SERVERS, prefix

FRR, BIRD, GOBGP = NATIVE


def image(i):
    if i == FRR:
        return frr_adapter.image('frr10.7')
    if i == BIRD:
        return bird_adapter.image('bird3.4.1')
    return gopeer_adapter.image('gobgp4.12')


def frr(n):
    text = f'''log stdout informational
router bgp 20011
 bgp router-id {n.local}
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 no bgp network import-check
'''
    for v in (4, 6):
        for s in SERVERS:
            ip = server(v, s)
            text += f''' neighbor {ip} remote-as {RS}
 neighbor {ip} timers connect 1
 neighbor {ip} advertisement-interval 0
 no neighbor {ip} enforce-first-as
 neighbor {ip} local-role rs-client
'''
    for v in (4, 6):
        net = prefix(v, FRR)
        family = 'ip' if v == 4 else 'ipv6'
        hop = f'ip next-hop {n.local}' if v == 4 else f'ipv6 next-hop global {n.local6}'
        text = f'''{family} prefix-list OWN{v} permit {net}
route-map EXPORT{v} permit 10
 match {family} address prefix-list OWN{v}
 set {hop}
exit
''' + text + f' address-family ipv{v} unicast\n  network {net}\n'
        for s in SERVERS:
            ip = server(v, s)
            text += f'  neighbor {ip} activate\n  neighbor {ip} route-map EXPORT{v} out\n'
        text += ' exit-address-family\n'
    # Without zebra, bgpd treats a global + link-local next hop as withdrawn
    # because it has no interface for the link-local address.
    n.exec('mkdir -p /run/frr; chown frr:frr /run/frr; touch /etc/frr/vtysh.conf; '
           '/usr/lib/frr/zebra -d -f /dev/null')
    n.write(text + 'exit\n')
    n.launch('exec /usr/lib/frr/bgpd -S -n -f /lab/peer.conf')


def bird(n):
    text = f'router id {n.local}; protocol device {{ }}\n'
    for v in (4, 6):
        text += f'protocol static {{ ipv{v}; route {prefix(v, BIRD)} blackhole; }}\n'
        for s in SERVERS:
            text += f'''protocol bgp rs{s}_v{v} {{
    local {server(v, BIRD)} as 20012; neighbor {server(v, s)} as {RS};
    direct; connect retry time 1; connect delay time 0; error wait time 0, 0;
    enforce first as off; local role rs_client;
    ipv{v} {{ import all; export where source = RTS_STATIC; }};
}}
'''
    n.write(text)
    n.launch('exec bird -d -c /lab/peer.conf -s /lab/bird.ctl')
    n.exec('until test -S /lab/bird.ctl; do kill -0 $(cat /pid); sleep .05; done')


def gobgp(n):
    text = f'''[global.config]
as = 20013
router-id = "{n.local}"
port = -1
'''
    for v in (4, 6):
        text += f'''[[defined-sets.prefix-sets]]
prefix-set-name = "own{v}"
[[defined-sets.prefix-sets.prefix-list]]
ip-prefix = "{prefix(v, GOBGP)}"
[[policy-definitions]]
name = "export{v}"
[[policy-definitions.statements]]
name = "own{v}"
[policy-definitions.statements.conditions.match-prefix-set]
prefix-set = "own{v}"
match-set-options = "any"
[policy-definitions.statements.actions]
route-disposition = "accept-route"
'''
        for s in SERVERS:
            text += f'''[[neighbors]]
[neighbors.config]
neighbor-address = "{server(v, s)}"
peer-as = {RS}
[neighbors.transport.config]
local-address = "{server(v, GOBGP)}"
[neighbors.timers.config]
connect-retry = 1
[neighbors.apply-policy.config]
export-policy-list = ["export{v}"]
default-export-policy = "reject-route"
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "ipv{v}-unicast"
'''
    n.write(text)
    n.launch('exec gobgpd -f /lab/peer.conf --api-hosts=127.0.0.1:50051 --pprof-disable')
    n.exec(f'until gobgp neighbor -j 2>/dev/null | grep -q {server(4, 2)}; '
           'do kill -0 $(cat /pid); sleep .05; done')
    for v in (4, 6):
        n.exec(f'gobgp global rib add -a ipv{v} {prefix(v, GOBGP)} origin igp nexthop {server(v, GOBGP)}')


def start(n, i):
    {FRR: frr, BIRD: bird, GOBGP: gobgp}[i](n)


def snapshot(n, i, out):
    if i == FRR:
        return day_views.snapshot(n, out)
    if i == BIRD:
        return sorted(day_views.bird(n, [f'rs{s}_v{v}' for v in (4, 6) for s in SERVERS]))
    rows = []
    for v in (4, 6):
        for slot in SERVERS:
            source = server(v, slot)
            name = f'gobgp-{v}-{slot}.json'
            n.exec(f'gobgp neighbor {source} adj-in -a ipv{v} -j >/work/{name}')
            for net, paths in json.loads((out / name).read_bytes()).items():
                for path in paths:
                    for key in ('age', 'best', 'LocalID'):
                        path.pop(key, None)
                    rows.append(f'{source} {net} ' + json.dumps(path, sort_keys=True))
    return sorted(rows)
