"""Native cluster and upstream speakers. Read paths from the receivers."""

import json
import re

from neighbors import wait_for
from router_config import DEFAULTS, ROUTERS

CTL = 'birdc -s /lab/bird.ctl '


def routers(n):
    return {n.local.rsplit('.', 1)[0] + f'.{i}': i for i in ROUTERS}


def bird_config(n, prefixes):
    text = f'''log stderr all;
router id {n.local};
protocol device {{ scan time 1; }}
protocol bfd {{
    interface "eth0" {{ interval 300 ms; multiplier 3; passive on; }};
'''
    for ip in routers(n):
        text += f'    neighbor {ip} dev "eth0";\n'
    text += '''}
filter inbound {
    if (65535, 0) ~ bgp_community then preference = 50;
    accept;
}
'''
    for v in (4, 6):
        text += f'protocol static own{v} {{ ipv{v};\n'
        text += ''.join(f'route {p} blackhole;\n' for p in sorted(prefixes) if (':' in p) == (v == 6))
        text += '}\n'
    for ip, i in routers(n).items():
        text += f'''protocol bgp router{i} {{
    local {n.local} as 65010;
    neighbor {ip} as 65000;
    direct; hold time 18; keepalive time 6;
    connect retry time 1; connect delay time 0; error wait time 0, 0;
    graceful restart off;
'''
        for v, hop in ((4, n.local), (6, n.local6)):
            text += f'''    ipv{v} {{ gateway direct; import filter inbound;
        export filter {{ if source != RTS_STATIC then reject; bgp_next_hop = {hop}; accept; }};
    }};
'''
        text += '}\n'
    n.write(text)


def frr_config(n, upstream, prefixes):
    lines = [
        'bgp community-list standard DRAIN permit 65535:0',
        'route-map INBOUND permit 10', ' match community DRAIN', ' set local-preference 0', 'exit',
        'route-map INBOUND permit 20', 'exit',
    ]
    for v, kind, default in ((4, 'ip', DEFAULTS[0]), (6, 'ipv6', DEFAULTS[1])):
        match = default if upstream else ('198.51.100.0/24 ge 32' if v == 4 else '2001:db8:100::/64 ge 128')
        lines += [f'{kind} prefix-list OUR{v} permit {match}', f'route-map OUT{v} permit 10',
                  f' match {kind} address prefix-list OUR{v}']
        if v == 6:
            lines.append(f' set ipv6 next-hop global {n.local6}')
        lines.append('exit')
    lines += [f'router bgp {65100 if upstream else 65010}', f' bgp router-id {n.local}',
              ' no bgp ebgp-requires-policy', ' no bgp default ipv4-unicast',
              ' no bgp network import-check', ' timers bgp 6 18']
    if upstream:
        lines += [' no bgp graceful-restart notification']
    else:
        lines += [' bgp graceful-restart-disable']
    for ip in routers(n):
        lines += [f' neighbor {ip} remote-as 65000', f' neighbor {ip} timers connect 1',
                  f' neighbor {ip} advertisement-interval 0', f' neighbor {ip} passive']
        if upstream:
            lines += [f' neighbor {ip} graceful-restart-helper']
    for v in (4, 6):
        lines += [f' address-family ipv{v} unicast']
        for ip in routers(n):
            lines += [f'  neighbor {ip} activate', f'  neighbor {ip} route-map INBOUND in',
                      f'  neighbor {ip} route-map OUT{v} out']
        for p in sorted(DEFAULTS if upstream else prefixes):
            if (':' in p) == (v == 6):
                lines.append(f'  network {p}')
        lines += [' exit-address-family']
    return '\n'.join(lines) + '\n'


def start(n, upstream, prefixes):
    n.bird = n.local.endswith(('.21', '.23'))
    n.announced = prefixes
    if n.bird:
        bird_config(n, prefixes)
        n.exec('bird -p -c /lab/peer.conf')
        n.launch('exec bird -d -c /lab/peer.conf -s /lab/bird.ctl -P /lab/bird.pid')
        wait_for(lambda: 'Daemon is up' in n.exec(CTL + 'show status'), label='BIRD start')
    else:
        n.exec('''mkdir -p /run/frr; chown frr:frr /run/frr; touch /etc/frr/vtysh.conf
            cat >/lab/peer.conf
            /usr/lib/frr/zebra -d -f /dev/null
            /usr/lib/frr/bgpd -d -f /lab/peer.conf --limit-fds 1024''', frr_config(n, upstream, prefixes))


def announce(n, prefixes):
    if n.bird:
        bird_config(n, prefixes)
        reply = n.exec(CTL + 'configure')
        assert 'Reconfigured' in reply or 'Reconfiguration in progress' in reply, reply
    else:
        commands = ['router bgp 65010']
        for v in (4, 6):
            commands.append(f'address-family ipv{v} unicast')
            for p in sorted(n.announced ^ prefixes):
                if (':' in p) == (v == 6):
                    commands.append(('' if p in prefixes else 'no ') + f'network {p}')
            commands.append('exit-address-family')
        n.exec('cat >/lab/update; vtysh -f /lab/update', '\n'.join(commands) + '\n')
    n.announced = prefixes


def online(n, enabled):
    if n.bird:
        for i in ROUTERS:
            n.exec(CTL + ('enable' if enabled else 'disable') + f' router{i}')
    else:
        command = "vtysh -c 'conf t' -c 'router bgp 65010'"
        for ip in routers(n):
            command += f" -c '{'no ' if enabled else ''}neighbor {ip} shutdown'"
        n.exec(command)


def frr_paths(n):
    peers = routers(n)
    for v in (4, 6):
        routes = json.loads(n.exec(f"vtysh -c 'show bgp ipv{v} unicast json'"))['routes']
        for prefix, paths in routes.items():
            for path in paths:
                if path['peerId'] in peers:
                    yield peers[path['peerId']], prefix, path['nexthops'][0]['ip'], path.get('bestpath')


def received(n):
    result = {i: {} for i in ROUTERS}
    if n.bird:
        for i in ROUTERS:
            for v in (4, 6):
                text = n.exec(CTL + f'show route protocol router{i} table master{v} all')
                for entry in re.split(r'(?m)^(?=[\da-f.:]+/\d+\s)', text)[1:]:
                    prefix = entry.split()[0]
                    via = re.search(r'(?m)^\s+via (\S+)', entry)
                    assert via and prefix not in result[i], entry
                    result[i][prefix] = via[1]
    else:
        for i, prefix, hop, _ in frr_paths(n):
            assert prefix not in result[i], (i, prefix)
            result[i][prefix] = hop
    return result


def best(n):
    return {p: hop for _, p, hop, selected in frr_paths(n) if selected}
