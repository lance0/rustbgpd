"""freeRtr neighbor adapter (container image build with pcapInt)."""
import ipaddress
import re

VERSION = '23.10.11'
IMAGE = 'ghcr.io/rare-freertr/freertr-containerlab@sha256:856254eb8dfb0e4c1d5fa0011d9a98b6e151eb0338c238bcad6663602cf8b492'
MGMT = True
FAMILIES = ['ipv4_unicast']
TIMEOUT = 60


def image(_version):
    return IMAGE


def _routes_v4(x):
    out = []
    for prefix in sorted(x.routes):
        if ':' in prefix:
            continue
        net, bits = prefix.split('/')
        out.append(f'ipv4 route v1 {net} 255.255.255.0 {x.server}')
    return out


def _routes_v6(x):
    out = []
    for prefix in sorted(x.routes):
        if ':' not in prefix:
            continue
        net = ipaddress.IPv6Network(prefix)
        out.append(f'ipv6 route v1 {net.network_address} {net.netmask} {x.server}')
    return out


def config(x):
    v6 = ':' in x.ip
    lines = [
        'vrf def v1',
        ' exit',
        'int eth1',
        ' vrf for v1',
        f' ipv4 addr {x.local} 255.255.255.0',
        f' ipv6 addr {x.local6} ffff:ffff:ffff:ffff::',
        ' no shutdown',
        ' exit',
    ]
    if v6:
        lines.append('ipv6 unicast-routing')
        lines += _routes_v6(x)
    else:
        lines += _routes_v4(x)
    lines += [
        f'router {"bgp6" if v6 else "bgp4"} 1',
        ' vrf v1',
        ' no safe-ebgp',
        ' address uni',
        f' local-as {x.asn}',
        f' router-id {x.local}',
        f' neigh {x.server} remote-as {x.other}',
        ' neigh %s additional-path-rx uni' % x.server,
        ' neigh %s additional-path-tx uni' % x.server,
    ]
    if x.ours_open:
        lines.append(f' neigh {x.server} connection-mode passive')
    if x.password:
        lines += [f' neigh {x.server} password {x.password}',
                  f' neigh {x.server} authen-type md5']
    if x.gtsm:
        lines.append(f' neigh {x.server} ttl-security 255')
    if x.routes:
        lines.append(' red static')
    lines += [' exit']
    return '\n'.join(lines) + '\n'


def cli(x, cmd):
    # freeRtr telnet console is forwarded by hwdet tcpvrf from 2323 to OOB port 23.
    script = (f"(sleep 1; printf 'rare\\n'; sleep .5; printf 'rare\\n'; sleep .5; "
              f"printf '{cmd}\\n'; sleep 2; printf 'exit\\n') | timeout 10 socat - TCP:127.0.0.1:2323 2>/dev/null")
    return x.exec(script)


def start(x):
    x.write(config(x))
    # Keep the image's base console/scheduler configuration and append ours.
    x.exec("head -n -1 /rtr/rtr-sw.txt > /tmp/rtr-sw.new; "
           "cat /lab/peer.conf >> /tmp/rtr-sw.new; "
           "tail -n 1 /rtr/rtr-sw.txt >> /tmp/rtr-sw.new; "
           "mv /tmp/rtr-sw.new /rtr/rtr-sw.txt")
    x.exec('ip addr flush dev eth1; ip link set eth1 up')
    x.launch('export CLAB_INTFS=1; exec /rtr/start-rtr.sh')
    proto = 'bgp6' if ':' in x.ip else 'bgp4'
    x.exec(f'i=0; until test -f /rtr/run/conf/hwdet-all.sh && (grep -q "router {proto}" /rtr/run/conf/rtr-sw.txt); do '
           'kill -0 $(cat /pid) || { cat /log; exit 1; }; i=$((i+1)); [ $i -lt 400 ] || exit 1; sleep .05; done')


def routes(x):
    if ':' in x.ip:
        out = cli(x, 'show ipv6 route v1')
        found = set()
        for token in re.findall(r'[0-9A-Fa-f:.]+/\d{1,3}', out):
            try:
                found.add(str(ipaddress.ip_network(token, strict=False)))
            except ValueError:
                pass
        subnet = str(ipaddress.IPv6Network(x.server + '/64', strict=False))
        return found - set(x.routes) - {subnet, x.local6 + '/128', x.local6}
    out = cli(x, 'show ipv4 route v1')
    subnet = x.server.rsplit('.', 1)[0] + '.0/24'
    found = set(re.findall(r'(?<![\w.])\d+\.\d+\.\d+\.\d+/\d+', out))
    return found - set(x.routes) - {subnet, x.ip + '/32'}
