"""FRR neighbor adapter: pinned 7.5 through 10.7, standalone bgpd."""
import ipaddress
import json
import re

_BASE = 'quay.io/frrouting/frr@'
VERSIONS = {
    'frr7.5': _BASE + 'sha256:2777de39ea8a8a276e332afe9d347fbce7eb10a338a77de35b53bc74e22e1979',
    'frr8.1': _BASE + 'sha256:55e1b974cae32df5b35c2288defc479ee2f76b8bf810a14572464798ebb8c3cd',
    'frr8.4': _BASE + 'sha256:8e258165a9a7d598d1515f636bc6f615b834b6c178df536106611f964ffbd597',
    'frr9.1': _BASE + 'sha256:e78319c08c8cff0667bea724b9fcd50db5ecac70b03ac28b2f518cf6342f7fab',
    'frr10.0': _BASE + 'sha256:cfcc88edb6ae95ef87589c87d26f7f0343ffbb79b6a2dafa9357f807ab81bb06',
    'frr10.7': _BASE + 'sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2',
}
_AUX = {
    'l3vpn_ipv4_unicast': 'ipv4 vpn',
    'l3vpn_ipv6_unicast': 'ipv6 vpn',
    'l2vpn_evpn': 'l2vpn evpn',
    'ipv4_flowspec': 'ipv4 flowspec',
    'ipv6_flowspec': 'ipv6 flowspec',
}


def _ver(version):
    m = re.match(r'frr(\d+)\.(\d+)', version)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def image(version):
    return VERSIONS[version]


def render(x):
    ver, peer, families = _ver(x.version), x.server, set(x.families)
    ebgp = not x.rr
    own4 = sorted(p for p in x.routes if ipaddress.ip_network(p, strict=False).version == 4)
    own6 = sorted(p for p in x.routes if ipaddress.ip_network(p, strict=False).version == 6)
    out = ['frr defaults traditional', 'hostname peer', 'log stdout informational', '!']
    if own4:
        out += [f'ip prefix-list PL_OUT4 permit {p}' for p in own4]
        out += ['!', 'route-map EXPORT4 permit 10',
                ' match ip address prefix-list PL_OUT4', 'exit',
                'route-map EXPORT4 deny 20', 'exit', '!']
    else:
        out += ['route-map EXPORT4 deny 10', 'exit', '!']
    if own6:
        out += [f'ipv6 prefix-list PL_OUT6 permit {p}' for p in own6]
        out += ['!', 'route-map EXPORT6 permit 10',
                ' match ipv6 address prefix-list PL_OUT6',
                f' set ipv6 next-hop global {x.local6}', 'exit',
                'route-map EXPORT6 deny 20', 'exit', '!']
    else:
        out += ['route-map EXPORT6 deny 10', 'exit', '!']
    for med in sorted({int(m) for m in x.routes.values()}):
        out += [f'route-map MED_{med} permit 10', f' set metric {med}', 'exit', '!']
    out += ['!', f'router bgp {x.asn}', f' bgp router-id {x.local}',
            ' no bgp ebgp-requires-policy', ' no bgp default ipv4-unicast',
            ' no bgp network import-check', ' bgp graceful-restart',
            ' bgp graceful-restart restart-time 10']
    if ver >= (8, 4):
        out.append(' bgp long-lived-graceful-restart stale-time 30')
    out += [f' neighbor {peer} remote-as {x.other}', f' neighbor {peer} description rustbgpd',
            f' neighbor {peer} timers 30 90', f' neighbor {peer} passive']
    if ebgp:
        out.append(f' no neighbor {peer} enforce-first-as')
    if x.password:
        out.append(f' neighbor {peer} password {x.password}')
    if x.gtsm:
        out.append(f' neighbor {peer} ttl-security hops 1')
    if ebgp and ver >= (8, 4):
        out.append(f' neighbor {peer} local-role rs-client')
    for name, block, family in (('ipv4_unicast', 'ipv4 unicast', 4),
                                ('ipv6_unicast', 'ipv6 unicast', 6)):
        if name not in families:
            continue
        out += [' !', f' address-family {block}', f'  neighbor {peer} activate',
                f'  neighbor {peer} addpath-tx-all-paths']
        out.append(f'  neighbor {peer} route-map EXPORT{family} out')
        for prefix, med in sorted(x.routes.items()):
            if ipaddress.ip_network(prefix, strict=False).version == family:
                out.append(f'  network {prefix} route-map MED_{int(med)}')
        out.append(' exit-address-family')
    for name, block in _AUX.items():
        if name in families:
            out += [' !', f' address-family {block}', f'  neighbor {peer} activate',
                    ' exit-address-family']
    return '\n'.join(out + ['!']) + '\n'


def start(x):
    x.write(render(x))
    x.exec('mkdir -p /etc/frr /var/run/frr; rm -f /var/run/frr/bgpd.vty /var/run/frr/bgpd.pid; '
           ': > /etc/frr/vtysh.conf')
    # Without Zebra, newer bgpd needs permission to form the IPv6 AF on a v4 link.
    flags = '-x' if _ver(x.version) >= (9, 1) else ''
    x.launch(f'exec /usr/lib/frr/bgpd -S -Z -n {flags} -A 127.0.0.1 -f /lab/peer.conf')
    want = f'neighbor {x.server} remote-as {x.other}'
    x.exec("i=0; "
           "while [ $i -lt 200 ]; do "
           "if ! kill -0 $(cat /pid) 2>/dev/null; then cat /log >&2; exit 1; fi; "
           "if vtysh -c 'show running-config' >/tmp/vty 2>&1 && "
           f"grep -Fq '{want}' /tmp/vty && "
           "awk '$2 ~ /:00B3$/ && $4 == \"0A\" {f=1} END {exit !f}' /proc/net/tcp /proc/net/tcp6; "
           "then exit 0; fi; "
           "i=$((i+1)); sleep .05; "
           "done; cat /tmp/vty /log >&2; exit 1")


def routes(x):
    got = set()
    for family in ('ipv4', 'ipv6'):
        doc = json.loads(x.exec(f"vtysh -c 'show bgp {family} unicast json'"))
        for key in doc.get('routes', {}):
            got.add(str(ipaddress.ip_network(key, strict=False)))
    own = {str(ipaddress.ip_network(p, strict=False)) for p in x.routes}
    return got - own
