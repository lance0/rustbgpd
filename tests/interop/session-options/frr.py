"""FRR IPv4 active opens, local-as, MD5 and GTSM."""

import json
import os
from shlex import quote

IMAGE = os.getenv(
    'FRR_IMAGE',
    'quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2',
)


def router(l):
    return f'router bgp {65000 if l.kind == "md5" else l.remote}'


def start(l):
    alias = f'neighbor {l.local} local-as {l.remote}' if l.kind == 'md5' else ''
    password = f'neighbor {l.local} password {l.password}' if l.password else ''
    ttl = f'neighbor {l.local} ttl-security hops 1' if l.ttl else ''
    l.write(f'''log stdout informational
{router(l)}
 bgp router-id 192.0.2.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 bgp disable-ebgp-connected-route-check
 bgp graceful-restart
 bgp graceful-restart restart-time 23
 neighbor {l.local} remote-as {l.asn}
 neighbor {l.local} timers 2 6
 neighbor {l.local} timers connect 1
 neighbor {l.local} advertisement-interval 0
 {alias}
 {password}
 {ttl}
 address-family ipv4 unicast
  neighbor {l.local} activate
  network {l.received}
 exit-address-family
''')
    l.exec(': > /lab/vtysh.conf')
    l.launch('exec /usr/lib/frr/bgpd -S -Z -n -f /lab/peer.conf')


def vty(l, *commands):
    return l.exec('timeout 3 vtysh --config_dir /lab -d bgpd' + ''.join(' -c ' + quote(c) for c in commands))


def protect(l):
    if l.kind == 'ttl':
        change = ('' if l.ttl else 'no ') + f'neighbor {l.local} ttl-security hops 1'
    else:
        change = ('' if l.password else 'no ') + f'neighbor {l.local} password {l.password}'
    vty(l, 'configure terminal', router(l), change, 'end')


def check(l, up):
    n = json.loads(vty(l, f'show bgp neighbors {l.local} json'))[l.local]
    assert (n['bgpState'] == 'Established') == up, n
    if not up:
        return
    assert (n['remoteAs'], n['localAs']) == (l.asn, l.remote), n
    assert n['remoteRouterId'] == l.router, n
    assert (n['bgpTimerHoldTimeMsecs'], n['bgpTimerKeepAliveIntervalMsecs']) == (6000, 2000), n
    caps = n['neighborCapabilities']
    assert caps['multiprotocolExtensions']['ipv4Unicast']['advertisedAndReceived'], caps
    assert caps['extendedMessage'] == caps['gracefulRestart'] == 'advertisedAndReceived', caps
    timers = n['gracefulRestartInfo']['timers']
    assert (timers['configuredRestartTimer'], timers['receivedRestartTimer']) == (23, 17), timers
    assert bool(n.get('authenticationEnabled')) == bool(l.password), n
    paths = json.loads(vty(l, f'show bgp ipv4 unicast {l.sent} json')).get('paths', [])
    assert len(paths) == 1 and [h['ip'] for h in paths[0]['nexthops']] == [l.local], paths
