"""GoBGP passive, dynamic and routed loopback peers."""

import json

IMAGE = 'gobgp:v4.13.0-m104'


def start(l):
    transport = {'global': 'passive-mode = true', 'dynamic': f'remote-port = {l.port}',
                 'multi': '[neighbors.ebgp-multihop.config]\nenabled = true\nmultihop-ttl = 2'}
    af = 'ipv6' if l.v6 else 'ipv4'
    l.write(f'''[global.config]
as = {l.remote}
router-id = "192.0.2.2"
local-address-list = ["{l.peer}"]
[[neighbors]]
[neighbors.config]
neighbor-address = "{l.local}"
peer-as = {l.asn}
[neighbors.transport.config]
local-address = "{l.peer}"
{transport[l.kind]}
[neighbors.timers.config]
connect-retry = 1
hold-time = 6
keepalive-interval = 2
[neighbors.graceful-restart.config]
enabled = true
restart-time = 23
[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "{af}-unicast"
[neighbors.afi-safis.mp-graceful-restart.config]
enabled = true
''')
    l.launch('exec gobgpd -f /lab/peer.conf --api-hosts=127.0.0.1:50051 --pprof-disable')
    l.exec('until gobgp global >/dev/null 2>&1; do kill -0 $(cat /pid); sleep .05; done; '
           f'gobgp global rib add -a {af} {l.received} nexthop {l.peer}')


def check(l, up):
    peer = json.loads(l.exec(f'gobgp neighbor {l.local} -j'))
    state = peer['state']
    assert (state['session_state'] == 6) == up, state
    if not up:
        return
    timers = peer['timers']['state']
    assert (timers['negotiated_hold_time'], timers['keepalive_interval']) == (6, 2), timers
    for side, asn, restart in [('local', l.remote, 23), ('remote', l.asn, 17)]:
        caps = {name: value for c in state[side + '_cap'] for name, value in c['Cap'].items()}
        assert caps['FourOctetAsn']['asn'] == asn and caps['GracefulRestart']['time'] == restart, caps
        assert caps['MultiProtocol']['family'] == {'afi': 2 if l.v6 else 1, 'safi': 1}, caps
        assert 'ExtendedMessage' in caps, caps
    rib = json.loads(l.exec('gobgp global rib -j -a ' + ('ipv6' if l.v6 else 'ipv4')))
    paths = rib.get(l.sent, [])
    assert len(paths) == 1 and paths[0]['best'] and not paths[0]['stale'], paths
    assert paths[0]['peer-address'] == l.local, paths
    assert [a['nexthop'] for a in paths[0]['attrs'] if a['type'] in (3, 14)] == [l.local], paths
