"""IPv6-only FRR fabric peer: scoped link-local session with RFC 8950, capability 77, MD5 and GTSM."""

import json

from lab import docker, wait_for

FRR_IMAGE = 'quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2'
FRR_ASN = 65002
RUST_ASN = 65001
PASSWORD = 'ipv6-only-lab-key'
FRR_PREFIXES = ('198.51.100.0/24', '2001:db8:f::/48')
RUST_PREFIXES = ('203.0.113.0/24', '2001:db8:1::/48')
CLI = ('/bin/rbgp', '--addr', 'unix:///tmp/rustbgpd/grpc.sock', '-j')


def _rust_config(frr_ll):
    return f'''[global]
asn = {RUST_ASN}
router_id = "192.0.2.1"
listen_port = 179
runtime_state_dir = "/tmp/state"
ebgp_requires_policy = false

[global.telemetry]
prometheus_addr = "[::]:9179"
log_format = "json"

[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd/grpc.sock"

[[neighbors]]
address = "{frr_ll}"
interface = "eth0"
remote_asn = {FRR_ASN}
families = ["ipv4_unicast", "ipv6_unicast"]
link_local_next_hop = true
md5_password = "{PASSWORD}"
ttl_security = true
hold_time = 9
'''


def _frr_config(rust_ll):
    return f'''frr defaults traditional
hostname frr
log file /tmp/frr.log informational
router bgp {FRR_ASN}
 bgp router-id 192.0.2.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 bgp disable-ebgp-connected-route-check
 neighbor {rust_ll} remote-as {RUST_ASN}
 neighbor {rust_ll} interface eth0
 neighbor {rust_ll} password {PASSWORD}
 neighbor {rust_ll} ttl-security hops 1
 neighbor {rust_ll} capability extended-nexthop
 neighbor {rust_ll} capability link-local
 neighbor {rust_ll} timers 3 9
 neighbor {rust_ll} timers connect 1
 neighbor {rust_ll} advertisement-interval 0
 address-family ipv4 unicast
  neighbor {rust_ll} activate
  network {FRR_PREFIXES[0]}
 exit-address-family
 address-family ipv6 unicast
  neighbor {rust_ll} activate
  network {FRR_PREFIXES[1]}
 exit-address-family
!
'''


def test(lab):
    lab.start('rust', 2)
    # zebra needs SYS_ADMIN to start with interface-bound neighbors.
    lab.start('frr', 3, image=FRR_IMAGE, args=('--cap-add', 'SYS_ADMIN'))
    rust_ll = lab.link_local('rust')
    frr_ll = lab.link_local('frr')

    lab.put('rust', '/tmp/config.toml', _rust_config(frr_ll))
    lab.run('rust', 'mkdir', '-p', '/tmp/state')
    lab.exec('rust', 'sh', '-c', 'exec /bin/rustbgpd /tmp/config.toml >/tmp/r.log 2>&1', detach=True)
    lab.put('frr', '/etc/frr/frr.conf', _frr_config(rust_ll))
    lab.run('frr', 'sh', '-c',
            'sed -i "s/^bgpd=no/bgpd=yes/" /etc/frr/daemons; '
            ': > /etc/frr/vtysh.conf; chown frr:frr /etc/frr/frr.conf')
    lab.exec('frr', 'sh', '-c', 'exec /usr/lib/frr/docker-start >/tmp/start.log 2>&1', detach=True)

    def neighbor():
        result = lab.exec('rust', *CLI, 'neighbor', check=False)
        if result.returncode:
            return None
        rows = json.loads(result.stdout)
        return rows[0] if len(rows) == 1 and rows[0]['state'] == 'Established' else None

    row = wait_for('scoped link-local session', neighbor)
    assert (row['address'], row['interface'], row['remote_asn']) == (frr_ll, 'eth0', FRR_ASN)

    def received():
        result = lab.exec('rust', *CLI, 'rib', 'received', f'{frr_ll}%eth0', check=False)
        if result.returncode:
            return None
        routes = {route['prefix']: route for route in json.loads(result.stdout)}
        return routes if set(routes) == set(FRR_PREFIXES) else None

    routes = wait_for('FRR routes at rustbgpd', received)
    for prefix in FRR_PREFIXES:
        route = routes[prefix]
        assert route['next_hop'] == frr_ll, route
        assert route['as_path'] == [FRR_ASN], route
        assert route['peer_address'] == f'{frr_ll}%eth0', route

    for prefix in RUST_PREFIXES:
        lab.run('rust', *CLI[:-1], 'rib', 'add', prefix, '--next-hop', rust_ll)

    def advertised():
        result = lab.exec('rust', *CLI, 'rib', 'advertised', f'{frr_ll}%eth0', check=False)
        if result.returncode:
            return None
        routes = {route['prefix']: route for route in json.loads(result.stdout)}
        return routes if set(routes) == set(RUST_PREFIXES) else None

    routes = wait_for('rustbgpd advertisement to FRR', advertised)
    for prefix in RUST_PREFIXES:
        assert routes[prefix]['next_hop'] == rust_ll, routes[prefix]

    def frr_routes():
        routes = {}
        for family in ('ipv4', 'ipv6'):
            result = lab.exec('frr', 'vtysh', '-c', f'show bgp {family} unicast json', check=False)
            if result.returncode:
                return None
            try:
                table = json.loads(result.stdout)
            except json.JSONDecodeError:
                return None
            for entries in (table.get('routes') or {}).values():
                for entry in entries:
                    routes[entry['prefix'] + '/' + str(entry['prefixLen'])] = entry
        return routes if set(routes) == set(FRR_PREFIXES + RUST_PREFIXES) else None

    routes = wait_for('rustbgpd routes at FRR', frr_routes)
    for prefix in RUST_PREFIXES:
        nexthops = routes[prefix]['nexthops']
        assert len(nexthops) == 1, nexthops
        assert nexthops[0]['ip'] == rust_ll, nexthops
        assert nexthops[0]['scope'] == 'link-local', nexthops
        assert nexthops[0]['linkLocalOnly'] is True, nexthops
        assert nexthops[0]['length'] == 16, nexthops

    state = json.loads(lab.run('frr', 'vtysh', '-c', f'show bgp neighbors {rust_ll} json'))[rust_ll]
    assert state['bgpState'] == 'Established', state
    assert (state['remoteAs'], state['localAs']) == (RUST_ASN, FRR_ASN), state
    assert state['remoteRouterId'] == '192.0.2.1', state
    assert bool(state.get('authenticationEnabled')), state

    if not lab.strict:
        return

    scoped = f'{frr_ll}%eth0'
    metrics = lab.run('rust', *CLI, 'metrics')
    assert any(line.startswith('bgp_session_established_total{') and f'peer="{scoped}"' in line
               for line in metrics.splitlines())

    def lost(cause):
        history = lab.run('rust', *CLI, 'events', 'sessions', '--neighbor', scoped, '--type', 'lost')
        if history.strip() == '[]':  # Nonempty history is JSON Lines.
            return False
        return any(event['peer_address'] == scoped and cause in event['reason']
                   for event in map(json.loads, history.splitlines()))

    # Leave TCP open but stop FRR's keepalives. A mere disconnect cannot
    # distinguish the negotiated hold timer from a transport failure.
    docker('pause', lab.name('frr'))
    try:
        wait_for('hold timer notification', lambda: lost('4/0 (Hold Timer Expired)'))
    finally:
        docker('unpause', lab.name('frr'))
    wait_for('FRR routes after hold expiry', lambda: neighbor() and received())
    lab.run('rust', *CLI, 'neighbor', scoped, 'reset')
    wait_for('operator reset', lambda: lost('Administrative Reset'))
    wait_for('FRR routes after reset', lambda: neighbor() and received())
