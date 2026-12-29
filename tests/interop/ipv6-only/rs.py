"""IPv6-only transparent route server with BIRD and OpenBGPD dynamic members.

BIRD image from the checkout:
  docker build -t bird:v2.19.3-m104 -f tests/interop/Dockerfile.bird2 tests/interop
"""

import json
import re
from ipaddress import IPv6Address, IPv6Network

from lab import wait_for

RS_ASN, BIRD_ASN, OPEN_ASN = 65500, 65001, 65002
BIRD_IMAGE = 'bird:v2.19.3-m104'
OPENBGPD_IMAGE = 'openbgpd/openbgpd@sha256:8f4b44f25796beaecb72ab7f099a3914961ac444a9de094ffca6a4614e741412'
BIRD_PREFIXES = ('198.51.100.0/24', '2001:db8:100::/48')
OPEN_PREFIXES = ('203.0.113.0/24', '2001:db8:200::/48')


def _rs_config(lab, covering):
    return f'''[global]
asn = {RS_ASN}
router_id = "198.51.100.1"
runtime_state_dir = "/tmp/runtime"
listen_port = 179
ebgp_requires_policy = true
[global.telemetry]
log_format = "json"
[policy.definitions.rs-import]
default_action = "permit"
[policy.definitions.rs-export]
default_action = "permit"
[policy]
import_chain = ["rs-import"]
export_chain = ["rs-export"]
[peer_groups.rs-dynamic]
hold_time = 90
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true
role = "route_server"
strict_role = true
[[dynamic_neighbors]]
prefix = "{covering}"
peer_group = "rs-dynamic"
remote_asn = 0
[[dynamic_neighbors]]
prefix = "{lab.prefix}::/64"
peer_group = "rs-dynamic"
remote_asn = 0
description = "ipv6-only members"
'''


def _bird_config(lab, address, extra_route=''):
    return f'''log stderr all;
router id 198.51.100.3;
protocol device {{ scan time 10; }}
protocol static v4probe {{ ipv4; route 198.51.100.0/24 blackhole; }}
protocol static v6probe {{ ipv6; route 2001:db8:100::/48 blackhole; {extra_route} }}
protocol bgp rs_peer {{
  local {address} as {BIRD_ASN};
  neighbor {lab.ip(2)} as {RS_ASN};
  hold time 90;
  local role rs_client;
  enforce first as off;
  ipv4 {{ extended next hop on; import all; export all; }};
  ipv6 {{ import all; export all; }};
}}
'''


def _openbgpd_config(lab):
    return f'''AS {OPEN_ASN}
router-id 198.51.100.4
fib-update no
neighbor {lab.ip(2)} {{
    descr "rustbgpd-rs"
    remote-as {RS_ASN}
    local-address {lab.ip(4)}
    holdtime 90
    announce IPv4 unicast
    announce IPv6 unicast
    announce extended nexthop enforce
    announce policy enforce
    announce as-4byte enforce
    enforce neighbor-as no
    role rs-client
}}
network 203.0.113.0/24
network 2001:db8:200::/48
allow to any
allow from any
'''


def test(lab):
    rs_node, bird_node, open_node = 'rs-server', 'rs-bird', 'rs-openbgpd'
    lab.start(rs_node, 2)
    lab.start(bird_node, 3, image=BIRD_IMAGE)
    lab.start(open_node, 4, image=OPENBGPD_IMAGE)
    rs, bird, opn = lab.ip(2), lab.ip(3), lab.ip(4)
    cli = ('/bin/rbgp', '--addr', 'unix:///tmp/runtime/grpc.sock', '-j')

    subnet = IPv6Network(lab.prefix + '::/64')
    covering = str(subnet.supernet(new_prefix=48))
    lab.put(rs_node, '/tmp/rs.toml', _rs_config(lab, covering))
    lab.put(bird_node, '/tmp/bird.conf', _bird_config(lab, bird))
    lab.put(open_node, '/tmp/bgpd.conf', _openbgpd_config(lab))
    lab.exec(rs_node, '/bin/rustbgpd', '--check', '--strict', '/tmp/rs.toml')
    lab.exec(bird_node, 'bird', '-p', '-c', '/tmp/bird.conf')
    lab.exec(open_node, 'bgpd', '-n', '-f', '/tmp/bgpd.conf')

    lab.exec(rs_node, 'sh', '-c', 'mkdir -p /tmp/runtime; /bin/rustbgpd /tmp/rs.toml >/tmp/rs.log 2>&1',
             detach=True)
    lab.exec(bird_node, 'sh', '-c',
             'mkdir -p /run/bird; bird -d -c /tmp/bird.conf -s /tmp/bird.ctl >/tmp/bird.log 2>&1',
             detach=True)
    lab.exec(open_node, 'sh', '-c', 'mkdir -p /run/bgpd; bgpd -d -f /tmp/bgpd.conf >/tmp/bgpd.log 2>&1',
             detach=True)

    def peers(member):
        result = lab.exec(rs_node, *cli, 'neighbor', check=False)
        if result.returncode:
            return None
        rows = {row['address']: row for row in json.loads(result.stdout)}
        if set(rows) != {member, opn} or any(row['state'] != 'Established' for row in rows.values()):
            return None
        return rows

    rows = wait_for('dynamic members established', lambda: peers(bird))
    for address, asn in ((bird, BIRD_ASN), (opn, OPEN_ASN)):
        assert rows[address]['remote_asn'] == asn
        assert rows[address]['is_dynamic'] is True
        accepted = rows[address]['accepted_dynamic_range']
        assert accepted['prefix'] == str(subnet)
        assert accepted['peer_group'] == 'rs-dynamic'

    ranges = json.loads(lab.run(rs_node, *cli, 'dynamic-neighbor', 'list'))
    assert len(ranges) == 2, ranges
    assert {r['prefix'] for r in ranges} == {str(subnet), covering}
    assert all(r['peer_group'] == 'rs-dynamic' and r['remote_asn'] == 0 for r in ranges)

    expected = {p: (bird, BIRD_ASN) for p in BIRD_PREFIXES} | {p: (opn, OPEN_ASN) for p in OPEN_PREFIXES}

    def best_routes():
        result = lab.exec(rs_node, *cli, 'rib', check=False)
        if result.returncode:
            return None
        routes = json.loads(result.stdout)
        return routes if {r['prefix'] for r in routes} == set(expected) else None

    for route in wait_for('member routes in the route server RIB', best_routes):
        next_hop, asn = expected[route['prefix']]
        assert route['next_hop'] == next_hop
        assert route['as_path'] == [asn]
        assert route['peer_address'] == next_hop

    for peer, other, other_asn, other_hop in (
            (bird, OPEN_PREFIXES, OPEN_ASN, opn),
            (opn, BIRD_PREFIXES, BIRD_ASN, bird)):
        advertised = json.loads(lab.run(rs_node, *cli, 'rib', 'advertised', peer))
        assert {r['prefix'] for r in advertised} == set(other)
        assert all(r['next_hop'] == other_hop and r['as_path'] == [other_asn] for r in advertised)

    def bird_routes():
        result = lab.exec(bird_node, 'birdc', '-s', '/tmp/bird.ctl', 'show route all', check=False)
        text = result.stdout
        return text if result.returncode == 0 and all(p in text for p in expected) else None

    text = wait_for('routes at BIRD', bird_routes)
    for prefix in BIRD_PREFIXES:
        assert re.search(rf'^{re.escape(prefix)}\s+blackhole\b', text, re.M)
    for prefix in OPEN_PREFIXES:
        assert re.search(rf'^{re.escape(prefix)}\s+unicast\b', text, re.M)
    assert f'via {opn} on ' in text
    assert re.search(rf'(?im)^\s*bgp[._]as_path:\s*{OPEN_ASN}\b', text)
    assert re.search(rf'(?im)^\s*bgp[._]next_hop:\s*{re.escape(opn)}\b', text)
    assert re.search(rf'(?im)^\s*bgp[._]otc:\s*{RS_ASN}\b', text)

    def open_routes():
        result = lab.exec(open_node, 'sh', '-c', 'bgpctl -j show rib', check=False)
        if result.returncode:
            return None
        rib = {entry['prefix']: entry for entry in json.loads(result.stdout)['rib']}
        return rib if set(rib) == set(expected) else None

    rib = wait_for('routes at OpenBGPD', open_routes)
    for prefix in BIRD_PREFIXES:
        entry = rib[prefix]
        assert entry['aspath'] == str(BIRD_ASN)
        assert entry['exit_nexthop'] == bird and entry['true_nexthop'] == bird
        assert entry['valid'] is True and entry['best'] is True
        assert entry['source'] == 'external'
        assert entry['neighbor']['remote_addr'] == rs
    assert all(rib[p]['source'] == 'internal' for p in OPEN_PREFIXES)

    neighbors = json.loads(lab.run(open_node, 'sh', '-c', 'bgpctl -j show'))['neighbors']
    assert len(neighbors) == 1
    assert neighbors[0]['remote_addr'] == rs and neighbors[0]['state'] == 'Established'

    if not lab.strict:
        return

    # Deleting a range changes future accepts, not a live member's provenance.
    lab.run(rs_node, *cli, 'dynamic-neighbor', 'delete', str(subnet))
    moved = lab.ip(10)
    lab.run(bird_node, 'ip', '-6', 'addr', 'add', moved + '/64', 'dev', 'eth0', 'nodad')
    lab.run(bird_node, 'birdc', '-s', '/tmp/bird.ctl', 'disable rs_peer')
    lab.run(bird_node, 'ip', '-6', 'addr', 'del', bird + '/64', 'dev', 'eth0')
    lab.put(bird_node, '/tmp/bird.conf', _bird_config(lab, moved))
    lab.run(bird_node, 'birdc', '-s', '/tmp/bird.ctl', 'configure')
    lab.run(bird_node, 'birdc', '-s', '/tmp/bird.ctl', 'enable rs_peer')
    rows = wait_for('renumbered member established', lambda: peers(moved))
    assert rows[moved]['accepted_dynamic_range']['prefix'] == covering
    assert rows[opn]['accepted_dynamic_range']['prefix'] == str(subnet)
    assert list(rows) == [opn, moved]  # ::4 before ::10, not lexical order

    def moved_routes():
        rib = open_routes()
        return rib and all(rib[p]['exit_nexthop'] == moved for p in BIRD_PREFIXES)

    wait_for('both families via the new address at OpenBGPD', moved_routes)

    # Both clients originate the same IPv6 NLRI. Check both received paths,
    # not just the selected path, using non-canonical IPv6 selectors.
    common = OPEN_PREFIXES[1]
    lab.put(bird_node, '/tmp/bird.conf', _bird_config(lab, moved, f'route {common} blackhole;'))
    lab.run(bird_node, 'birdc', '-s', '/tmp/bird.ctl', 'configure')

    def has_path(address):
        selector = IPv6Address(address).exploded.upper()
        received = json.loads(lab.run(rs_node, *cli, 'rib', 'received', selector))
        return any(r['prefix'] == common and r['peer_address'] == r['next_hop'] == address
                   for r in received)

    wait_for('shared prefix from both members', lambda: has_path(moved) and has_path(opn))
