"""Shipped recipes with real peers, starting with their capability and timer defaults."""
import json
import socket
from pathlib import Path

import wire
from extras import reflected, settle
from m105_capture_oracle import update

ROOT = Path(__file__).resolve().parents[3]
BIRD = 'exec bird -d -c /lab/peer.conf -s /lab/ctl -P /lab/pid'

V4 = '8.8.8.0/24'
V6 = '2606:4700:10::/48'
OTHER = '1.1.1.0/24'
FILTERED = '203.0.113.0/24'


def reflector(r, a, b):
    # Passive clients cannot mask an active open from the wrong source.
    config = (ROOT / 'examples/route-reflector/config.toml').read_text()
    r.write(config.replace('"192.0.2.11"', f'"{a.ip}"').replace('"192.0.2.12"', f'"{b.ip}"'))
    for client, prefix in ((a, V4), (b, OTHER)):
        client.exec(f'ip route add 192.0.2.1/32 via {r.ip}')
        client.write(f'''router id {client.ip};
protocol device {{}}
protocol static {{ ipv4; route {prefix} blackhole; }}
protocol bgp exchange {{
    local {client.ip} as 64512;
    neighbor 192.0.2.1 as 64512;
    passive on;
    multihop 2;
    ipv4 {{ import all; export where source = RTS_STATIC; }};
}}
''')
        client.launch(BIRD)
    r.launch('exec rustbgpd /lab/peer.conf')

    def check():
        assert OTHER in received(a) and V4 in received(b)

    settle(check, 60)


def flowspec(r, a, b):
    config = (ROOT / 'examples/flowspec-controller/config.toml').read_text()
    r.write(config.replace('192.0.2.11', a.ip).replace('192.0.2.12', b.ip))
    a.write(f'''AS 64512
router-id {a.ip}
fib-update no
socket "/lab/bgpd.sock"
flowspec inet to {FILTERED} port 80 proto 6 set {{ localpref 200, ext-community flow-pps 64512:0 }}
neighbor {r.ip} {{
    remote-as 64512
    announce IPv4 flowspec
}}
allow from any
allow to any
''')
    b.write(f'''router id {b.ip};
flow4 table rules;
protocol bgp exchange {{
    local as 64512; neighbor {r.ip} as 64512;
    flow4 {{ table rules; import all; export none; }};
}}
''')
    a.launch('exec bgpd -d -v -f /lab/peer.conf')
    b.launch(BIRD)
    r.launch('exec rustbgpd /lab/peer.conf')

    def competing_rule():
        for src, _, _, _, body in wire.events(r.exec('cat /tap'), (2,)):
            if src == a.ip:
                _, attrs, _ = update(body)
                if 14 in attrs and attrs[14][1].startswith(b'\x00\x01\x85'):
                    assert int.from_bytes(attrs[5][1], 'big') == 200
                    return
        raise AssertionError('no competing FlowSpec announcement')

    settle(competing_rule)
    r.exec(f'rbgp flowspec add -a ipv4_flowspec --match dest={FILTERED} '
           '--match proto=6 --match dst-port=80 --action rate=1000')

    def check():
        routes = b.exec('birdc -s /lab/ctl show route table rules all')
        assert FILTERED in routes and '0x80060000, 0x447a0000' in routes, routes
        assert not json.loads(r.exec(f'rbgp -j flowspec received {a.ip} -a ipv4_flowspec'))
        # OpenBGPD 9.3 originates rules but skips received FlowSpec NLRI.
        # Compare the controller's output with the copy BIRD accepted.
        tap = r.exec('cat /tap')
        sent = [list(reflected(tap, r.ip, peer.ip, bytes.fromhex('000185'))) for peer in (a, b)]
        assert sent[0] and sent[0] == sent[1], sent

    settle(check)


def rtbh(r, a, b):
    # Opt in to IPv6 RTBH exactly as shown next to the neighbor blocks.
    config = (ROOT / 'examples/ddos-mitigation/config.toml').read_text()
    dual = '\n'.join(line[2:] for line in config.splitlines()
                     if line.startswith(('# families = ', '# local_ipv6_nexthop = ')))
    config = config.replace('\nfamilies = ["ipv4_unicast", "ipv4_flowspec", "ipv6_flowspec"]', '\n' + dual)
    r.write(config.replace('2001:db8::1', r.local6).replace('"10.0.0.1"', f'"{a.ip}"')
            .replace('"10.0.0.2"', f'"{b.ip}"'))
    r.exec('cat >/lab/unicast-only.rpol',
           (ROOT / 'examples/ddos-mitigation/unicast-only.rpol').read_text())
    for edge in (a, b):
        edge.write(f'''router id {edge.ip};
flow6 table rules;
protocol device {{}}
protocol static {{ flow6; route flow6 {{ dst 2001:db8:4::1/128; next header 17; }}; }}
protocol static {{ ipv6; route 2001:db8:1::1/128 blackhole; route 2001:db8:2::/64 blackhole; }}
protocol bgp exchange {{
    local as 65001; neighbor {r.ip} as 65500;
    ipv6 {{ import all; export filter {{ bgp_community.add((65535,666)); accept; }}; }};
    flow6 {{ import all; export filter {{ bgp_community.add((65535,666)); accept; }}; }};
}}
''')
        edge.launch(BIRD)
    r.launch('exec rustbgpd /lab/peer.conf')

    settle(lambda: r.exec('test -S /var/lib/rustbgpd/grpc.sock'))
    r.exec(f'rbgp rib add 2001:db8:3::1/128 --next-hop {r.local6} --communities BLACKHOLE')

    def check():
        for edge in (a, b):
            routes = edge.exec('birdc -s /lab/ctl show route protocol exchange all')
            assert '2001:db8:3::1/128' in routes and r.local6 in routes and '(65535,666)' in routes, routes
            rows = json.loads(r.exec(f'rbgp -j rib received {edge.ip}'))
            assert [(x['prefix'], set(x['communities'])) for x in rows] == [
                ('2001:db8:1::1/128', {'BLACKHOLE', 'NO_ADVERTISE'})], rows
            denied = json.loads(r.exec(f'rbgp -j rib received {edge.ip} --rejected'))
            assert [(x['prefix'], x['reason_detail']) for x in denied['rejected_routes']] == [
                ('2001:db8:2::/64', 'blackhole-host-routes')], denied
            # The edge's FlowSpec rule for one host carries BLACKHOLE too, and still stays out.
            assert not json.loads(r.exec(f'rbgp -j flowspec received {edge.ip} -a ipv6_flowspec'))
            stats = json.loads(r.exec(f'rbgp -j policy stats --direction import --neighbor {edge.ip}'))
            hits = {(t['policy'], t['term']): t['hits'] for t in stats['chains'][0]['terms']}
            assert hits['unicast-only', 'rest'] == 1, hits

    settle(check)


def hosting(r, a, b):
    config = (ROOT / 'examples/hosting-provider/config.toml').read_text()
    for i, node in enumerate((r, a, b), 1):
        config = config.replace(f'10.255.0.{i}', node.ip)
    r.write(config.replace('10.0.0.100:5000', '127.0.0.1:11019'))
    sink = ROOT / 'tests/interop/scripts/bmp-raw-sink.py'
    r.exec('cat >/lab/sink.py', sink.read_text())
    r.launch('exec python /lab/sink.py')
    settle(lambda: r.exec('grep -q \"listening on :11019\" /log'))
    for edge in (a, b):
        edge.write(f'''router id {edge.ip};
protocol device {{}}
protocol bgp exchange {{
    local as 65100; neighbor {r.ip} as 65100;
    ipv4 {{ import all; export none; }};
}}
''')
        edge.launch(BIRD)
    r.launch('exec rustbgpd /lab/peer.conf')
    settle(lambda: r.exec('test -s /tmp/bmp-raw-11019.jsonl && test -S /var/lib/rustbgpd/grpc.sock'))
    r.exec(f'rbgp rib add {FILTERED} --next-hop {r.ip}')

    def check():
        assert FILTERED in received(a) and FILTERED in received(b)
        views = set()
        for line in r.exec('cat /tmp/bmp-raw-11019.jsonl').splitlines():
            m = bytes.fromhex(json.loads(line)['hex'])
            if m[5] == 0 and FILTERED in update(m[67:])[2]:
                views.add((m[6], m[7], socket.inet_ntoa(m[28:32])))
        assert views == {(3, 0, '0.0.0.0'), (0, 0x50, a.ip), (0, 0x50, b.ip)}, views

    settle(check, 60)


def shadow_config(r, a):
    # Topology B replaces the volunteer taps, not the import or export chain.
    text = (ROOT / 'docs/cookbook/route-server-shadow-pilot.md').read_text()

    def toml(heading):
        return text.split(heading, 1)[1].split('```toml\n', 1)[1].split('```', 1)[0]

    config = toml('## The shadow config').split('[[neighbors]]', 1)[0] + toml('### B — incumbent-fed')
    return config.replace('198.51.100.240', r.local).replace('198.51.100.1', a.ip)


def shadow(r, a, b):
    a.write(f'''router id {a.local};
protocol device {{}}
protocol bgp member {{
    local as 64500; neighbor {b.ip} as 64502; rs client;
    ipv4 {{ import all; export all; }};
}}
protocol bgp pilot {{
    local as 64500; neighbor {r.ip} as 65500; rs client;
    ipv4 {{ import all; export all; }};
}}
''')
    a.launch(BIRD)

    def check():
        rows = json.loads(r.exec(f'rbgp -j rib received {a.ip}'))
        assert [(row['prefix'], row['as_path'], row['next_hop']) for row in rows] == [
            (OTHER, [64502], b.ip)], rows
        assert not json.loads(r.exec(f'rbgp -j rib sent {a.ip}'))

    settle(check, 60)


def openbgpd(r, a, b):
    def start(option):
        a.write(f'''AS 64501
router-id {a.local}
fib-update no
socket "/lab/bgpd.sock"
network {V4}
neighbor {r.ip} {{
    remote-as 65500
    {option}
}}
allow from any
allow to any
''')
        a.launch('exec bgpd -d -v -f /lab/peer.conf')

    def reset():
        assert 'enforce neighbor-as enabled' in a.exec('cat /log')
        state = json.loads(r.exec(f'rbgp -j neighbor {a.ip}'))
        assert 'received NOTIFICATION 3/11 ' in state['last_error'], state

    def recovered():
        assert OTHER in a.exec(f'bgpctl -s /lab/bgpd.sock show rib neighbor {r.ip} in')
        assert V4 in received(b)

    start('')
    settle(reset)
    a.stop()
    start('enforce neighbor-as no')
    settle(recovered, 60)


def received(b):
    return b.exec('birdc -s /lab/ctl show route protocol exchange all')


def start_gobgp(r, a, local_as, remote_as, families):
    config = f'''[global.config]
as = {local_as}
router-id = "{a.local}"
[[neighbors]]
[neighbors.config]
neighbor-address = "{r.ip}"
peer-as = {remote_as}
'''
    for family in families:
        config += f'''[[neighbors.afi-safis]]
[neighbors.afi-safis.config]
afi-safi-name = "{family}"
'''
    a.write(config)
    a.launch('exec gobgpd -f /lab/peer.conf --pprof-disable')
    settle(lambda: a.exec(f'gobgp neighbor {r.ip}'))


def evpn(r, a, b):
    config = (ROOT / 'examples/rr-evpn-fabric/config.toml').read_text()
    for old, node in ((100, r), (1, a), (2, b)):
        config = config.replace(f'"10.0.0.{old}"', f'"{node.ip}"')
    r.write(config)
    r.launch('exec rustbgpd /lab/peer.conf')
    b.write(f'''router id {b.ip};
evpn table fabric;
protocol device {{}}
protocol bgp exchange {{
    local as 65000; neighbor {r.ip} as 65000;
    evpn {{ table fabric; import all; export none; }};
}}
''')
    b.launch(BIRD)
    start_gobgp(r, a, 65000, 65000, ['l2vpn-evpn'])
    route = (f'-a evpn prefix {FILTERED} gw 0.0.0.0 etag 0 label 20500 rd {a.ip}:205 '
             f'rt 65000:205 encap vxlan nexthop {a.ip} router-mac 02:00:00:01:18:52')
    a.exec(f'gobgp global rib add {route}')
    listing = 'birdc -s /lab/ctl show route table fabric all'
    settle(lambda: b.exec(listing + f' | grep -F "{a.ip}:205"'))
    a.exec(f'gobgp global rib del {route}')

    def withdrawn():
        rows = list(reflected(r.exec('cat /tap'), r.ip, b.ip, bytes.fromhex('001946')))
        assert [code for code, _, _ in rows] == [14, 15], rows
        before, after = (row[1] for row in rows)
        # RFC 9136 §3.1: RD, Ethernet tag, prefix length and prefix.
        assert before[:2] == after[:2] == bytes([5, 34])
        assert before[2:10] == after[2:10] and before[20:29] == after[20:29]
        assert 'Total matching rows: 0' in r.exec(f'rbgp evpn advertised {b.ip}')

    settle(withdrawn)
    if f'{a.ip}:205' in b.exec(listing):
        print('BIRD retained opaque Type 5 after withdrawal; checking recovery', flush=True)
        b.exec('birdc -s /lab/ctl restart exchange')

        def recovered():
            assert 'Established' in b.exec('birdc -s /lab/ctl show protocols')
            assert f'{a.ip}:205' not in b.exec(listing)

        settle(recovered, 60)


def gobgp(r, a, b, v6):
    start_gobgp(r, a, 64501, 65500, ['ipv4-unicast', 'ipv6-unicast'])
    for prefix in (V4, FILTERED, V6):
        a.exec(f'gobgp global rib add -a ipv{6 if ":" in prefix else 4} {prefix}')

    def check():
        state = json.loads(r.exec(f'rbgp -j neighbor {a.ip}'))
        assert state['distribution_mode'] == 'single_best', state
        rejected = json.loads(r.exec(f'rbgp -j rib received {a.ip} --rejected'))['rejected_routes']
        assert [(row['prefix'], row['reason_detail']) for row in rejected] == [
            (FILTERED, 'reject-special-purpose:reject-non-global')], rejected
        assert OTHER in a.exec(f'gobgp neighbor {r.ip} adj-in -a ipv4')
        exported = json.loads(r.exec(f'rbgp -j rib sent {b.ip}'))
        hops = {row['prefix']: row['next_hop'] for row in exported}
        routes = received(b)
        explain = r.exec(f'rbgp rib --prefix {V4 if v6 else V6} advertised {b.ip} --explain')
        if v6:
            # GoBGP uses Extended Next Hop; BIRD did not offer to receive it.
            assert hops == {V6: a.local6} and V6 in routes and V4 not in routes, (hops, routes)
            assert 'exact_export_rejected' in explain and 'RFC 8950' in explain, explain
        else:
            assert hops == {V4: a.local, V6: '::ffff:' + a.local}, hops
            assert V4 in routes and V6 not in routes, routes
            assert f'Invalid route {V6} withdrawn' in b.exec('cat /log')
            assert 'IPv4-mapped' in explain, explain

    settle(check)
    if v6:
        b.stop()
        receiver(r, b, 65500, extended=True)
    else:
        a.exec(f'gobgp global rib add -a ipv6 {V6} nexthop {a.local6}')

    def corrected():
        routes = received(b)
        assert V4 in routes and V6 in routes, routes
        route = b.exec(f'birdc -s /lab/ctl show route {V4 if v6 else V6} all')
        assert f'BGP.next_hop: {a.local6}' in route, route

    settle(corrected, 60)


def receiver(server, b, asn, extended=False):
    b.write(f'''router id {b.local};
log stderr all;
protocol device {{}}
protocol static {{ ipv4; route {OTHER} blackhole; }}
protocol bgp exchange {{
    local as 64502;
    neighbor {server.ip} as {asn};
    ipv4 {{ {'extended next hop on;' if extended else ''} import all; export where source = RTS_STATIC; }};
    ipv6 {{ import all; export none; }};
}}
''')
    b.launch(BIRD)


def exercise(r, a, b, member, v6):
    if member == 'hosting':
        hosting(r, a, b)
        return

    starter = ROOT / 'examples/route-server'
    r.exec('cat >/lab/hygiene.rpol', (starter / 'hygiene.rpol').read_text())
    if member == 'shadow':
        r.write(shadow_config(r, a))
        receiver(a, b, 64500)
    else:
        config = (starter / 'config.toml').read_text()
        for i, address in enumerate((r.local, a.ip, b.ip), 1):
            config = config.replace(f'"198.51.100.{i}"', f'"{address}"')
        r.write(config)
        receiver(r, b, 65500)
    r.launch('exec rustbgpd /lab/peer.conf')
    if member == 'shadow':
        shadow(r, a, b)
        return
    settle(lambda: r.exec(f'rbgp rib received {b.ip} | grep -F {OTHER}'))
    if member == 'openbgp9.3':
        openbgpd(r, a, b)
    else:
        gobgp(r, a, b, v6)
