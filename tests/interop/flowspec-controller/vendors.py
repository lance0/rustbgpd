"""Independent router RIB observations for the destination-only rate profile."""

import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager, ExitStack
from ipaddress import ip_network
from pathlib import Path
from uuid import uuid4

sys.path.append(str(Path(__file__).resolve().parents[1] / 'scripts'))
from qualify_vpn_flowspec_gobgp import FAMILIES, expected_gobgp

FRR = os.getenv(
    'FRR_IMAGE',
    'quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2',
)
GOBGP = os.getenv('GOBGP_IMAGE', 'gobgp:v4.13.0-m104')


def docker(*args):
    return subprocess.check_output(['docker', *args], timeout=30, text=True)


def documents(output, families):
    for f in families:
        output = output.lstrip()
        doc, end = json.JSONDecoder().raw_decode(output)
        yield f, doc
        output = output[end:]
    assert not output.strip(), output


class Routers:
    def __init__(self, name, gateway, frr, go):
        self.name, self.gateway = name, gateway
        self.peers = {frr: (3, 4), go: tuple(FAMILIES)}

    def frr(self, wanted):
        output = docker('exec', self.name + '-frr', 'vtysh', '--config_dir', '/config',
                        '-c', 'show bgp ipv4 flowspec detail-routes json',
                        '-c', 'show bgp ipv6 flowspec detail-routes json')
        for f, doc in documents(output, (3, 4)):
            routes = doc['routes']
            assert len(routes) == doc['totalRoutes'] == int(f in wanted), doc
            if f in wanted:
                r = wanted[f]
                net = ip_network(r.components[0].prefix)
                length = (2 if f == 3 else 3) + (net.prefixlen + 7) // 8
                prefix = f'to {net}' + ('/off 0' if f == 4 else '')
                assert list(routes) == [f'{prefix}/{length}'], routes
                path, = next(iter(routes.values()))
                assert path.get('valid') and path.get('bestpath', {}).get('overall'), path
                assert path['peer']['peerId'] == self.gateway, path
                assert path['community']['list'] == [f'{c >> 16}:{c & 65535}' for c in r.communities], path
                assert path['extendedCommunity']['string'] == f'FS:rate {r.actions[0].traffic_rate.rate:.6f}', path

    def go(self, wanted):
        script = ' && '.join(f'gobgp global rib -a {v[2]} -j' for v in FAMILIES.values())
        output = docker('exec', self.name + '-go', 'sh', '-c', script)
        for f, doc in documents(output, FAMILIES):
            assert len(doc) == int(f in wanted), doc
            if f in wanted:
                r = wanted[f]
                path, = next(iter(doc.values()))
                expected = expected_gobgp({'components': [{'type': 1, 'prefix': r.components[0].prefix}], 'rd': r.rd})
                assert path['nlri'] == expected and path['peer-address'] == self.gateway, path
                assert path['best'] and not path.get('stale') and not path.get('withdrawal'), path
                attrs = {a['type']: a for a in path['attrs']}
                assert attrs[8]['communities'] == list(r.communities), path
                assert attrs[14]['value'] == [{'NLRI': expected, 'ID': 0}], path
                actions = [{'type': 128, 'subtype': 6, 'as': 0, 'rate': r.actions[0].traffic_rate.rate}]
                actions.extend({'type': 0, 'subtype': 2, 'value': rt} for rt in r.route_targets)
                assert sorted(attrs[16]['value'], key=lambda x: x['type']) == sorted(actions, key=lambda x: x['type']), path

    def check(self, rules):
        wanted = {r.afi_safi: r for r in rules}
        assert len(wanted) == len(rules)
        deadline = time.monotonic() + 20
        while True:
            try:
                self.frr(wanted)
                self.go(wanted)
                return
            except (AssertionError, subprocess.CalledProcessError, json.JSONDecodeError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.15)


@contextmanager
def vendors(directory, port):
    name = 'flowspec-' + uuid4().hex[:12]
    with ExitStack() as cleanup:
        docker('network', 'create', '--internal', name)
        cleanup.callback(docker, 'network', 'rm', name)
        network = json.loads(docker('network', 'inspect', name))[0]['IPAM']['Config'][0]
        gateway = network['Gateway']
        ips = (str(ip) for ip in ip_network(network['Subnet']).hosts() if str(ip) != gateway)
        frr, go = next(ips), next(ips)
        work = directory / 'vendors'
        work.mkdir()
        (work / 'vtysh.conf').touch()
        (work / 'frr.conf').write_text(f'''router bgp 64512
 bgp router-id 192.0.2.202
 no bgp default ipv4-unicast
 bgp graceful-restart-disable
 neighbor {gateway} remote-as 64512
 neighbor {gateway} port {port}
 neighbor {gateway} timers connect 1
 address-family ipv4 flowspec
  neighbor {gateway} activate
 exit-address-family
 address-family ipv6 flowspec
  neighbor {gateway} activate
 exit-address-family
''')
        (work / 'gobgp.toml').write_text(f'''[global.config]
as = 64512
router-id = "192.0.2.203"
[[neighbors]]
[neighbors.config]
neighbor-address = "{gateway}"
peer-as = 64512
[neighbors.transport.config]
remote-port = {port}
[neighbors.timers.config]
connect-retry = 1
''' + ''.join(f'[[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\nafi-safi-name = "{v[3].replace("_", "-")}"\n'
              for v in FAMILIES.values()))
        for suffix, ip, binary, image, args in [
            ('-frr', frr, '/usr/lib/frr/bgpd', FRR, ['-S', '-Z', '-n', '-f', '/config/frr.conf']),
            ('-go', go, 'gobgpd', GOBGP, ['-f', '/config/gobgp.toml', '--api-hosts=127.0.0.1:50051', '--pprof-disable']),
        ]:
            container = name + suffix
            docker('run', '-d', '--pull=never', '--network', name, '--ip', ip, '--name', container,
                   '--memory=256m', '--pids-limit=128', '-v', f'{work}:/config:ro', '--entrypoint', binary, image, *args)
            cleanup.callback(docker, 'rm', '-f', container)
        yield Routers(name, gateway, frr, go)
