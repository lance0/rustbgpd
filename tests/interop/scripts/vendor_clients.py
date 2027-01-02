"""Operator-only SR Linux, cJunos Evolved and FRR trials on one data LAN."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from m105_capture_oracle import need
from vendor_wire import verify


ROOT = Path(__file__).resolve().parents[1]
TOPO = ROOT / 'vendor-clients.clab.yml'
ROLE = sys.argv[1]
NET = {'rs': 71, 'rr': 72}[ROLE]
LAB = f'vendor-{ROLE}'
LAN = f'10.203.{NET}.'
SERVER = LAN + '1'
V6 = f'2001:db8:{NET}::'
PREFIX = '198.51.100.0/24'
BASE = (ROOT / 'configs' / f'rustbgpd-{LAB}.toml').read_text()
BIN = Path(os.getenv('CLIENT_BIN', ROOT.parents[1] / 'target/debug')).resolve()
SRL = os.getenv('SRL_IMAGE', 'ghcr.io/nokia/srlinux@sha256:0096fe3ebcafabb7253492e2060425fe027a168e0e066766d1e85efbb0b48be8')
EVO = os.getenv('EVO_IMAGE', 'cjunosevolved:25.2R1.8-EVO')
FRR = os.getenv('FRR_IMAGE', 'quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2')
TOOLS = 'nicolaka/netshoot:v0.14'


def run(*args, check=True, timeout=25, stdin=None, save=None):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            input=stdin, timeout=timeout, text=True, errors='replace')
    if save:
        (out / save).write_text(result.stdout)
    if check and result.returncode:
        raise RuntimeError(f'{args}: exit {result.returncode}: {result.stdout[-2000:]}')
    return result.stdout


def node(name):
    return f'clab-{LAB}-{name}'


def execute(name, *args, **kwargs):
    return run('docker', 'exec', '-u', 'root', node(name), *args, **kwargs)


def rust(*args, **kwargs):
    return execute('rust', 'rbgp', *args, **kwargs)


def evo_cli(commands, **kwargs):
    # In this image -c skips the wrapper's boot wait. The Junos CLI itself
    # reads commands from stdin, not from the wrapper's argument list.
    return run('docker', 'exec', '-i', node('evo'), 'cli', '-c',
               stdin=commands + '\nexit\n', **kwargs)


def junos(command, **kwargs):
    return evo_cli(command + ' | no-more', **kwargs)


def srl(command, **kwargs):
    return execute('srl', 'sr_cli', command, **kwargs)


def frr(*commands, **kwargs):
    return execute('frr', 'vtysh', *(item for cmd in commands for item in ('-c', cmd)), **kwargs)


def mark(label):
    print(time.strftime('%FT%TZ', time.gmtime()), label, flush=True)
    with (out / 'events').open('a') as log:
        print(time.time(), label, file=log)


def until(label, predicate, seconds=75, interval=1):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= deadline:
            raise RuntimeError('timeout: ' + label)
        time.sleep(interval)
    mark(label)


def established(i):
    text = rust('neighbor', LAN + str(i), '-j', check=False, save=f'peer-{i}.json')
    return text.startswith('{') and json.loads(text)['state'] == 'Established'


def connected(label, seconds=90):
    until(label, lambda: all(established(i) for i in (4, 5, 2, 3)), seconds, 2)


def config(text):
    run('docker', 'exec', '-i', node('rust'), 'sh', '-c',
        'umask 077; cat > /tmp/lab.toml', stdin=text)


def reload(label, text):
    mark(label)
    config(text)
    rust('reload', save=label + '-reload.txt')


def start():
    run('docker', 'exec', '-d', node('rust'), 'sh', '-c',
        'echo $$ >/tmp/daemon.pid; exec rustbgpd /tmp/lab.toml >>/tmp/daemon.log 2>&1')


def launch():
    mark('deploy')
    deploy = run('containerlab', 'deploy', '-t', TOPO, timeout=430, save='deploy.log')
    need('failed to run postdeploy' not in deploy, 'startup config rejected: see deploy.log')
    for name, i in [('rust', 1), ('frr', 4), ('source', 5)]:
        run('docker', 'run', '--rm', '--pull=never', '--network', 'container:' + node(name),
            '--cap-add=NET_ADMIN', TOOLS, 'sh', '-ec',
            f'ip link set eth1 up; ip addr add {LAN}{i}/24 dev eth1; '
            f'ip -6 addr add 2001:db8:{NET}::{i}/64 dev eth1 nodad')
    execute('rust', 'rustbgpd', '--version', save='version.txt')
    config(BASE)
    execute('rust', 'rustbgpd', '--check', '--strict', '/tmp/lab.toml')
    run('docker', 'exec', '-d', node('lan'), 'sh', '-c',
        'echo $$ >/tmp/capture.pid; exec tcpdump -U -s0 -i eth1 -w /tmp/bgp.pcap tcp port 179 2>/tmp/tcpdump.log')
    until('capture started', lambda: 'listening on' in execute('lan', 'cat', '/tmp/tcpdump.log', check=False), 10)
    start()
    run('docker', 'exec', '-d', node('source'), 'sh', '-c',
        f'exec python3 -u /stimulus.py {ROLE} >/tmp/source.log 2>&1')
    until('FRR established', lambda: established(4), 75)
    until('wire source established', lambda: established(5), 30)
    until('SR Linux established', lambda: established(2), 100)
    try:
        until('Junos established', lambda: established(3), 420, 3)
    finally:
        junos('show interfaces terse', check=False, save='evo-interfaces.txt')
    srl('show version', save='srl-version.txt')
    junos('show version', save='evo-version.txt')
    frr('show version', save='frr-version.txt')
    changes = ['import import-all', 'export export-loopback', 'graceful-restart restart-time 45',
               'family inet unicast add-path receive',
               'family inet unicast graceful-restart long-lived restarter stale-time 90',
               'family inet6 unicast graceful-restart long-lived restarter stale-time 90']
    if ROLE == 'rs':
        changes.append('otc-local-role route-server-client')
    else:
        # Evolved rejects Add-Path send on external groups.
        changes.extend(['family inet unicast add-path send path-count 2',
                        'family inet flow', 'family inet6 flow', 'family evpn signaling',
                        'family inet-vpn unicast', 'family inet6-vpn unicast',
                        'family route-target', 'family traffic-engineering unicast'])
    configure_junos('families', changes)
    until('Junos capabilities configured', lambda: established(3) and
          'graceful_restart' in json.loads((out / 'peer-3.json').read_text())['negotiated_session'])


def configure_junos(label, changes):
    commands = ['configure private', 'set routing-options graceful-restart',
                'set policy-options policy-statement import-all then accept',
                'set policy-options policy-statement export-loopback term local from route-filter 192.0.2.3/32 exact',
                'set policy-options policy-statement export-loopback term local then accept',
                'set policy-options policy-statement export-loopback term other then reject',
                'edit protocols bgp group clients']
    commands.extend('set ' + line for line in changes)
    result = evo_cli('\n'.join(commands + ['top', 'commit and-quit']), save=label + '-commit.txt', timeout=60)
    if 'commit complete' not in result or 'error:' in result or 'syntax error' in result:
        raise RuntimeError(label + ': ' + result)


def peers(label):
    for i in range(2, 6):
        rust('neighbor', LAN + str(i), '-j', save=f'{label}-rust-{i}.json')
    srl(f'info from state network-instance default protocols bgp neighbor {SERVER} | as json',
        save=label + '-srl-peer.json')
    junos(f'show bgp neighbor {SERVER}', save=label + '-evo-peer.txt')
    frr('show bgp neighbors ' + SERVER, save=label + '-frr-peer.txt')


def objects(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from objects(child)
    elif isinstance(value, list):
        for child in value:
            yield from objects(child)


def routes(label, present=True, med=None):
    # Check the peer, not just rustbgpd's committed advertisement. A vanished
    # session or an empty/error response must never count as a withdrawal.
    def received():
        nokia = srl('info with-context from state network-instance default bgp-rib | as json',
                    save=label + '-srl-rib.json')
        evo = junos(f'show route receive-protocol bgp {SERVER} extensive', save=label + '-evo-rib.txt')
        rows = list(objects(json.loads(nokia)))
        prefixes = {r['prefix'] for r in rows if r.get('neighbor') == SERVER and 'prefix' in r}
        if med is not None:
            ids = {r['attr-id'] for r in rows if r.get('prefix') == '203.0.113.18/32' and r.get('neighbor') == SERVER}
            if not any(r.get('index') in ids and r.get('med') == med for r in rows) or f'MED: {med}' not in evo:
                return False
        if 'Stale Accepted' in evo or any(r.get('stale-route') for r in rows):
            return False
        required = ('0.0.0.0/0', '2001:db8:5:1::/64', '2001:db8:5:2::/64', '203.0.113.15/32')
        return (all(p in prefixes and p in evo for p in required) and
                (PREFIX in prefixes) == present and (PREFIX in evo) == present and
                any(r.get('prefix') == '203.0.113.17/32' and r.get('neighbor') == V6 + '1' for r in rows))

    until(label + ' vendor tables', received, 40)
    rust('rib', '-j', save=label + '-rust-rib.json')
    for i in (2, 3):
        rust('rib', 'advertised', LAN + str(i), '-j', save=f'{label}-rust-to-{i}.json')
    frr('show bgp ipv4 unicast', 'show bgp ipv6 unicast', save=label + '-frr-rib.txt')


def families(label):
    rust('rib', 'bgpls', '-j', save=label + '-bgpls.json')
    for command in ('rib vpn', 'rib labeled', 'rib rtc', 'evpn', 'flowspec'):
        for i in (2, 3):
            rust(*command.split(), 'advertised', LAN + str(i), '-j',
                 save=f'{label}-{command.split()[-1]}-to-{i}.json')
        rust(*command.split(), '-j', save=f'{label}-{command.split()[-1]}.json')
    junos('show route hidden extensive', save=label + '-evo-hidden.txt')
    junos(f'show route receive-protocol bgp {SERVER} extensive', save=label + '-evo-families.txt')
    junos('show bgp summary', save=label + '-evo-summary.txt')
    srl(f'show network-instance default protocols bgp neighbor {SERVER} received-routes evpn',
        save=label + '-srl-evpn.txt')


def labeled():
    # Junos rejects simultaneous unicast and labeled-unicast on one peer.
    mark('labeled unicast')
    result = evo_cli('''configure private
edit protocols bgp group clients
delete family inet unicast
delete family inet6 unicast
set family inet labeled-unicast
set family inet6 labeled-unicast
top
commit and-quit''', save='labeled-commit.txt', timeout=60)
    need('commit complete' in result and 'error:' not in result, result)
    until('labeled session', lambda: established(3) and 'ipv6_labeled_unicast' in
          json.loads((out / 'peer-3.json').read_text())['negotiated_session']['families'])
    until('both labels exported', lambda: json.loads(rust('rib', 'labeled', 'advertised', LAN + '3', '-j',
          save='labeled-to-3.json'))['total_count'] == 2, 30)
    families('labeled')
    peers('labeled')
    view = (out / 'labeled-evo-families.txt').read_text()
    need('Route Label: 200' in view and 'Route Label: 201' in view, 'Junos labeled routes')


def reflector():
    for family, dest in [('ipv4', '203.0.113.77/32'), ('ipv6', '2001:db8:77::/48')]:
        rust('flowspec', 'add', '-a', family + '_flowspec', '--match', 'dest=' + dest, '--action', 'drop')
    until('controller received', lambda: all('Action(s): discard' in junos(
        f'show route table {table}.0 extensive', save=table + '.txt') for table in ('inetflow', 'inet6flow')), 30)
    families('rtc')
    need(not json.loads((out / 'rtc-vpn-to-3.json').read_text())['routes'], 'VPN before RT subscription')
    # This client has no local interest yet. Subscribe without changing the
    # session so the second snapshot also checks RTC-triggered distribution.
    mark('subscribe')
    result = evo_cli('''configure private
set routing-instances blue instance-type vrf
set routing-instances blue route-distinguisher 192.0.2.3:100
set routing-instances blue vrf-target target:65000:100
set routing-instances blue routing-options rib blue.inet6.0 static route 2001:db8:999::/48 discard
set policy-options policy-statement export-loopback term interest from family route-target
set policy-options policy-statement export-loopback term interest then accept
insert policy-options policy-statement export-loopback term interest before term other
commit and-quit''', save='subscription.txt', timeout=60)
    need('commit complete' in result and 'error:' not in result, result)

    def subscribed():
        view = junos(f'show route receive-protocol bgp {SERVER} extensive', save='subscribed.txt')
        return all(token in view for token in ('VPN Label: 100', 'VPN Label: 101', 'Hostname: vendor-stimulus',
                   '65000:100:203.0.113.128/25', '65000:100:2001:db8:5:100::/64'))

    until('VPN and link state received', subscribed, 45)
    junos(f'show route advertising-protocol bgp {SERVER} table bgp.rtarget.0 extensive', save='interest.txt')
    families('subscribed')
    evpn = (out / 'subscribed-srl-evpn.txt').read_text()
    for kind in ('Ethernet Auto-Discovery', 'MAC-IP Advertisement', 'Inclusive Multicast Ethernet Tag',
                 'Ethernet Segment', 'IP Prefix'):
        need(f'1 {kind} routes' in evpn, 'SR Linux missing ' + kind)


def change():
    peers('initial')
    routes('initial', med=50)
    rust('neighbor', V6 + '2', '-j', save='srl-v6-session.json')
    rust('rib', 'advertised', V6 + '2', '-j', save='srl-v6-out.json')
    srl(f'info from state network-instance default protocols bgp neighbor {V6}1 | as json',
        save='srl-v6-peer.json')
    junos('show route 203.0.113.14/32 extensive', save='evo-gshut.txt')
    rust('bfd', '-j', save='bfd.json')
    frr('show bfd peers', save='frr-bfd.txt')
    if ROLE == 'rr':
        reflector()
    mark('route refresh')
    for i in (2, 3, 4):
        rust('neighbor', LAN + str(i), 'refresh-in', '-a', 'ipv4_unicast', save=f'refresh-{i}.txt')
    frr('clear bgp ' + SERVER + ' soft in')
    junos('clear bgp neighbor ' + SERVER + ' soft-inbound', save='evo-refresh.txt')
    routes('refresh')
    reload('deny', BASE + f'\n[[policy.definitions.to-clients.statements]]\nprefix = "{PREFIX}"\naction = "deny"\n')
    routes('withdrawn', False)
    reload('allow', BASE)
    routes('restored')
    mark('back-to-back withdraw and announce')
    rust('neighbor', LAN + '5', 'refresh-in', '-a', 'ipv4_unicast')
    routes('burst', med=51)


def restart(label, sig):
    mark(label)
    if sig == 'TERM':
        rust('prepare-restart', save='prepare.txt')
    execute('rust', 'sh', '-ec', f'pid=$(cat /tmp/daemon.pid); kill -{sig} "$pid"; '
            'while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done')
    junos(f'show route {PREFIX} extensive', save=label + '-down-evo.txt')
    srl('info with-context from state network-instance default bgp-rib | as json',
        save=label + '-down-srl.json')
    start()
    connected(label + ' rejoined')
    routes(label)
    peers(label)


def client_loss():
    # Disconnect only the Junos data port. Drop the corresponding socket in
    # the rust container to model transport loss without a NOTIFICATION.
    mark('Junos transport loss')
    execute('lan', 'ip', 'link', 'set', 'eth3', 'down')
    try:
        run('docker', 'run', '--rm', '--pull=never', '--network', 'container:' + node('rust'),
            '--cap-add=NET_ADMIN', TOOLS, 'ss', '-K', 'dst', LAN + '3', save='closed.txt')
        until('Junos disconnected', lambda: not established(3), 10)
        rust('rib', '-j', save='gr-helper.json')
        # Let the ten-second local GR cap elapse before sampling LLGR.
        time.sleep(12)
        rust('rib', '-j', save='llgr-helper.json')
        srl('info with-context from state network-instance default bgp-rib | as json',
            save='llgr-srl.json')
    finally:
        execute('lan', 'ip', 'link', 'set', 'eth3', 'up')
    for phase, flag in [('gr', 'stale'), ('llgr', 'llgr_stale')]:
        rows = json.loads((out / f'{phase}-helper.json').read_text())
        need(any(r['prefix'] == '192.0.2.3/32' and r.get(flag) for r in rows), f'Junos route not {flag}')
    connected('Junos rejoined')
    mark('BFD interruption')
    run('docker', 'pause', node('frr'))
    try:
        until('FRR down', lambda: not established(4), 12)
        rust('bfd', '-j', save='bfd-down.json')
    finally:
        run('docker', 'unpause', node('frr'))
    connected('BFD rejoined')
    routes('recovered')


def stops():
    peer = LAN + '3'
    for action in ('reset', 'disable'):
        mark(action)
        rust('neighbor', peer, action, '--reason', 'client trial ' + action)
        junos('show bgp neighbor ' + SERVER, save=action + '-evo.txt')
        if action == 'disable':
            rust('neighbor', peer, 'enable')
        connected(action + ' recovered')
    # FRR originates two IPv4 prefixes; lower the accepted limit to one.
    key = f'address = "{LAN}4"'
    reload('limit', BASE.replace(key, key + '\nmax_prefixes_ipv4_unicast = 1'))
    until('prefix stop', lambda: not established(4), 20)
    frr('show bgp neighbors ' + SERVER, save='limit-frr.txt')
    reload('unlimit', BASE)
    rust('neighbor', LAN + '4', 'enable')
    connected('limit recovered')
    before, rest = BASE.split(f'[[neighbors]]\naddress = "{peer}"')
    _, after = rest.split('[[neighbors]]', 1)
    reload('remove', before + '[[neighbors]]' + after)
    junos('show bgp neighbor ' + SERVER, save='remove-evo.txt')
    wrong = f'[[neighbors]]\naddress = "{peer}"\nremote_asn = 4200000099\n'
    wrong += 'import_policy_chain = ["allow"]\nexport_policy_chain = ["to-clients"]\n'
    reload('wrong-as', before + wrong + '[[neighbors]]' + after)
    until('bad AS observed', lambda: 'Bad Peer AS' in execute(
        'lan', 'tcpdump', '-nn', '-vv', '-r', '/tmp/bgp.pcap', 'src', SERVER,
        'and', 'dst', peer, check=False, save='wrong-as-wire.txt'), 45)
    junos('show bgp neighbor ' + SERVER, save='wrong-as-evo.txt')
    reload('correct-as', BASE)
    connected('correct AS recovered')
    # Isolate GR from BFD: a BFD Down would otherwise purge the stale paths.
    reload('disable-bfd', BASE.replace('bfd = { profile = "lab" }', ''))
    connected('FRR without BFD')
    routes('pre-kill')
    mark('kill FRR bgpd')
    execute('frr', 'sh', '-ec', 'kill -KILL "$(cat /var/run/frr/bgpd.pid)"')
    until('FRR process down', lambda: not established(4), 10, .2)
    retained = json.loads(rust('rib', '-j', save='client-down.json'))
    need(any(r['prefix'] == PREFIX and r.get('stale') for r in retained), 'FRR route not stale')
    connected('FRR rejoined')
    routes('final')
    peers('final')


def tcp_ao():
    # Separate final session: a change of authentication method requires a
    # new listener. These are public, disposable lab credentials.
    mark('TCP-AO')
    commands = (
        'configure private\n'
        'set security authentication-key-chains key-chain lab key 0 secret vendor-fixture '
        'start-time 2020-01-01.00:00 algorithm ao ao-attribute send-id 3 recv-id 8 '
        'cryptographic-algorithm hmac-sha-1-96 tcp-ao-option enabled\n'
        'set protocols bgp group clients authentication-key-chain lab\n'
        'set protocols bgp group clients authentication-algorithm ao\n'
        'commit and-quit'
    )
    result = evo_cli(commands, save='evo-ao-commit.txt', timeout=60)
    if 'commit complete' not in result or 'error:' in result:
        raise RuntimeError('Junos TCP-AO configuration rejected: ' + result)
    execute('rust', 'sh', '-ec', 'pid=$(cat /tmp/daemon.pid); kill -TERM "$pid"; '
            'while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done')
    key = f'address = "{LAN}3"'
    config(BASE.replace(key, key + '\ntcp_ao = { key = "vendor-fixture", send_id = 8, '
                        'recv_id = 3, algorithm = "hmac(sha1)" }'))
    execute('rust', 'rustbgpd', '--check', '--strict', '/tmp/lab.toml')
    start()
    until('TCP-AO established', lambda: established(3), 60)
    junos('show bgp neighbor ' + SERVER, save='evo-ao.txt')


def cleanup():
    mark('collect logs')
    try:
        execute('lan', 'sh', '-c', 'kill -INT $(cat /tmp/capture.pid)', check=False)
        for name in ('srl', 'evo', 'frr'):
            run('docker', 'logs', node(name), save=name + '.log', check=False)
        for name, file in [('rust', 'daemon.log'), ('source', 'source.log'), ('lan', 'bgp.pcap'), ('lan', 'tcpdump.log')]:
            run('docker', 'cp', f'{node(name)}:/tmp/{file}', out / file, check=False)
    finally:
        run('containerlab', 'destroy', '-t', TOPO, '--cleanup', timeout=90, save='cleanup.log')
        mark('destroyed')


def main():
    global out
    run('docker', 'info', '--format', '{{.ServerVersion}}')
    for image in (SRL, EVO, TOOLS, FRR, 'python:3.12-slim'):
        if subprocess.run(['docker', 'image', 'inspect', image], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode:
            print('SKIP: missing local image:', image)
            return
    if not Path('/dev/kvm').is_char_device():
        print('SKIP: cJunos Evolved needs KVM')
        return
    for binary in ('rustbgpd', 'rbgp'):
        if not os.access(BIN / binary, os.X_OK):
            sys.exit(f'build {binary} or set CLIENT_BIN before running')
    if (run('docker', 'ps', '-aq', '--filter', f'name=^/clab-{LAB}-') or
            LAB in run('docker', 'network', 'ls', '--format', '{{.Name}}').splitlines() or
            (ROOT / ('clab-' + LAB)).exists()):
        sys.exit(f'refusing to replace existing {LAB} resources')
    os.environ.update(CLIENT_LAB=LAB, CLIENT_MGMT=f'172.30.{NET}.0/24', CLIENT_BIN=str(BIN),
                      SRL_IMAGE=SRL, EVO_IMAGE=EVO, FRR_IMAGE=FRR, CLIENT_SRL=f'./configs/srl-{LAB}.cli',
                      CLIENT_EVO=f'./configs/evo-{LAB}.conf', CLIENT_FRR=f'./configs/frr-{LAB}.conf')
    out = Path(tempfile.mkdtemp(prefix=LAB + '-'))
    print('Evidence:', out, flush=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        launch()
        change()
        restart('planned', 'TERM')
        restart('killed', 'KILL')
        client_loss()
        stops()
        junos('show log messages | match BGP', save='evo-events.txt')
        srl('show system logging buffer messages', save='srl-events.txt')
        if ROLE == 'rr':
            labeled()
        tcp_ao()
    finally:
        cleanup()
    verify(out, LAN)
    print('PASS:', LAB)


if __name__ == '__main__':
    main()
