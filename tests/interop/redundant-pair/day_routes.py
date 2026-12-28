"""Bulk route origins and the temporary route-reflector client."""

import json
import time

from day_rr import RR, address
from neighbors import wait_for

JOIN_PREFIX = '10.219.19.0/24'
VRF_SIZE = 4


def vpn4(i, host=0):
    return f'10.64.{i // 128}.{2 * (i % 128) + host}/31'


def vpn6(i, host=''):
    return f'2001:db8:217:{i + 1:x}::{host}/64'


def frr(n):
    lines = [
        'router bgp 65000',
        f' bgp router-id {n.local}',
        ' no bgp default ipv4-unicast',
        ' no bgp network import-check',
        ' timers bgp 5 30',
    ]
    for rr in RR:
        lines.append(f' neighbor {address(n, rr)} remote-as 65000')
    return lines, [f'  neighbor {address(n, rr)} activate' for rr in RR]


def pe(n, out, size):
    # Only the small changing site needs interfaces. Keep the remaining
    # customers in the VPN tables, without 20,000 kernel addresses.
    n.exec(
        'mkdir -p /run/frr; touch /etc/frr/vtysh.conf; '
        'ip link add vrf101 type vrf table 101; ip link set vrf101 up; '
        'ip link add dum101 type dummy; ip link set dum101 master vrf101; ip link set dum101 up'
    )
    for i in range(VRF_SIZE):
        n.exec(f'ip addr add {vpn4(i, 1)} dev dum101; ip addr add {vpn6(i, "1")} dev dum101 nodad')
    # Define RTB before the network statements: FRR resolves it on startup.
    lines = [
        'log stdout informational',
        'route-map RTB permit 10',
        ' set extcommunity rt 65000:102',
        'exit',
        'route-map NH6 permit 10',
        f' set ipv6 next-hop global {n.local6}',
        ' set ipv6 next-hop prefer-global',
        'exit',
    ]
    router, activate = frr(n)
    lines.extend(router)
    for family in ('ipv4 unicast', 'ipv6 unicast'):
        lines += [f' address-family {family}', *activate, ' exit-address-family']
    for af, prefix, label in (('ipv4', vpn4, 10000), ('ipv6', vpn6, 30000)):
        lines += [f' address-family {af} vpn', *activate]
        if af == 'ipv6':
            lines.extend(f'  neighbor {address(n, rr)} route-map NH6 out' for rr in RR)
        lines.extend(
            f'  network {prefix(i)} rd 65000:102 label {label + i} route-map RTB'
            for i in range(VRF_SIZE, size)
        )
        lines.append(' exit-address-family')
    lines += ['exit', 'router bgp 65000 vrf vrf101', f' bgp router-id {n.local}']
    for af in ('ipv4', 'ipv6'):
        lines += [
            f' address-family {af} unicast',
            '  label vpn export auto',
            '  rd vpn export 65000:101',
            '  rt vpn both 65000:101',
            '  export vpn',
            '  redistribute connected',
            ' exit-address-family',
        ]
    (out / 'pe.conf').write_text('\n'.join([*lines, 'exit', '']))
    n.exec('/usr/lib/frr/zebra -d -f /dev/null')
    n.launch('exec /usr/lib/frr/bgpd -S -n -x -f /work/pe.conf')


def set_rt(n, target):
    commands = ['configure terminal', 'router bgp 65000 vrf vrf101']
    for af in ('ipv4', 'ipv6'):
        commands += [
            f'address-family {af} unicast',
            f'rt vpn import 65000:{target}',
            f'rt vpn export 65000:{target}',
            'exit-address-family',
        ]
    n.exec('vtysh -d bgpd ' + ' '.join(f"-c '{cmd}'" for cmd in commands))


def visible(n, target):
    for af, prefix in (('ipv4', vpn4(0)), ('ipv6', vpn6(0))):
        text = n.exec(f"vtysh -d bgpd -c 'show bgp {af} vpn rd 65000:101 {prefix}'")
        if not any(
            line.strip() == f'Extended Community: RT:65000:{target}' for line in text.splitlines()
        ):
            return False
    return True


def rt(n):
    set_rt(n, 103)
    try:
        wait_for(lambda: visible(n, 103), label='RT 65000:103')
    finally:
        set_rt(n, 101)
    wait_for(lambda: visible(n, 101), label='RT 65000:101 restored')


def bird(n, out, size):
    lines = [
        'log stderr all;',
        f'router id {n.local};',
        'protocol device {}',
        'protocol static own4 { ipv4;',
    ]
    lines.extend(f' route 10.216.{i >> 8}.{i & 255}/32 blackhole;' for i in range(1, size + 1))
    lines += ['}', 'protocol static own6 { ipv6;']
    lines.extend(f' route 2001:db8:216::{i:x}/128 blackhole;' for i in range(1, size + 1))
    lines.append('}')
    for index, rr in enumerate(RR, 1):
        lines += [
            f'protocol bgp rr{index} {{',
            f' local {n.local} as 65000;',
            f' neighbor {address(n, rr)} as 65000;',
            ' direct; hold time 30; keepalive time 5;',
            ' connect retry time 1; connect delay time 0; error wait time 0, 0;',
            ' enable route refresh on; enable extended messages on;',
        ]
        for af in ('ipv4', 'ipv6'):
            lines.append(
                f' {af} {{ gateway direct; add paths rx; import all; export where source = RTS_STATIC; }};'
            )
        lines.append('}')
    (out / 'bird.conf').write_text('\n'.join(lines) + '\n')
    n.launch('exec bird -d -c /work/bird.conf -s /lab/bird.ctl -P /lab/bird.pid')


def pause(n):
    pid = int(n.exec('cat /pid'))
    n.exec(f'kill -STOP {pid}')
    try:
        time.sleep(20)
    finally:
        n.exec(f'kill -CONT {pid}')


def guest(n):
    lines, activate = frr(n)
    lines += [
        ' address-family ipv4 unicast',
        *activate,
        f'  network {JOIN_PREFIX}',
        ' exit-address-family',
        'exit',
        '',
    ]
    n.exec('mkdir -p /run/frr; touch /etc/frr/vtysh.conf; cat >/lab/guest.conf', '\n'.join(lines))


def join(n):
    def sent(rr):
        cmd = f'show bgp ipv4 unicast neighbors {address(n, rr)} advertised-routes json'
        return JOIN_PREFIX in json.loads(n.exec(f"vtysh -c '{cmd}'"))['advertisedRoutes']

    n.launch('exec /usr/lib/frr/bgpd -S -Z -n -x -f /lab/guest.conf')
    try:
        wait_for(lambda: all(sent(rr) for rr in RR), seconds=30, label='guest path to both RRs')
    finally:
        n.stop()
