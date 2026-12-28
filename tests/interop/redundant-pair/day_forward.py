"""Two services, opposite preferred exits. Use the exit-failure probe format."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'exit-failure'))
import lab as exits  # noqa: E402

# Each sender gets its own log directory and service address. The probe uses
# the same logical sender number (13) inside each independent stream.
PREFERRED = {13: 11, 14: 12}


def service(sender):
    return f'100.64.0.{sender - 12}'


def start(n):
    from neighbors import docker
    from day_rr import RR, address

    node = int(n.local.split('.')[-1])
    sending = node in PREFERRED
    n.exec('mkdir -p /run/frr; chown frr:frr /run/frr; touch /etc/frr/vtysh.conf')
    if not sending:
        n.exec(
            'ip link add svc type dummy; ip link set svc up; '
            'ip -6 addr add 2001:db8:100::1/128 dev svc nodad'
        )
    for sender in PREFERRED:
        if sending and sender != node:
            continue
        if not sending:
            n.exec(f'ip addr add {service(sender)}/32 dev svc')
        docker(
            'exec',
            '-d',
            n.name,
            'sh',
            '-ec',
            f'exec python3 -B /interop/redundant-pair/day_forward.py {node} {sender} >>/log 2>&1',
        )
    lines = [
        'router bgp 65000',
        f' bgp router-id {n.local}',
        ' no bgp default ipv4-unicast',
        ' no bgp network import-check',
        ' timers bgp 30 90',
    ]
    if node == 14:
        lines += [
            ' bgp graceful-restart',
            ' bgp graceful-restart restart-time 10',
            ' bgp graceful-restart select-defer-time 1',
        ]
    else:
        lines += [' bgp graceful-restart-disable']
    for rr in RR:
        ip = address(n, rr)
        lines += [f' neighbor {ip} remote-as 65000', f' neighbor {ip} timers connect 1']
        if node == 13:
            lines.append(f' neighbor {ip} passive')
    for af in ('ipv4 unicast', 'ipv6 unicast'):
        lines.append(f' address-family {af}')
        for rr in RR:
            lines.append(f'  neighbor {address(n, rr)} activate')
        if not sending:
            if af == 'ipv4 unicast':
                for sender, preferred in PREFERRED.items():
                    lp = 200 if node == preferred else 150
                    lines.append(f'  network {service(sender)}/32 route-map LP{lp}')
            else:
                lines.append('  network 2001:db8:100::1/128 route-map V6')
        lines.append(' exit-address-family')
    if node == 14:
        for af in ('ipv4 vpn', 'ipv6 vpn'):
            lines.append(f' address-family {af}')
            lines.extend(f'  neighbor {address(n, rr)} activate' for rr in RR)
            lines.append(' exit-address-family')
    lines.append('exit')
    if not sending:
        for lp in (150, 200):
            lines += [f'route-map LP{lp} permit 10', f' set local-preference {lp}', 'exit']
        lines += ['route-map V6 permit 10', f' set ipv6 next-hop global {n.local6}', 'exit']
    n.exec(
        'cat >/lab/bgpd.conf; /usr/lib/frr/zebra -d -f /dev/null; '
        '/usr/lib/frr/bgpd -d -f /lab/bgpd.conf --limit-fds 1024',
        '\n'.join(lines) + '\n',
    )


def ready(out):
    for sender, target in PREFERRED.items():
        path = out / str(sender) / f'{target}.ticks'
        if not path.exists() or path.stat().st_size < 30 * exits.RECEIPT.size:
            return False
        with path.open('rb') as f:
            f.seek(-30 * exits.RECEIPT.size, 2)
            if exits.RECEIPT.unpack(f.read(exits.RECEIPT.size))[0] < time.time_ns() - 400_000_000:
                return False
    return True


def offsets(out):
    return {path: path.stat().st_size for path in out.glob('*/*.ticks')}


def measure(out, start, end, cursors):
    streams = {}
    for sender in PREFERRED:

        def window(node, layout, sender=sender):
            path = out / str(sender) / f'{node}.ticks'
            with path.open('rb') as f:
                f.seek(cursors[path])
                return layout.iter_unpack(f.read())

        sent = [t for (t,) in window(exits.CLIENT, exits.STAMP) if start <= t < end - 10_000_000]
        if not sent:
            raise RuntimeError(f'no sends on {sender}')
        gaps = [b - a for a, b in zip([start, *sent], [*sent, end], strict=True)]
        if min(gaps) <= 0:
            raise RuntimeError(f'probe clock moved backwards on {sender}')
        delivered = {
            node: {t for t, at in window(node, exits.RECEIPT) if at < end} for node in (11, 12)
        }
        lost = set(sent).difference(*delivered.values())
        streams[sender] = {
            'sent': len(sent),
            'lost': len(lost),
            'max_gap_ns': max(gaps),
            'first': min(lost, default=None),
            'last': max(lost, default=None),
            'via': {node: len(times.intersection(sent)) for node, times in delivered.items()},
        }
    return {
        'streams': streams,
        'valid': all(s['max_gap_ns'] <= 100_000_000 for s in streams.values()),
        **{k: sum(s[k] for s in streams.values()) for k in ('sent', 'lost')},
    }


def maintenance(n):
    cmd = "vtysh -c 'conf t' -c 'router bgp 65000' -c "
    n.exec(cmd + "'bgp graceful-shutdown'")
    try:
        if 'bgp graceful-shutdown' not in n.exec("vtysh -c 'show running-config'"):
            raise AssertionError('graceful shutdown not active')
        time.sleep(1)
    finally:
        n.exec(cmd + "'no bgp graceful-shutdown'")


def link(n):
    n.exec(
        'tc qdisc add dev eth0 clsact; tc filter add dev eth0 egress matchall action drop; '
        'tc filter add dev eth0 ingress matchall action drop'
    )
    try:
        time.sleep(1)
    finally:
        n.exec('tc qdisc del dev eth0 clsact')


if __name__ == '__main__':
    node, sender = map(int, sys.argv[1:])
    exits.probe(
        exits.CLIENT if node == sender else node, (service(sender), 41110), f'/work/{sender}'
    )
