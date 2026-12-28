"""GoBGP EVPN/VPNv4/VPNv6/RTC clients on .17/.18 for the reflector day lab.

Active iBGP to both RRs (.2/.3), VPNv4/VPNv6/RTC/EVPN, VRF RT 65000:101, no
GR/Add-Path/unicast. .17 originates Type 2 host 02:00:00:00:17:01 / 192.0.2.17,
VNI 101, RT 65000:101, RD 65000:17; .18 uses RD 65000:18 and nexthop .18.
"""

import json
import shlex
from day_rr import RR, address
from neighbors import wait_for

ASN, VRF, RT = 65000, 'cust101', '65000:101'
MAC, IP, VNI = '02:00:00:00:17:01', '192.0.2.17', 101
CONFIG = '/lab/day_evpn.toml'
FAMILIES = ('vpnv4', 'vpnv6', 'rtc', 'evpn')
AFI_SAFIS = ('l3vpn-ipv4-unicast', 'l3vpn-ipv6-unicast', 'rtc', 'l2vpn-evpn')
VOLATILE = {'age', 'uptime', 'received_at', 'RemoteID', 'LocalID', 'ID'}


def _id(n):
    return int(n.local.split('.')[-1])


def _rrs(n):
    return (address(n, rr) for rr in RR)


def _rd(nid):
    return f'65000:{nid}'


def _config(n):
    s = (
        f'[global.config]\nas = {ASN}\nrouter-id = "{n.local}"\nport = 179\n'
        f'local-address-list = ["{n.local}", "{n.local6}"]\n'
    )
    for rr in _rrs(n):
        s += (
            f'\n[[neighbors]]\n[neighbors.config]\nneighbor-address = "{rr}"\n'
            f'peer-as = {ASN}\ndescription = "rr{rr.rsplit(".", 1)[-1]}"\n'
            f'[neighbors.transport.config]\nlocal-address = "{n.local}"\n'
            '[neighbors.timers.config]\nconnect-retry = 1\nhold-time = 30\n'
            'keepalive-interval = 10\n[neighbors.apply-policy.config]\n'
            'default-import-policy = "accept-route"\n'
            'default-export-policy = "accept-route"\n'
        )
        for af in AFI_SAFIS:
            s += f'[[neighbors.afi-safis]]\n[neighbors.afi-safis.config]\nafi-safi-name = "{af}"\n'
    return s + (
        f'\n[[vrfs]]\n[vrfs.config]\nname = "{VRF}"\nid = 1\nrd = "{RT}"\nboth-rt-list = ["{RT}"]\n'
    )


def _launch(n):
    n.launch(f'exec gobgpd -f {shlex.quote(CONFIG)} --api-hosts=127.0.0.1:50051 --pprof-disable')


def _wait_daemon(n):
    wait_for(lambda: n.exec('gobgp neighbor -j'), label=f'{n.name} GoBGP API')


def _gobgp(n, args):
    out = n.exec('gobgp ' + ' '.join(shlex.quote(str(a)) for a in args))
    return json.loads(out) if out.strip() else {}


def _host_cli(n, op):
    return [
        'global',
        'rib',
        op,
        '-a',
        'evpn',
        'macadv',
        MAC,
        IP,
        'etag',
        '0',
        'label',
        str(VNI),
        'rd',
        _rd(_id(n)),
        'rt',
        RT,
        'encap',
        'vxlan',
        'nexthop',
        n.local,
    ]


def _host_paths(doc):
    rows = []
    for paths in doc.values():
        for p in paths or []:
            nlri = p.get('nlri') or {}
            v = nlri.get('value') or {}
            if nlri.get('type') != 2 or str(v.get('mac', '')).lower() != MAC or v.get('ip') != IP:
                continue
            nh = next((a.get('nexthop') for a in p.get('attrs') or [] if a.get('type') == 14), None)
            rd = v.get('rd') or {}
            rows.append(
                {
                    'rd': f'{rd.get("admin")}:{rd.get("assigned")}',
                    'nexthop': nh,
                    'labels': v.get('labels'),
                    'local': p.get('peer-address') in (None, '', '0.0.0.0'),
                }
            )
    return rows


def _local_host(n):
    rows = _host_paths(_gobgp(n, ['global', 'rib', '-a', 'evpn', '-j']))
    return [
        r
        for r in rows
        if r['local']
        and r['rd'] == _rd(_id(n))
        and r['nexthop'] == n.local
        and r['labels'] == [VNI]
    ]


def _received_host(n, rr, rd, nh):
    doc = _gobgp(n, ['neighbor', rr, 'adj-in', '-a', 'evpn', '-j'])
    return [r for r in _host_paths(doc) if r['rd'] == rd and r['nexthop'] == nh]


def start(n):
    n.exec(f'umask 077; cat > {shlex.quote(CONFIG)}', _config(n))
    _launch(n)
    _wait_daemon(n)
    if _id(n) == 17:
        _gobgp(n, _host_cli(n, 'add'))
        wait_for(lambda: _local_host(n), 10, label='initial EVPN host on .17')
        # The bulk PE must also receive VPN routes during a policy reload.
        for af, prefix, hop in (
            ('vpnv4', '192.0.2.0/24', n.local),
            ('vpnv6', '2001:db8:17::/48', n.local6),
        ):
            n.exec(
                f'gobgp global rib add -a {af} {prefix} label 117 rd 65000:17 rt {RT} nexthop {hop}'
            )


def _confirmed(nodes, old, new, timeout):
    oldn, newn, old_rd, new_rd = nodes[old], nodes[new], _rd(old), _rd(new)
    wait_for(
        lambda: _local_host(newn) and not _local_host(oldn),
        timeout,
        label=f'host local origin .{old}->.{new}',
    )

    def reflected():
        return all(_received_host(oldn, rr, new_rd, newn.local) for rr in _rrs(oldn)) and not any(
            _received_host(newn, rr, old_rd, oldn.local) for rr in _rrs(newn)
        )

    wait_for(reflected, timeout, label=f'host .{old}->.{new} reflected by both RRs')


def move(nodes, timeout=60):
    for old, new in ((17, 18), (18, 17)):
        _gobgp(nodes[old], _host_cli(nodes[old], 'del'))
        # With the old path still present, GoBGP adds a MAC Mobility
        # community. Wait for withdrawal so even the input attributes match.
        wait_for(
            lambda new=new: (
                not _host_paths(_gobgp(nodes[new], ['global', 'rib', '-a', 'evpn', '-j']))
            ),
            timeout,
            label=f'old host withdrawn at .{new}',
        )
        _gobgp(nodes[new], _host_cli(nodes[new], 'add'))
        _confirmed(nodes, old, new, timeout)


def restart(n):
    n.stop()
    _launch(n)
    _wait_daemon(n)
    wait_for(lambda: not _local_host(n), 5, label='no local host after .18 restart')


def _norm(v):
    if isinstance(v, dict):
        return {k: _norm(x) for k, x in v.items() if k not in VOLATILE}
    if isinstance(v, list):
        return [_norm(x) for x in v]
    return v


def snapshot(n):
    rows = []
    for rr in _rrs(n):
        for af in FAMILIES:
            doc = _gobgp(n, ['neighbor', rr, 'adj-in', '-a', af, '-j'])
            for key, paths in (doc or {}).items():
                for path in paths or []:
                    row = dict(path)
                    row.update({'rr': rr, 'af': af, 'key': key})
                    rows.append(json.dumps(_norm(row), sort_keys=True, separators=(',', ':')))
    return sorted(rows)
