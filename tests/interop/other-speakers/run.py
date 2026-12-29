"""Manual lab for BGP speakers not covered by older-neighbors.md."""
import argparse
import ipaddress
import struct
import time
from contextlib import ExitStack
from pathlib import Path

import lab, wire
from m105_capture_oracle import update as parsed_update
from speakers import bio, bng, exa, exa4, freetr, holo, yabgp

SPEAKERS = {
    'exa5.0.15': exa,
    'exa4.2.25': exa4,
    'holo0.9.0': holo,
    'bio0.1.10': bio,
    'freertr23': freetr,
    'yabgp1.0.0': yabgp,
    'bng1.3.0': bng,
}

HERE = Path(__file__).resolve().parent


def make_peer(stack, net, i, module, cfg, direction):
    x = lab.Node(stack, net, i, cfg['subnet'], cfg['prefix'], module.IMAGE,
                 mgmt=getattr(module, 'MGMT', False))
    x.vendor, x.version = module, module.VERSION
    x.local6, x.remote6 = x.local6, x.remote6
    x.ipv6_session = cfg.get('ipv6_session', False)
    if x.ipv6_session:
        x.ip, x.server = x.local6, x.remote6
    else:
        x.ip, x.server = x.local, x.remote
    x.asn = cfg['asn']
    x.other = cfg['other']
    x.routes = cfg.get('routes', {})
    x.families = cfg.get('families', ['ipv4_unicast', 'ipv6_unicast'])
    x.password = cfg.get('password', '')
    x.gtsm = cfg.get('gtsm', False)
    x.ours_open = direction == 'rust'
    x.role = cfg.get('role')
    return x


def decode_v6(raw, add_path=False):
    out = set()
    cur = 0
    while cur < len(raw):
        path_id = None
        if add_path:
            assert cur + 4 <= len(raw), 'truncated path ID'
            path_id = int.from_bytes(raw[cur:cur + 4], 'big')
            cur += 4
        assert cur < len(raw), 'truncated IPv6 NLRI'
        bits = raw[cur]
        cur += 1
        assert bits <= 128, 'IPv6 prefix length'
        octets = (bits + 7) // 8
        assert cur + octets <= len(raw), 'truncated IPv6 prefix'
        data = raw[cur:cur + octets] + b'\0' * (16 - octets)
        out.add((str(ipaddress.IPv6Network((data, bits), strict=False)), path_id))
        cur += octets
    return out


def wire_routes(r, b):
    found = set()
    for src, dst, _, _, body in wire.events(r.exec('cat /tap'), (2,)):
        if (src, dst) != (b.server, b.ip):
            continue
        wdraw, attrs, announced = parsed_update(body)
        found.difference_update((prefix, None) for prefix in wdraw)
        if 15 in attrs:
            value = attrs[15][1]
            afi, safi = struct.unpack('!HB', value[:3])
            if (afi, safi) == (2, 1):
                found.difference_update(decode_v6(value[3:], 'ipv6_unicast' in b.add_send))
        found.update((prefix, None) for prefix in announced)
        if 14 in attrs:
            value = attrs[14][1]
            afi, safi, nhlen = struct.unpack('!HBB', value[:4])
            if (afi, safi) == (2, 1):
                found.update(decode_v6(value[5 + nhlen:], 'ipv6_unicast' in b.add_send))
    return {prefix for prefix, _ in found} - set(b.routes)


def peer_table(b, expected):
    if hasattr(b.vendor, 'received'):
        return b.vendor.received(b, expected)
    return b.vendor.routes(b)


def check_peer_routes(r, b, expected, role, label):
    if (hasattr(b.vendor, 'FIRST_AS_RECEIVER') and role == 'rs') or (
            getattr(b.vendor, 'WIRE_ONLY_IPV6', False) and ':' in b.ip):
        lab.settle(lambda: lab.same('wire', wire_routes(r, b), expected))
        reason = 'receiver rejects first AS' if role == 'rs' else 'table tool is IPv4 only'
        print(f'step {label}: peer {b.ip} received {len(expected)} routes on the wire '
              f'({reason})', flush=True)
    else:
        lab.settle(lambda: lab.same('received', peer_table(b, expected), expected))
        print(f'step {label}: peer {b.ip} received {len(expected)} routes', flush=True)


def check_initial(r, peers, role, label='initial'):
    a = peers[0]
    expected = set(a.routes)
    lab.settle(lambda: lab.same('best', {row['prefix'] for row in lab.rib(r) if not row.get('stale')}, expected))
    print(f'step {label}: rustbgpd has', len(expected), 'routes', flush=True)
    if len(peers) > 1:
        b = peers[1]
        lab.settle(lambda: lab.same('advertised', {row['prefix'] for row in lab.advertised(r, b)}, expected))
        check_peer_routes(r, b, expected, role, label)


def reload(r, peers, role, direction, module, denied=(), graceful_restart=True):
    add_path = not getattr(module, 'NO_ADDPATH', False)
    cfg = lab.rustbgpd_config(peers, denied=denied, role=role,
                              peers_open=direction == 'peer', add_path=add_path,
                              graceful_restart=graceful_restart)
    r.write(cfg)
    r.exec(lab.CLI + 'reload --timeout 12')
    time.sleep(.3)


def run_changes(r, peers, role, direction, module, reports, no_gr=False, ipv6_session=False):
    a = peers[0]
    b = peers[1] if len(peers) > 1 else a
    expected = set(a.routes)
    plain_prefix = '2001:db8:ffff:1::/64' if ipv6_session else '203.0.113.0/24'
    plain_extra = {plain_prefix} if role == 'plain' else set()
    if len(peers) > 1:
        dropped = next(iter(sorted(expected)))
        reload(r, peers, role, direction, module, denied={dropped},
               graceful_restart=not no_gr)
        lab.settle(lambda: lab.same('filtered advertised',
                                    {row['prefix'] for row in lab.advertised(r, b)},
                                    expected - {dropped}))
        check_peer_routes(r, b, expected - {dropped}, role, 'filtered')
        reload(r, peers, role, direction, module, graceful_restart=not no_gr)
        lab.settle(lambda: lab.same('restored advertised',
                                    {row['prefix'] for row in lab.advertised(r, b)}, expected))
        check_peer_routes(r, b, expected, role, 'restored')
    else:
        reload(r, peers, role, direction, module, denied=plain_extra,
               graceful_restart=not no_gr)
        lab.settle(lambda: lab.same('filtered advertised',
                                    {row['prefix'] for row in lab.advertised(r, b)}, set()))
        check_peer_routes(r, b, set(), role, 'filtered')
        reload(r, peers, role, direction, module, graceful_restart=not no_gr)
        lab.settle(lambda: lab.same('restored advertised',
                                    {row['prefix'] for row in lab.advertised(r, b)}, plain_extra))
        check_peer_routes(r, b, plain_extra, role, 'restored')
    state_a = lab.established(r, a)
    lab.established(r, b)
    if state_a.get('peer_route_refresh'):
        before = lab.neighbor(r, a)['flap_count']
        r.cli('neighbor ' + a.ip + ' refresh-in')
        time.sleep(.5)
        assert lab.neighbor(r, a)['flap_count'] == before
        lab.settle(lambda: lab.same('refresh-in best',
                                    {row['prefix'] for row in lab.rib(r) if not row.get('stale')},
                                    expected | plain_extra))
        print('step refresh-in: no flap', flush=True)
    else:
        print('step refresh-in: peer did not offer route refresh', flush=True)
    r.cli('neighbor ' + b.ip + ' refresh-out')
    time.sleep(.5)
    if len(peers) > 1:
        check_peer_routes(r, b, expected, role, 'refresh-out')
    else:
        check_peer_routes(r, b, plain_extra, role, 'refresh-out')
    if len(peers) > 1:
        r.cli('neighbor ' + a.ip + ' disable')
        lab.settle(lambda: lab.same('session-down advertised',
                                    {row['prefix'] for row in lab.advertised(r, b)}, set()))
        check_peer_routes(r, b, set(), role, 'session-down')
        r.cli('neighbor ' + a.ip + ' enable')
        lab.settle(lambda: lab.established(r, a))
        lab.settle(lambda: lab.same('reestablished advertised',
                                    {row['prefix'] for row in lab.advertised(r, b)}, expected))
        check_peer_routes(r, b, expected, role, 'reestablished')
        print('step session-loss: disabled, enabled and reestablished', flush=True)


def run_gr(r, peers, role, direction, module, no_gr):
    a, b = peers
    expected = set(a.routes)
    state = lab.established(r, a)
    negotiated = state.get('graceful_restart')
    print('step gr: peer', a.ip, 'negotiated', bool(negotiated), 'config', not no_gr, flush=True)
    a.exec('kill -KILL $(cat /pid) 2>/dev/null || true')
    def down():
        try:
            return lab.neighbor(r, a).get('state') != 'Established'
        except Exception:
            return True
    lab.settle(lambda: down() or (_ for _ in ()).throw(AssertionError('peer still established')), 10)
    time.sleep(.7)
    rows = lab.rib(r)
    stale = {row['prefix'] for row in rows if row.get('stale')}
    adv = {row['prefix'] for row in lab.advertised(r, b)}
    print('step gr: after abrupt close rib', len(rows), 'stale', len(stale), 'advertised', len(adv), flush=True)
    if negotiated and not no_gr:
        lab.settle(lambda: lab.same('gr retained', {row['prefix'] for row in lab.rib(r)}, expected))
        lab.settle(lambda: lab.same('gr retained advertised',
                                    {row['prefix'] for row in lab.advertised(r, b)}, expected))
        assert expected <= stale, (len(expected), len(stale))
        print('step gr: routes retained stale and advertised', flush=True)
    else:
        lab.settle(lambda: lab.same('gr-off removed advertised',
                                    {row['prefix'] for row in lab.advertised(r, b)}, set()))
        print('step gr: routes removed on close', flush=True)
    module.start(a)
    lab.settle(lambda: lab.established(r, a), getattr(module, 'TIMEOUT', 24))
    lab.settle(lambda: lab.same('gr restored best',
                                {row['prefix'] for row in lab.rib(r) if not row.get('stale')}, expected))
    lab.settle(lambda: lab.same('gr restored advertised',
                                {row['prefix'] for row in lab.advertised(r, b)}, expected))
    print('step gr: reestablished and restored', flush=True)


def run_speaker(module, role, direction, seed, args):
    with ExitStack() as stack:
        net, subnet, prefix, r = lab.network(stack, 'os')
        print(module.VERSION, role, direction, subnet, prefix, flush=True)
        r.exec('mkdir -m700 /state; chmod 700 /lab')
        lab.docker('exec', '-d', r.name, 'sh', '-c', 'exec python /wire.py >/tap 2>/tap-error')
        lab.settle(lambda: r.exec('grep -q ready /tap'), 4)
        if role == 'rr':
            other_asn = 4200000001
            a_asn, b_asn = 4200000001, 4200000001
            if args.ipv6_session:
                peers_n = (3, 4)
            else:
                peers_n = (3,) if getattr(module, 'SINGLE_PEER', False) else (3, 4)
        else:
            other_asn = 64512
            a_asn, b_asn = 64513, 64514
            peers_n = (3,) if args.limit or getattr(module, 'SINGLE_PEER', False) or role == 'plain' else ((3, 4) if role == 'rs' else (3,))
        routes = {}
        if args.ipv6_session:
            families = ['ipv6_unicast']
        else:
            families = module.FAMILIES if hasattr(module, 'FAMILIES') else ['ipv4_unicast', 'ipv6_unicast']
        for j in range(12):
            if 'ipv4_unicast' in families:
                routes[f'198.18.{j}.0/24'] = j % 4 + 1
            if 'ipv6_unicast' in families:
                routes[f'2001:db8:feed:{j+1:x}::/64'] = j % 4 + 1
        cfgs = [dict(subnet=subnet, prefix=prefix, asn=a_asn, other=other_asn, routes=routes,
                     families=families, password=args.password, gtsm=args.gtsm,
                     ipv6_session=args.ipv6_session)]
        if len(peers_n) > 1:
            cfgs.append(dict(subnet=subnet, prefix=prefix, asn=b_asn, other=other_asn,
                             families=families, password=args.password, gtsm=args.gtsm,
                             ipv6_session=args.ipv6_session))
        peers = [make_peer(stack, net, n, module, c, direction) for n, c in zip(peers_n, cfgs)]
        source = None
        if getattr(module, 'EXA_SOURCE', False) and routes:
            source = lab.Node(stack, net, 5, subnet, prefix, exa.IMAGE)
            source.vendor, source.version = exa, exa.VERSION
            source.ip, source.local6 = source.local, source.local6
            source.server, source.remote6 = peers[0].local, source.remote6
            source.asn, source.other = 64999, a_asn
            source.routes = dict(routes)
            source.families = families
            source.password, source.gtsm, source.ours_open = '', False, True
            peers[0].source_ip = source.ip
            peers[0].source_asn = source.asn
        try:
            if source is not None:
                exa.start(source)
            for x in peers:
                module.start(x)
            r.write(lab.rustbgpd_config(peers, denied=(), limit=args.limit, role=role,
                                        peers_open=direction == 'peer',
                                        add_path=not getattr(module, 'NO_ADDPATH', False),
                                        graceful_restart=not args.no_gr))
            r.start_rustbgpd()
            if args.limit:
                if hasattr(module, 'after_established'):
                    lab.settle(lambda: lab.established(r, peers[0]), getattr(module, 'TIMEOUT', 24))
                    module.after_established(r, peers)
                def limit_notification():
                    for src, dst, _, _, body in wire.events(r.exec('cat /tap'), (3,)):
                        if src == peers[0].server and dst == peers[0].ip and body[:2] == b'\x06\x01':
                            return body
                    raise AssertionError('no Cease 6/1 notification')
                body = lab.settle(limit_notification, 20)
                print('step prefix-limit: NOTIFICATION', body.hex(), flush=True)
                def down():
                    try:
                        return lab.neighbor(r, peers[0]).get('state') != 'Established'
                    except Exception:
                        return True
                lab.settle(lambda: down() or (_ for _ in ()).throw(AssertionError('still established')), 10)
                print('step prefix-limit: session down', flush=True)
                return
            reports = []
            for x in peers:
                state = lab.settle(lambda x=x: lab.established(r, x), getattr(module, 'TIMEOUT', 24))
                report, x.add_send = wire.verify(r.exec('cat /tap'), x, state)
                reports.append(report)
                print('peer', x.ip, 'families', report['families'], 'add_send', report['add_send'], flush=True)
            if hasattr(module, 'after_established'):
                module.after_established(r, peers)
            check_initial(r, peers, role)
            if args.dump_rib:
                prefix = sorted(peers[0].routes)[0]
                print('RIB_ROW', r.cli('rib --prefix ' + prefix), flush=True)
            if role == 'plain':
                prefix = '2001:db8:ffff:1::/64' if args.ipv6_session else '203.0.113.0/24'
                hop = r.local6 if args.ipv6_session else r.local
                r.cli('rib add ' + prefix + ' --next-hop %s --as-path 64496 --med 7 --communities 64500:1' % hop)
                if hasattr(peers[0].vendor, 'received'):
                    lab.settle(lambda: lab.same('received', peers[0].vendor.received(peers[0], {prefix}), {prefix}))
                else:
                    lab.settle(lambda: lab.same('received', peers[0].vendor.routes(peers[0]), {prefix}))
                print('step plain injected route received', flush=True)
            if args.gr:
                if len(peers) > 1:
                    run_gr(r, peers, role, direction, module, args.no_gr)
                else:
                    print('step gr: requires two peers', flush=True)
            if args.changes:
                run_changes(r, peers, role, direction, module, reports,
                            no_gr=args.no_gr, ipv6_session=args.ipv6_session)
        finally:
            lab.dump_logs([r, *peers, *( [source] if source else [])])
            for src, dst, _, _, body in wire.events(r.exec('cat /tap'), (3,)):
                print('NOTIFICATION', src, dst, body.hex())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('speaker', choices=sorted(SPEAKERS))
    parser.add_argument('--role', choices=['rs', 'rr', 'plain'], default='rs')
    parser.add_argument('--direction', choices=['peer', 'rust'], default='rust')
    parser.add_argument('--seed', type=int, default=4711)
    parser.add_argument('--changes', action='store_true', help='run policy, refresh and session-loss checks')
    parser.add_argument('--password', default='', help='enable TCP MD5 with this key')
    parser.add_argument('--gtsm', action='store_true', help='enable GTSM on both sides')
    parser.add_argument('--no-gr', action='store_true', help='do not offer graceful restart to peers')
    parser.add_argument('--limit', type=int, default=0, help='set inbound IPv4 unicast prefix limit and expect Cease 6/1')
    parser.add_argument('--gr', action='store_true', help='kill and restart the first peer to check graceful restart retention')
    parser.add_argument('--dump-rib', action='store_true', help='print one received best-route row')
    parser.add_argument('--ipv6-session', action='store_true', help='use IPv6 transport and IPv6 unicast only')
    args = parser.parse_args()
    run_speaker(SPEAKERS[args.speaker], args.role, args.direction, args.seed, args)
