"""Check all rows, including stale table numbers, and the operator's view."""

import ipaddress
import json

from router_config import DEFAULTS


def kernel(n, ids):
    result = []
    for family in (4, 6):
        # A single dump includes retired tables. A missing table alone makes ip exit 2.
        for row in json.loads(n.exec(f'ip -j -{family} route show table all')):
            number = str(row.get('table', 'main'))
            if not number.isdigit() or int(number) not in ids:
                continue
            assert 'nhid' not in row, row
            hops = row.get('nexthops', [row])
            for hop in hops:
                assert 'nhid' not in hop and hop.get('weight', 1) == 1 and hop['dev'] == 'eth0', hop
            gateways = tuple(sorted(hop['gateway'] for hop in hops))
            prefix = str(ipaddress.ip_network(row['dst']))
            result.append((int(number), row['metric'], row['protocol'], prefix, gateways))
    return sorted(result)


def metrics(n):
    text = n.exec('''python3 -c 'from urllib.request import urlopen
print(urlopen("http://127.0.0.1:9179/metrics", timeout=3).read().decode())' ''')
    return {key: int(float(value)) for line in text.splitlines()
            if line.startswith(('bgp_fib_', 'bgp_netlink_subscription_overruns_total'))
            for key, value in [line.split()]}


def doctor(n, sessions, down, flaps):
    report = json.loads(n.cli('doctor || test $? = 2'))
    checks = {c['name']: c for c in report['checks']}
    for name in ['daemon.healthy', *(f'peer.{ip}.session' for ip in sessions)]:
        assert checks[name]['status'] == 'ok', checks[name]
    warnings = []
    for name, check in checks.items():
        if check['status'] == 'ok':
            continue
        if name in ('rpki.invalid_route_policy', 'aspa.invalid_route_policy'):
            assert check['status'] == 'warn', check
            continue
        if name.endswith('.flaps'):
            ip = name.removeprefix('peer.').removesuffix('.flaps')
            assert check['detail'].startswith(f'peer {ip} flapped {flaps[ip]} times '), check
        elif name not in {f'peer.{ip}.session' for ip in down}:
            raise AssertionError(check)
        warnings.append(check['detail'])
    return warnings


def operator(n, tables, expected, sessions):
    config = json.loads(n.cli('fib-table list'))
    assert config['runtime_available'] and len(config['tables']) == len(tables), config
    defaults = dict(protocol=186, allowed_neighbors=[], max_routes=None, maximum_paths_ebgp=None, maximum_paths_ibgp=None)
    actual = {t['name']: t for t in config['tables']}
    assert actual == {name: defaults | spec | {'name': name} for name, spec in tables.items()}, actual
    neighbors = json.loads(n.cli('neighbor'))
    live = {p['address'] for p in neighbors if p['state'] == 'Established'}
    assert live == sessions, (live, sessions)
    if any(ip.endswith('.12') for ip in sessions):
        for name in tables:
            for prefix in DEFAULTS:
                expected[name, prefix] = 'peer_not_allowed', ()
    rows = json.loads(n.cli('rib fib'))
    remaining = expected.copy()
    stats = metrics(n)
    states = {'installed': ('installed', 'owned'), 'next_hop_unresolved': ('unresolved', 'next_hop_unresolved')}
    for row in rows:
        name, prefix = row['table_name'], row['prefix']
        spec = tables[name]
        assert (row['table_id'], row['metric']) == (spec['table_id'], spec['metric']), row
        label, hops = remaining.pop((name, prefix))
        choices = (label,) if isinstance(label, str) else label
        assert (row['state'], row['reason']) in [states.get(x, ('rejected', x)) for x in choices], (label, row)
        assert tuple(sorted(row.get('next_hops', []))) == hops, (hops, row)
        assert (row['next_hop'] in hops if hops else not row['next_hop']), row
        if row['state'] == 'rejected':
            assert stats[f'bgp_fib_routes_rejected_total{{reason="{row["reason"]}"}}'] > 0, row
    assert not remaining, remaining
    unresolved = sum(label == 'next_hop_unresolved' for label, _ in expected.values())
    assert stats['bgp_fib_routes_unresolved'] == unresolved, stats
    assert stats['bgp_fib_consecutive_planning_failures'] == 0, stats
    assert stats['bgp_fib_owned_state_persist_failures_total'] == 0, stats
    assert not any(v for k, v in stats.items() if k.startswith('bgp_fib_kernel_failures_total')), stats
    flaps = {p['address']: p['flap_count'] for p in neighbors}
    warnings = doctor(n, live, flaps.keys() - live, flaps)
    return dict(rows=len(rows), unresolved=unresolved, installed=stats['bgp_fib_routes_installed_total'],
                withdrawn=stats['bgp_fib_routes_withdrawn_total'], warnings=warnings)
