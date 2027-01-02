"""Exercise the operator reload matrix against the local binaries."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import importlib
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import traceback

from core import Case, Daemon, merge, grpc, pb, stubs, tomli_w
from matrix import inventory, mixes

MODULES = ('peers', 'policies', 'system_rows', 'services')


def rotate(d, case, patch):
    tcp = d.config['global']['telemetry']['grpc_tcp']
    path = Path(tcp['token_file'])
    original = path.read_text().strip()
    with grpc.insecure_channel(tcp['address']) as channel:
        def read(token):
            return stubs.GlobalServiceStub(channel).GetGlobal(
                pb.GetGlobalRequest(), metadata=(('authorization', 'Bearer ' + token),), timeout=3)
        old = original
        for new in ('matrix-replacement', original):
            path.write_text(new)
            assert read(old).asn == 65000
            d.transition(case, 'tx', patch, 'live', 'noop')
            d.transition(case, 'hup', patch, 'live', 'noop')
            assert read(new).asn == 65000
            try:
                read(old)
            except grpc.RpcError as e:
                assert e.code() == grpc.StatusCode.UNAUTHENTICATED
            else:
                raise AssertionError('old credential still accepted')
            old = new
    return ['noop', 'hup']


def invalid(d, patch):
    original = d.identity(0), d.identity(1)
    baseline = tomli_w.dumps(d.config)
    token = d.plan(baseline)['runtime_snapshot_token']
    text = tomli_w.dumps(d.model(patch))
    d.plan(text, invalid=True)
    try:
        d.rpc('ApplyConfigTransaction', candidate_toml=text, expected_runtime_snapshot_token=token)
    except grpc.RpcError as e:
        assert e.code() == grpc.StatusCode.INVALID_ARGUMENT, e
    else:
        raise AssertionError('invalid edit accepted')
    r = d.hup(text, 'reject')
    assert r.failure_bucket == 'parse.preflight' and r.failure_detail, r
    d.check()
    d.hup(baseline, 'live')
    assert original == (d.identity(0), d.identity(1))
    return ['invalid']


def exercise(module, case):
    with TemporaryDirectory() as tmp:
        d = Daemon(Path(tmp))
        if hasattr(module, 'prepare'):
            module.prepare(d.path)
        before, after = map(d.expand, (case.before, case.after))
        modes = []
        def start(patch):
            d.start(patch)
            d.check()
            if case.probe:
                case.probe(d, patch)
        try:
            if case.name == "bmp":
                from bmp import history
                for seed in (812, 1459):
                    with TemporaryDirectory() as history_dir:
                        live = Daemon(Path(history_dir))
                        try:
                            history(live, seed)
                        finally:
                            live.stop()
            start(before)
            if case.default is not None:
                explicit = merge(before, d.expand(case.default))
                for mode in ('hup', 'tx'):
                    for patch in (explicit, before):
                        d.transition(case, mode, patch, 'live')
                modes.append('default')
            if case.hup == 'invalid':
                return modes + invalid(d, after)
            if case.tx == 'noop':
                return rotate(d, case, before)
            if module is None:
                if case.hup == 'reject':
                    for mode in ('tx', 'hup'):
                        d.transition(case, mode, after, 'reject', 'rejected')
                    d.transition(case, 'hup', before, 'live')
                    return ['compound']
                for patch in (after, before):
                    d.transition(case, 'hup', patch, case.hup, 'committable')
                return ['mix']
            tx = 'reject' if case.hup == 'restart' else case.tx
            status = 'rejected' if tx == 'reject' else 'committable'
            d.transition(case, 'tx', after, tx, status)
            if tx != 'reject':
                d.transition(case, 'tx', before, tx, status)
            modes.append('refused' if tx == 'reject' else 'tx')
            if case.name in ('peer_groups.md5_password', 'peer_groups.ttl_security', 'peer_groups.ttl_security_hops'):
                d.transition(case, 'api', after, 'reject')
                modes.append('api_refused')
            elif case.api:
                for patch in (after, before):
                    d.transition(case, 'api', patch, case.hup)
                modes.append('api')
            d.transition(case, 'hup', after, case.hup, status)
            if case.hup == 'restart':
                d.stop()
                start(after)
                d.transition(case, 'hup', before, 'restart', status)
                d.stop()
                start(before)
                modes.append('restart')
            else:
                d.transition(case, 'hup', before, case.hup, status)
            modes.append('hup')
            return modes
        finally:
            d.stop()


def verify_inventory(rows):
    expected = set(inventory())
    missing = sorted(expected - rows.keys())
    extra = sorted(rows.keys() - expected)
    if missing or extra:
        parts = []
        if missing:
            parts.append('missing settings: ' + ', '.join(missing))
        if extra:
            parts.append('not in matrix: ' + ', '.join(extra))
        raise SystemExit('reload matrix inventory mismatch: ' + '; '.join(parts))
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module', choices=MODULES)
    parser.add_argument('--filter', default='')
    parser.add_argument('--seed', type=int, default=8212)
    parser.add_argument('--inventory-only', action='store_true',
                        help='check the doc inventory against the cases without starting daemons')
    args = parser.parse_args()
    if args.inventory_only and args.module:
        parser.error('--inventory-only checks all modules; omit --module')
    counts, rows = Counter(), {}
    for name in ([args.module] if args.module else MODULES):
        module = importlib.import_module(name)
        for case in module.cases():
            assert case.name not in rows, case.name
            rows[case.name] = module, case
    if args.inventory_only:
        verify_inventory(rows)
        print('MATRIX', len(rows), 'settings')
        return 0
    work = list(rows.values())
    if not args.module:
        expected = verify_inventory(rows)
        print('MATRIX', len(expected), 'settings')
        work.extend((None, c) for c in mixes({k: c for k, (_, c) in rows.items()}, args.seed))
        bad = [dict(peer=p) for p in (
            dict(route_flap_dampening=True), dict(strict_role=True), dict(disable_ipv4_unicast=True),
            dict(link_local_next_hop=True), dict(remote_asn=65000, role='peer'), dict(tcp_ao=dict(send_id=1)),
            dict(address='::ffff:127.0.0.4'), dict(bfd=dict(profile='missing')), dict(route_reflector_client=True),
            dict(peer_group='missing'), dict(hold_tiem=10))]
        bad += [dict(dynamic_neighbors=[dict(prefix='127.0.0.2/32', peer_group='edge')]),
                dict(scoped=dict(interface='lo', remote_asn=65004), peer_groups=dict(auth=dict(md5_password='fixture')),
                     dynamic_neighbors=[dict(prefix='fe80::/10', peer_group='auth')]),
                dict(policy=dict(route_flap_dampening=dict(half_life=1)))]
        work.extend((None, Case('invalid.' + next(iter(p.get('peer', p))), {}, p, 'invalid')) for p in bad)
        work.append((None, Case('compound.range+timer', {}, dict(peer=dict(hold_time=45),
                     dynamic_neighbors=[dict(prefix='192.0.2.0/24', peer_group='edge')]), 'reject')))
    selected = [(m, c) for m, c in work if re.search(args.filter, c.name)]
    print('reload cases:', *(c.name for _, c in selected), flush=True)
    # Serialize fixed-port fixtures together. Other daemons use private UDS paths
    # and ephemeral ports. Keep each lane in table order.
    def lane(items):
        tally = Counter()
        for module, case in items:
            try:
                modes = exercise(module, case)
            except Exception:
                sys.stdout.write(f'FAIL {case.name} {traceback.format_exc()}\n')
                tally['failed'] += 1
            else:
                # One write per row: the lanes share stdout and the release check reads rows.
                sys.stdout.write(f"PASS {case.name} {' '.join(modes)}\n")
                tally.update(['passed', *modes])
        return tally
    fixed, free = [], []
    for m, c in selected:
        lane_items = fixed if m and (m.__name__ != 'peers' or c.name.endswith('.bfd')) else free
        lane_items.append((m, c))
    with ThreadPoolExecutor(3) as pool:
        for tally in pool.map(lane, [fixed, free[::2], free[1::2]]):
            counts.update(tally)
    print(dict(counts))
    return int(bool(counts['failed']) or not counts['passed'])


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions must be enabled')
    raise SystemExit(main())
