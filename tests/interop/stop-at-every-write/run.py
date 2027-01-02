"""Drive daemon file boundaries, then boot the uninstrumented binary."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import traceback

import grpc
import grpc_tools
from grpc_tools import protoc

from power import replay, restore

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def reports(d):
    # Startup inventory runs asynchronously. Wait for its new row or dedup.
    history = d.state / 'config-history'
    raw = d.path.read_bytes()
    def recorded():
        paths = list(history.glob('v*.json'))
        if not paths or any(history.glob('.*.tmp')):
            return False
        try:
            latest = max((json.loads(p.read_bytes()) for p in paths), key=lambda x: x['sequence'])
        except FileNotFoundError:  # Boot recording evicted a row during the scan.
            return False
        if raw.startswith(b'#'):
            return latest.get('normalized_toml', '').encode() == raw
        if d.name == 'reload':
            return '127.0.0.12' in latest['normalized_toml']
        if hasattr(d, 'prior'):
            return latest['normalized_toml'].encode() == d.prior
        if (d.root / 'customers.list').exists():
            datasets = latest['manifest']['datasets']
            return datasets and datasets[0]['sha256'] == hashlib.sha256((d.root / 'customers.list').read_bytes()).hexdigest()
        return not d.boot or len(paths) == 3
    d.until(recorded)
    bundle = d.root.parent / 'report.tar.gz'
    doctor = d.cli('doctor', '--output', bundle)
    bundle.unlink()
    checks = {c['name']: c['status'] for c in doctor['checks']}
    assert checks['daemon.healthy'] == checks['state_dir.writable'] == 'ok', checks
    assert doctor['ok'] == ('fail' not in checks.values()), checks
    secs, ns = divmod(d.path.stat().st_mtime_ns, 10**9)
    assert (d.state / 'config-last-persist').read_text() == f'{secs}.{ns:09d}\n'
    assert checks[f'daemon.config_freshness.{d.process.pid}'] == 'ok', checks
    d.history = d.cli('config', 'history')
    rows = d.history['entries']
    files = sorted((json.loads(p.read_bytes()) for p in history.glob('v*.json')),
                   key=lambda x: -x['sequence'])
    assert 0 < len(rows) == len(files) <= 20, (len(rows), len(files))
    for i, (row, disk) in enumerate(zip(rows, files)):
        payload = 'normalized_toml' in disk
        assert row['index'] == i and row['rollback_eligible'] == (i > 0 and payload), row
        assert row['source_sha256'] == disk['source_sha256'] and row['sha256'] == disk['sha256'], row
        if payload:
            assert row['sha256'] == hashlib.sha256(disk['normalized_toml'].encode()).hexdigest(), row
        else:
            assert row['provenance_status'] == 'metadata_only', row


def recover(d, case):
    try:
        d.start(clean=True)
        reports(d)
        case.check(d)
    finally:
        d.close()


def config_bytes(d):
    # A boot revert can stop between saving the candidate and replacing it.
    if d.name == 'revert' and not d.path.exists():
        assert d.locator.exists()
        saved = list(d.root.glob('config.toml.unconfirmed-*'))
        assert len(saved) == 1, 'neither the candidate nor its backup survived'
        return saved[0].read_bytes().replace(bytes(d.root), b'<image>')
    return d.path.read_bytes().replace(bytes(d.root), b'<image>')


def operation(d, case):
    try:
        case.setup(d)
        d.armed = True
        try:
            case.act(d)
            d.ok = True
            d.ack = len(d.events)
        except (grpc.RpcError, subprocess.CalledProcessError, ChildProcessError, ConnectionError) as error:
            if not d.hit:
                raise
            if d.mode == 'error' and d.events[d.n-1] == ('sync', Path('state/stream-plan-v1')):
                assert isinstance(error, grpc.RpcError) and error.code() == grpc.StatusCode.INTERNAL
                assert 'stream-plan-v1' in error.details() and 'No space left' in error.details()
            d.ok = False
            if d.mode == 'error' and 'runtime config settlement fail-stop armed' in d.logs():
                d.ok = None  # No terminal acknowledgement; boot decides.
                print('fence', d.name, d.n, flush=True)
        if d.name in ('confirm', 'abort', 'expiry') and not d.hit:
            d.until(lambda: d.cleaned or d.hit)
        d.armed = False
        if d.mode in ('before', 'after'):
            assert d.hit and d.process.wait(3) == -signal.SIGKILL, d.events
            if d.ok is False:
                d.ok = None
        elif d.stopping:
            assert d.process.wait(5) == 0, d.logs()[-800:]
        elif d.boot and d.ok is False:
            assert d.process.wait(3) > 0 and 'error' in d.logs().lower(), d.logs()[-800:]
            if d.name == 'revert':
                assert 'v3 commit-confirm boot authority is invalid or unavailable' in d.logs(), d.logs()[-800:]
        elif d.ok is None:
            assert d.process.wait(8) == 70, d.logs()[-800:]
        else:
            if hasattr(case, 'live'):
                case.live(d)
            assert d.process.poll() is None, d.logs()[-800:]
        assert d.events and (not d.n or d.hit), (d.n, d.events)
    finally:
        d.close()
    if d.name == 'start' and d.mode == 'trace':
        # Preserve a known-good chain. A bad locator must not consume it.
        good = d.locator.read_bytes()
        candidate = d.path.read_bytes()
        d.locator.write_bytes(b'{')
        try:
            d.start(clean=True)
        except ChildProcessError:
            assert d.process.returncode > 0 and 'v3 commit-confirm boot authority is invalid' in d.logs(), d.logs()
            assert d.locator.read_bytes() == b'{' and d.path.read_bytes() == candidate
        else:
            raise AssertionError('booted with unreadable authority')
        finally:
            d.close()
        d.locator.write_bytes(good)
    d.disk = config_bytes(d)
    recover(d, case)


def signature(events):
    # Ignore only run-specific names: retain history sequence and stage/final.
    for op, path in events:
        name = re.sub(r'(?<=-)\d{10}-[a-f0-9]{64}|[a-f0-9]{64}|(?<=\.tmp\.)\d+', '*', str(path))
        name = re.sub(r'rib\.(?!20240101)\d{8}\.\d{6}\.\d{9}', 'rib.*', name)
        name = re.sub(r'\.unconfirmed-[a-f0-9]{16}', '.unconfirmed-*', name)
        yield op, re.sub(r'\.candidate-[0-9a-f]{32}', '.candidate-*', name)


def campaign(args, case, name, Lab):
    with TemporaryDirectory() as tmp:
        d = Lab(Path(tmp), args, name, 'trace', 0)
        operation(d, case)
        print(name, 'trace', len(d.events), *[f'{i}:{op}:{p}' for i, (op, p) in enumerate(d.events, 1)], flush=True)
        assert len(d.changes) == len(d.events)
        reference = list(signature(d.events))
        before = d.initial[d.path].data.replace(bytes(d.root), b'<image>')
        if args.mode == 'trace':
            return 0
        if args.point:
            points = [args.point]
        elif args.all:
            points = range(1, len(d.events)+1)
        elif name == 'revert':
            points = [i for i, event in enumerate(d.events, 1) if event == ('delete', Path('config.toml'))]
            assert points
        elif name == 'stream':
            points = [i for i, (op, path) in enumerate(d.events, 1)
                      if op in ('sync', 'write') and 'stream-plan-v1' in path.parts]
            assert points
        elif name in ('mixed_new_neighbor', 'mixed_existing_neighbor'):
            points = [i for i, event in enumerate(d.events, 1) if event == ('rename', Path('config.toml'))]
            assert len(points) == 1, points
        else:
            # Include a read and a publication edge, not just the first open.
            points = sorted({next((i for i, (op, _) in enumerate(d.events, 1) if op == kind), len(d.events))
                             for kind in ('read', 'rename')})
        failures = trials = 0
        for n in points:
            assert 1 <= n <= len(d.events), n
            for mode in ([args.mode] if args.mode else ['before', 'after', 'error', 'power']):
                for sample in range(args.samples if mode == 'power' else 1):
                    trials += 1
                    try:
                        if mode == 'power':
                            d.mode, d.ok = mode, True if n >= d.ack else None
                            restore(d.root, replay(d.initial, d.changes[:n], n * 1009 + sample))
                            assert config_bytes(d) in (before, d.disk)
                            recover(d, case)
                        else:
                            with TemporaryDirectory() as other:
                                attempt = Lab(Path(other), args, name, mode, n)
                                operation(attempt, case)
                                assert list(signature(attempt.events[:n])) == reference[:n], attempt.events
                                assert attempt.disk in (before, d.disk), attempt.disk
                    except Exception:
                        failures += 1
                        print('FAIL', name, n, d.events[n-1], mode, sample, flush=True)
                        traceback.print_exc()
        print(name, 'points', len(points), 'trials', trials, 'failures', failures, flush=True)
        return failures


def main(out):
    if not __debug__:
        raise RuntimeError('assertions required')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*')
    parser.add_argument('--bin', type=Path, default=ROOT / 'target/write-recovery/ci')
    parser.add_argument('--library', type=Path)
    parser.add_argument('--mode', choices=['trace', 'before', 'after', 'error', 'power'])
    parser.add_argument('--all', action='store_true')
    parser.add_argument('--point', type=int)
    parser.add_argument('--samples', type=int, default=2)
    args = parser.parse_args()
    args.bin = args.bin.resolve()
    assert args.samples > 0
    if args.library:
        args.library = args.library.resolve()  # the loader does not search the current directory
    else:
        args.library = out / 'io.so'
        subprocess.run(['cc', '-Wall', '-Werror', '-shared', '-fPIC', '-pthread', HERE / 'io.c',
                        '-o', args.library], check=True)
    assert not protoc.main(['protoc', f'-I{ROOT}/proto', f'-I{Path(grpc_tools.__file__).parent}/_proto',
                            f'--python_out={out}', f'--grpc_python_out={out}', 'rustbgpd.proto'])
    sys.path.insert(0, str(out))
    from control import Lab
    import credentials, leases, stops, stores, transactions
    cases = {n: c for c in (transactions, stops, stores, leases, credentials) for n in c.CASES}
    print('recovery cases:', *cases, flush=True)
    failures = 0
    for name in args.cases or cases:
        try:
            failures += campaign(args, cases[name], name, Lab)
        except Exception:
            failures += 1
            print('FAIL', name, 'control', flush=True)
            traceback.print_exc()
    return int(bool(failures))


if __name__ == '__main__':
    with TemporaryDirectory() as build:
        sys.exit(main(Path(build)))
