"""Drive isolated restart histories. Run from the repository root with -B."""
import argparse
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from time import monotonic

from oracle import API, VENDORS, cidr, wanted

HERE = Path(__file__).resolve().parent
PYTHON = 'python@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d'


def sample(stop, query, samples):
    while not stop.is_set():
        start = monotonic()
        routes = query()
        samples.append((start, monotonic(), routes))
        stop.wait(.05)


def observations(samples, row, previous):
    expected = wanted(row['epoch'], row['filtered'])
    stable = previous & expected
    result = {}
    for key, values in samples.items():
        peer = row['peers'][str(key)]
        gate = peer.get('eor', peer['right'])
        missing, late = set(), set()
        right = first_gap = last_gap = last_stale = None
        for start, end, routes in values:
            if start >= gate and (old := routes - expected):
                late.update(old)
                last_stale = end
            if absent := stable - routes:
                missing.update(absent)
                if first_gap is None:
                    first_gap = end
                last_gap = end
            if start >= peer['session'] and routes == expected and right is None:
                right = end
        result[key] = dict(samples=len(values), right=right, missing=sorted(missing),
                           first_gap=first_gap, last_gap=last_gap, last_stale=last_stale,
                           stale_after_eor=sorted(late))
    return result


def watch(process, peers, out, pool):
    previous = set()
    stop = Event()
    samples = {key: [] for key in VENDORS}
    workers = []
    tables = None
    try:
        for line in process.stdout:
            event, row = json.loads(line).popitem()
            if event == 'begin':
                stop.clear()
                samples = {key: [] for key in VENDORS}
                workers = [pool.submit(sample, stop, query, samples[k]) for k, query in peers.items()]
            elif event == 'check':
                (out / 'last.json').write_text(line)
                stop.set()
                for worker in workers:
                    worker.result()
                expected = wanted(row['epoch'], row['filtered'])
                pending = set(peers)
                deadline = monotonic() + 12
                while pending:
                    queries = {k: (monotonic(), pool.submit(peers[k])) for k in pending}
                    for key, (start, future) in queries.items():
                        routes = future.result()
                        now = monotonic()
                        samples[key].append((start, now, routes))
                        if routes == expected:
                            pending.remove(key)
                        elif now >= deadline:
                            raise AssertionError((key, sorted(expected - routes)[:5],
                                                  sorted(routes - expected)[:5], cidr(API) in routes))
                if row['kind'] != 'initial':
                    tables = observations(samples, row, previous)
                previous = expected
            elif event == 'done':
                if not tables:
                    raise ValueError('missing table observations')
                row['tables'] = tables
                tables = None
                with (out / 'rows.jsonl').open('a') as stream:
                    print(json.dumps(row, separators=(',', ':')), file=stream)
                print(row['role'], row['epoch'], row['kind'], round(monotonic()-row['stop'], 3), flush=True)
            else:
                raise ValueError(event)
            print('ok', file=process.stdin, flush=True)
    finally:
        stop.set()


def run(args, role, turn):
    # Only the host loads the older-neighbor adapters. They have their own
    # wire module, distinct from the one used by the small peers.
    from vendors import fleet
    out = args.out.resolve() / f'{role}-{turn:02d}'
    out.mkdir(parents=True)
    with fleet(role, out) as (net, base, peers), ThreadPoolExecutor(max_workers=5) as pool:
        name = net + '-router'
        mounts = ['-v', f'{HERE.parent}:/interop:ro', '-v', f'{out}:/results']
        for binary in ('rustbgpd', 'rbgp'):
            path = (args.bin.resolve() / binary).resolve(strict=True)
            mounts += ['-v', f'{path}:/usr/local/bin/{binary}:ro']
        seed = args.seed + 2 * turn + (role == 'rr')
        cmd = ['docker', 'run', '--init', '--name', name, '--network', net, '--ip', base + '2',
               '--memory=4g', '--pids-limit=256', '-e', 'TOKIO_WORKER_THREADS=4', *mounts,
               '-i', PYTHON, 'python', '-B', '/interop/restarts-under-load/driver.py', role,
               base, str(turn), str(seed)]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
            try:
                watch(process, peers, out, pool)
                if process.wait():
                    raise RuntimeError(f'router exited {process.returncode}')
            finally:
                subprocess.run(['docker', 'rm', '-f', name], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path)
    parser.add_argument('--bin', type=Path, default=Path('target/ci'))
    parser.add_argument('--rounds', type=int, default=14)
    parser.add_argument('--first', type=int, default=0)
    parser.add_argument('--jobs', type=int, choices=range(1, 5), default=1)
    parser.add_argument('--role', choices=('rs', 'rr'))
    parser.add_argument('--seed', type=int, default=472400)
    args = parser.parse_args()
    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        tasks = [executor.submit(run, args, role, turn)
                 for turn in range(args.first, args.first + args.rounds)
                 for role in ([args.role] if args.role else ['rs', 'rr'])]
        try:
            for task in tasks:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
