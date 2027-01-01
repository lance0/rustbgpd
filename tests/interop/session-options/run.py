"""Compare session options in disposable internal Docker networks.

Build rustbgpd and rbgp in target/debug (or set BIN_DIR); load the images
named in the three peer adapters. Linux needs TCP-AO for ao and netem for
the loss profiles. No ports are published. Run without Python optimization.

    python3 run.py
    python3 run.py --all --seed 77 --histories 2
    python3 run.py --profiles md5 --replay key match

Replay uses the same initial state as the printed sequence. Seconds run
from issuing the action until the first of two matching observations, not
just the handshake. The second observation must retain both socket cookies.
"""

import argparse
import random
import statistics
import subprocess
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from lab import Lab, PEERS
from model import Model
from observe import settle

# Shuffle complete transitions, not individual commands that need their predecessor.
CASES = {
    'race': ['race', 'bad-as correct-as', 'move back', 'identifier', 'delete add'],
    'ttl': ['ordinary reject-plan reject-api gate secure', 'reject-plan', 'reject-api', 'apply abort', 'window expire'],
    'md5': ['key match', 'unsigned match signed match', 'remove return', 'reject-delete', 'reject-plan'],
    'scoped': ['disable enable', 'restart-peer', 'reset'],
    'interface': ['unbind bind', 'disable unbound-enable remove return', 'reset'],
    'global': ['freeze resume', 'restart-peer', 'delay clean'],
    'dynamic': ['restart-peer', 'reset', 'restart'],
    'multi': ['cut restore', 'restart', 'delay clean'],
    'bfd': ['bfd-off bfd-on', 'bgp-off bgp-on', 'remove return'],
    'strict': ['bfd-off bfd-on', 'bgp-off bgp-on', 'disable enable'],
    'ao': ['append select switch retire'],
}


def history(kind, seed):
    rng = random.Random(f'{kind}:{seed}')
    blocks = CASES[kind] + ['drain clear', 'refresh-in', 'refresh-out']
    target = rng.randint(10, 17)
    while sum(len(b.split()) for b in blocks) < target:
        choices = ['refresh-in', 'refresh-out', 'drain clear']
        if kind not in ('ao', 'dynamic', 'interface'):
            choices.append('disable enable')
        blocks.append(rng.choice(choices))
    rng.shuffle(blocks)
    first = {'global': ['listen'], 'bfd': ['bfd-on'], 'strict': ['bfd-on']}
    return first.get(kind, []) + ' '.join(blocks).split()


def run(request):
    kind, seed, steps = request
    print(kind, seed, ' '.join(steps), flush=True)
    recoveries = []
    with Lab(kind) as l:
        l.setup()
        m = Model(l)
        try:
            if l.bfd:
                m.action('bfd-off')
                m.cold = True
            if m.listening:
                l.vendor.start(l)
            l.start(m.config())
            before = None
            loss = 'strict-admission' if l.bfd else 'refused'
            for i, op in enumerate(['initial', *steps]):
                start = time.monotonic()
                if i:
                    m.action(op)
                now, elapsed = settle(m, op, before, start)
                print(kind, seed, i, op, 'up' if m.up else 'down', f'{elapsed:.3f}', flush=True)
                if before and before.session and not m.up:
                    loss = op
                if before and m.up and now.session != before.session:
                    recoveries.append((op if before.session else loss, elapsed))
                before = now
        except (AssertionError, KeyError, TypeError, ValueError, subprocess.SubprocessError, TimeoutError) as exc:
            if isinstance(exc, subprocess.CalledProcessError):
                print(exc.stderr, exc.stdout[-1800:])
            l.diagnostics()
            raise
    print('passed profile:', kind, flush=True)
    return recoveries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profiles', nargs='+', choices=list(PEERS), default=['race', 'scoped', 'dynamic'])
    parser.add_argument('--all', action='store_true')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--histories', type=int, default=1, help='per profile')
    parser.add_argument('--replay', nargs='+', metavar='STEP')
    parser.add_argument('--jobs', type=int, choices=range(1, 5), default=3)
    args = parser.parse_args()
    if not __debug__ or args.histories < 1:
        parser.error('enable assertions and request at least one history')
    print('session cases:', *PEERS, flush=True)
    start = time.monotonic()
    requests = [(k, s, args.replay or history(k, s)) for s in range(args.seed, args.seed + args.histories)
                for k in (PEERS if args.all else args.profiles)]
    times = defaultdict(list)
    with ThreadPoolExecutor(args.jobs) as workers:
        for results in workers.map(run, requests):
            for cause, elapsed in results:
                times[cause].append(elapsed)
    print('reconnect count median_s max_s')
    for cause, samples in sorted(times.items()):
        print(cause, len(samples), f'{statistics.median(samples):.3f}', f'{max(samples):.3f}')
    print(len(requests), 'histories', sum(len(r[2]) for r in requests), 'steps',
          f'{time.monotonic()-start:.2f}s')


if __name__ == '__main__':
    main()
