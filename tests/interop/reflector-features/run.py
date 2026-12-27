import argparse
import importlib
from random import Random

import clusters
from lab import controls, resources

FEATURES = ('clusters reference positions targets hops opaque filters overlap scalars '
            'replay siblings refresh_paths fanout retained pressure keys traffic').split()
p = argparse.ArgumentParser()
p.add_argument('--seed', type=int, default=41001)
p.add_argument('--count', type=int, default=3)
p.add_argument('--only', nargs='+', choices=FEATURES, default=FEATURES)
args = p.parse_args()
if not __debug__ or args.count < 1:
    p.error('require assertions and a positive count')
for name in args.only:
    seeds = range(args.seed, args.seed + (args.count * 3 if name == 'clusters' else args.count))
    if name == 'reference':
        with resources:
            clusters.reference(seeds)
        continue
    for seed in seeds:
        print(name, seed, flush=True)
        with resources:
            if name == 'clusters':
                clusters.run(Random(seed), seed)
            else:
                importlib.import_module(name).run(Random(seed))
print('PASS; controls rejected:', ', '.join(sorted(controls)))
