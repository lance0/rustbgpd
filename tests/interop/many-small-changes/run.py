"""Run twenty concurrent changes per seed against a daemon and a clean replay.

Build rustbgpd and rbgp, install grpcio-tools and googleapis-common-protos,
then run this file with Python 3.11+. The default covers all three networks.
Use --jobs 6 --seconds 7200 for a campaign, --count 1 --seed N to replay,
and --only with zero-based step indices to keep a subset of the same batches.
JSON lines count actual interval intersections; detail keys count operations
within the nine independent step families, one writer per family per batch.
"""

import argparse
import itertools
import json
import random
import sys
import tempfile
import threading
import time
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack
from pathlib import Path

import grpc
import grpc_tools
from grpc_tools import protoc

ROOT = Path(__file__).resolve().parents[3]
GNMI = 'github.com/openconfig/gnmi/proto'
# One failed history must not run far past --seconds; the failing seed is printed first.
REDUCE_SECONDS = 900
if not __debug__:
    sys.exit('enable assertions')
with tempfile.TemporaryDirectory() as out:
    assert not protoc.main(['protoc', f'-I{ROOT}/proto', f'-I{Path(grpc_tools.__file__).parent}/_proto',
                            f'--python_out={out}', f'--grpc_python_out={out}', 'rustbgpd.proto',
                            f'{GNMI}/gnmi/gnmi.proto', f'{GNMI}/gnmi_ext/gnmi_ext.proto'])
    sys.path.extend([out, str(ROOT / 'tests/support')])
    sys.path.extend(str(ROOT / 'tests/interop' / p) for p in
                    ('operators-at-once', 'reflector-features', 'flowspec-controller',
                     'daemon-comparison', 'exchange-filters'))
    import rustbgpd_pb2 as pb
    import rustbgpd_pb2_grpc as rpc
    import validation
    from network import Lab, ip, wire
    from model import rule
    import controller
    import edits
    import exchange
    import reflector

DRIVERS = exchange, reflector, controller


def reads(lab):
    target = dict(prefix='192.0.2.254', prefix_length=32)
    peer = dict(peer_address=ip(92))
    selectors = dict(GetPolicy=dict(name='silent'), GetNeighborState=dict(address=ip(92)),
                     GetNeighborPolicyChains=dict(address=ip(92)), GetPeerGroup=dict(name='missing'),
                     GetNeighborSet=dict(name='missing'), GetIpVrf=dict(name='missing'),
                     ListLeasedKeys=dict(owner='probe'), ListPrePolicyRoutes=peer, ListRejectedRoutes=peer,
                     ListPathExportDispositions=target, ExplainAdvertisedRoute=peer | target,
                     ExplainImportPolicy=peer | target | dict(afi_safi=1), ExplainBestPath=target,
                     LookupBestPath=target, ValidateRouteOrigin=target | dict(origin_asn=65100),
                     LookupAspa=dict(customer_asn=65100), VerifyAsPath=dict(neighbor_asn=65100, local_role=1),
                     ListFlowSpecExportDispositions=dict(afi_safi=3, components=rule(0).components),
                     ExplainEvpnRoute=dict(key=dict(rd='64512:1', imet=dict(originator_ip=ip(92)))))
    for service in pb.DESCRIPTOR.services_by_name.values():
        stub = getattr(rpc, service.name + 'Stub')(lab.ch)
        for m in service.methods:
            name = m.name
            if not name.startswith(('List', 'Get', 'Check', 'Explain', 'Lookup', 'Validate', 'Verify')):
                continue
            args = selectors.get(name, {})
            if name in ('ListAdvertisedRoutes', 'ListAdvertisedEvpnRoutes', 'ListReceivedEvpnRoutes'):
                args = dict(neighbor_address=ip(92))
            if name.endswith('RibRoutes'):
                args = dict(view=1)
            request = getattr(pb, m.input_type.name)(**args)
            start = time.monotonic()
            try:
                getattr(stub, name)(request, timeout=2)
            except grpc.RpcError as e:
                # Absent keys and disabled optional services still have to answer.
                # So does a check whose cache has not delivered its first table.
                waiting = (e.code() == grpc.StatusCode.UNAVAILABLE
                           and "no authoritative" in (e.details() or ""))
                if not waiting and e.code() not in (
                        grpc.StatusCode.NOT_FOUND, grpc.StatusCode.FAILED_PRECONDITION,
                        grpc.StatusCode.UNIMPLEMENTED):
                    raise AssertionError((name, e.code(), e.details())) from e
            assert time.monotonic() - start < 2, name


def schedule(seed):
    rng = random.Random(seed)
    driver = DRIVERS[seed % 3]
    choices = dict(routes=driver.Part.kinds, config=edits.Part.kinds, cache=validation.Part.kinds,
                   session=('close', 'reset', 'silent'), maximum=('maximum',), read=('read',),
                   refresh=('refresh',), slow=('slow',), restart=('restart',))
    batches, remaining = [], 20
    while remaining:
        size = rng.choice([i for i in range(2, 5) if remaining - i not in (-2, -1, 1)])
        groups = rng.sample(list(choices), size)
        batch = [(g, rng.choice(choices[g]), rng.randrange(1, 2**31)) for g in groups]
        batches.append(batch)
        for g in set(groups) & {'restart', 'cache'}:
            del choices[g]
        remaining -= size
    return batches


def execute(lab, group, kind, n):
    if group in ('routes', 'config', 'cache'):
        lab.parts[('routes', 'config', 'cache').index(group)].act(lab, kind, n)
    elif group in ('maximum', 'session'):
        lab.reconnect(kind)
    elif group == 'restart':
        result = rpc.ControlServiceStub(lab.ch).PrepareRestart(pb.PrepareRestartRequest(), timeout=2)
        assert result.valid_seconds and len(result.neighbors) == len(lab.spec)
    elif group == 'read':
        reads(lab)
    else:
        i = list(lab.network.peers)[n % len(lab.network.peers)]
        peer = lab.peers[i]
        peer.send(wire.refresh(peer.families[0]) * (8 if group == 'slow' else 1))
        if group == 'slow':
            time.sleep(.08)  # Leave the small receive window undrained.


def run(seed, batches, root, binaries):
    driver = DRIVERS[seed % 3]
    with ExitStack() as stack:
        parts = driver.Part(), edits.Part(), validation.Part()
        for p in parts:
            if hasattr(p, 'close'):
                stack.callback(p.close)
        lab = Lab(root / 'live', binaries, driver, parts)
        stack.callback(lab.close)
        lab.start()
        pairs = Counter()
        pool = stack.enter_context(ThreadPoolExecutor(4))
        for batch in batches:
            if not batch:
                continue
            gate = threading.Barrier(len(batch))
            lab.confirming = any(s[1] in ('confirm', 'abort', 'expire') for s in batch)
            lab.settled = threading.Event()

            def timed(step, gate=gate):
                gate.wait(5)
                start = time.monotonic_ns()
                try:
                    execute(lab, *step)
                finally:
                    if step[0] == 'config':
                        lab.settled.set()
                return step, start, time.monotonic_ns()

            spans = list(pool.map(timed, batch))
            for (a, s, t), (b, u, v) in itertools.combinations(spans, 2):
                if max(s, u) < min(t, v):
                    pairs['/'.join(sorted((a[0], b[0])))] += 1
                    pairs['detail:' + '/'.join(sorted((a[1], b[1])))] += 1
            lab.drain()
            if any(step[0] == 'restart' for step in batch):
                lab.snapshot()
                lab.process.terminate()
                for peer in lab.peers.values():
                    peer.close()
                assert lab.process.wait(10) == 0
                lab.ch.close()
                lab.start()
        actual = lab.snapshot()
        lab.close()
        clean = Lab(root / 'clean', binaries, driver, parts, fresh=True)
        stack.callback(clean.close)
        clean.enhanced = lab.enhanced
        clean.start()
        replay = clean.snapshot()
        for key, value in actual.items():
            assert value == replay[key], ('replay', key, value, replay[key])
        return pairs


def history(seed):
    batches = schedule(seed)
    if args.only is not None:
        indices = itertools.count()
        batches = [[s for s in b if next(indices) in args.only] for b in batches]

    def attempt(plan):
        with tempfile.TemporaryDirectory() as tmp:
            try:
                return run(seed, plan, Path(tmp), args.bin_dir), None, None
            except Exception as e:
                frames = traceback.extract_tb(e.__traceback__)
                frame = next(f for f in reversed(frames) if 'tests/interop' in f.filename)
                reason = e.code().name if isinstance(e, grpc.RpcError) else type(e).__name__
                return None, (reason, Path(frame.filename).name, frame.lineno), traceback.format_exc()

    pairs, cause, trace = attempt(batches)
    if cause is None:
        return dict(seed=seed, pairs=pairs)
    steps = list(itertools.chain.from_iterable(batches))
    print(json.dumps(dict(seed=seed, error=trace, batches=batches)), flush=True)
    if args.no_reduce:
        return dict(seed=seed, cause=cause)
    # Smallest cardinality first. Keep batch boundaries and original random
    # arguments; an unrelated failure is not a successful reduction.
    def subset(indices):
        it = itertools.count()
        return [[s for s in b if next(it) in indices] for b in batches]

    deadline = time.monotonic() + REDUCE_SECONDS
    for size in range(len(steps)):
        for indices in itertools.combinations(range(len(steps)), size):
            if time.monotonic() > deadline:
                return dict(seed=seed, cause=cause, unreduced=steps)
            if attempt(subset(indices))[1] == cause:
                return dict(seed=seed, cause=cause, minimal=[steps[i] for i in indices])
        # Don't enumerate a million subsets of a non-reproducing race.
        if size == 2 and attempt(batches)[1] != cause:
            return dict(seed=seed, cause=cause, unreproduced=steps)
    return dict(seed=seed, cause=cause, minimal=steps)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--count', type=int, default=3)
    parser.add_argument('--seconds', type=int, help='admit new histories for this long instead of --count')
    parser.add_argument('--jobs', type=int, choices=range(1, 7), default=3)
    parser.add_argument('--only', type=int, nargs='*')
    parser.add_argument('--no-reduce', action='store_true')
    parser.add_argument('--bin-dir', type=Path, default=ROOT / 'target/debug')
    args = parser.parse_args()
    totals, failures = Counter(), 0
    deadline, count = time.monotonic() + (args.seconds or 0), 0
    with ThreadPoolExecutor(args.jobs) as workers:
        pending = set()
        while pending or (time.monotonic() < deadline if args.seconds else count < args.count):
            while len(pending) < args.jobs and (time.monotonic() < deadline if args.seconds else count < args.count):
                pending.add(workers.submit(history, args.seed + count))
                count += 1
            if pending:
                done = next(as_completed(pending))
                pending.remove(done)
                result = done.result()
                totals.update(result.get('pairs', {}))
                failures += 'cause' in result
                print(json.dumps(result), flush=True)
    print(json.dumps(dict(pairs=totals, failures=failures, count=count), sort_keys=True))
    sys.exit(bool(failures))
