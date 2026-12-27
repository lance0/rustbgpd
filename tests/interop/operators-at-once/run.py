"""Race independent management clients against one daemon per seed."""

import argparse
import hashlib
import json
import random
import shutil
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from pathlib import Path
from time import monotonic_ns as now

import grpc_tools
from grpc_tools import protoc

if not __debug__:
    sys.exit('assertions must be enabled')
ROOT = Path(__file__).resolve().parents[3]
GNMI = 'github.com/openconfig/gnmi/proto'
with tempfile.TemporaryDirectory() as out:
    assert not protoc.main(['protoc', f'-I{ROOT}/proto', f'-I{Path(grpc_tools.__file__).parent}/_proto',
                            f'--python_out={out}', f'--grpc_python_out={out}', 'rustbgpd.proto',
                            f'{GNMI}/gnmi/gnmi.proto', f'{GNMI}/gnmi_ext/gnmi_ext.proto'])
    sys.path.extend([out, str(ROOT / 'tests/support'), str(ROOT / 'tests/interop/flowspec-controller')])
    import rustbgpd_pb2 as pb
    from callers import invoke, shorten
    from daemon import Lab, until
    from history import challenge, explain
    from observe import capture, check_audit
    from oracle import Call, Config


def schedule(seed, bird):
    rng = random.Random(seed)
    kind = ('pending', 'manual', 'policy', 'half', 'expire', 'cancel', 'short', 'abort', 'confirm',
            'stop', 'planned', 'kill', 'writers', 'reload', 'compete', 'discard')[seed % 16]
    batch = [('path', rng.choice('ab')), ('flow', rng.choice('ab'))]
    extras = [('path', 'a'), ('flow', 'b'), ('drain', '')]
    if kind == 'pending':
        batch += [('drain', ''), ('disable', ''), ('gnmi', 'blocked')]
    elif kind == 'manual':
        batch += [('apply', 'txn'), ('gnmi', 'external')]
    elif kind in ('policy', 'reload'):
        batch += [('reload', ''), ('gnmi', 'deployed')]
        extras += [('delete', '')]
    elif kind in ('expire', 'discard'):
        batch += [('stream', 'txn')]
    elif kind in ('abort', 'confirm'):
        batch += [(kind, ''), ('gnmi', 'controller')]
        extras += [('delete', ''), ('disable', '')]
    elif kind == 'half':
        batch += [('delete', '')]
        extras += [('disable', ''), ('gnmi', 'edit')]
    elif kind in ('cancel', 'short'):
        batch += [('apply', 'txn')]
    elif seed % 256 == 12:
        batch = [('path', 'a'), ('flow', 'a'), ('gnmi', 'lease'), ('drain', '')]
        extras = [('apply', 'txn'), ('path', 'a'), ('flow', 'a')]
    elif kind == 'compete':
        batch += [('path', 'b'), ('flow', 'a'), ('gnmi', 'one')]
        extras += [('gnmi', 'two'), ('disable', '')]
    else:
        batch += [('gnmi', 'controller'), ('apply', 'txn')]
        if kind == 'writers':
            extras += [('delete', ''), ('gnmi', 'second')]
    if bird:
        batch = [op for op in batch if op[0] != 'disable']
        extras = [op for op in extras if op[0] != 'disable']
    batch += rng.sample(extras, rng.randint(0, min(8 - len(batch), len(extras))))
    rng.shuffle(batch)
    return kind, batch, rng.randint(1, len(batch) - 1)


def frames(candidate, metadata, request):
    yield request(metadata=metadata)
    yield request(candidate_chunk=candidate)
    yield request(end=pb.StreamPlanConfigEnd(candidate_length=len(candidate),
                                            candidate_sha256=hashlib.sha256(candidate).digest()))


def stream(lab, discard):
    # Hold back the final frame. In one case the operator disappears during
    # upload; in the other a confirmed commit expires under the writer.
    ready, finish = threading.Event(), threading.Event()

    def send():
        meta = pb.StreamApplyConfigMetadata(version=1, plan_token=lab.binding,
                                            expected_runtime_snapshot_token=lab.token)
        for frame in frames(lab.candidate, meta, pb.StreamApplyConfigTransactionRequest):
            if frame.HasField('end'):
                ready.set()
                assert finish.wait(6)
            yield frame

    start = now()
    future = lab.cfg.StreamApplyConfigTransaction.future(send(), timeout=8)
    try:
        assert ready.wait(3)
        if discard:
            assert future.cancel()
            return [Call('discard', 'txn', start, now(), 'CANCELLED')]
        until(lambda: lab.cfg.GetConfigTransactionStatus(
            pb.GetConfigTransactionStatusRequest(), timeout=2).confirmation.status == 5)
    finally:
        finish.set()
    expired = Call('expire', start=start, end=now())
    result = future.result(timeout=5)
    assert result.committed_sections, result
    return [expired, Call('stream', 'txn', start, now())]


def race(lab, kind, batch, cut, calls):
    restart = kind in ('stop', 'planned', 'kill')
    barrier = threading.Barrier(len(batch), timeout=8)

    def worker(op, arg):
        barrier.wait()
        if op == 'reload':
            return [lab.reload()]
        if op == 'stream':
            return stream(lab, kind == 'discard')
        mode = kind if op == 'apply' and kind in ('cancel', 'short') else 'normal'
        return [invoke(lab, op, arg, mode)]

    if kind == 'planned':
        lab.prepare()
    stopped = 0
    with ThreadPoolExecutor(len(batch)) as pool:
        jobs = [pool.submit(worker, *op) for op in batch]
        for n, job in enumerate(as_completed(jobs, timeout=20), 1):
            calls.extend(job.result())
            if restart and n == cut:
                stopped = lab.stop(kind)
    if restart:
        if kind != 'kill':
            check_audit(lab, calls)
        lab.close()
        start = now()
        lab.start()
        calls.append(Call('restart', kind, start, now()))
    else:
        if any(c.op == 'disable' and c.code == 'OK' for c in calls):
            lab.wait_disabled()
        start = now()
        same = lab.plan() == lab.token
        calls.append(Call('token', start=start, end=now(), value=same))
    return stopped


def execute(args, seed):
    bird = args.bird and seed % 16 == 14
    kind, batch, cut = schedule(seed, bird)
    boot_revert = kind in ('stop', 'planned', 'kill') and seed % 32 >= 16
    if args.only:
        batch = [batch[i] for i in args.only]
        cut = min(cut, len(batch))
    root = Path(tempfile.mkdtemp(prefix=f'operators-{seed}-'))
    lab = Lab(root, args.bin_dir, bird)
    calls = []
    try:
        lab.boot_revert = boot_revert
        lab.start(half=kind == 'half' and ('delete', '') in batch)
        if kind in ('expire', 'discard'):
            lab.candidate = lab.text(Config(desc='txn')).encode()
            plan = lab.cfg.StreamPlanConfigTransaction(frames(lab.candidate,
                pb.StreamPlanConfigMetadata(version=1), pb.StreamPlanConfigTransactionRequest), timeout=5)
            assert plan.plan_token and plan.plan.runtime_snapshot_token == lab.token, plan
            lab.binding = plan.plan_token
        if boot_revert or kind in ('pending', 'expire', 'abort', 'confirm'):
            calls.append(invoke(lab, 'apply', 'pending', 'expire' if kind == 'expire' else 'normal'))
            assert calls[-1].code == 'OK', calls[-1]
        if kind in ('manual', 'policy', 'reload'):
            start = now()
            policy = kind == 'policy'
            lab.path.write_text(lab.text(Config(deny=True) if policy else Config(desc='manual')))
            calls.append(Call('edit', 'policy' if policy else 'manual', start, now()))
        stopped = race(lab, kind, batch, cut, calls)
        observed = capture(lab, [] if calls[-1].op == 'restart' else calls)
        result = explain(calls, observed)
        assert result, ('no legal order', calls, observed)
        lab.peers.check(result[0])
        if seed == 0 and not args.only:
            challenge(calls, observed)
        first = len(calls)
        if kind == 'pending' and ('drain', '') in batch:
            calls.append(invoke(lab, 'drain', 'clear'))
        if seed % 256 == 12 and not args.only:
            shorten(lab, calls, 'a', dict(observed['leases'])['a'])
        if len(calls) > first:
            after = capture(lab, calls)
            settled = explain(calls[first:], after, initial=result[0])
            assert settled, (calls, after)
            lab.peers.check(settled[0])
        duration = max(stopped, lab.stop(''))
    except BaseException:
        (root / 'history.json').write_text(json.dumps(dict(seed=seed, kind=kind, batch=batch, cut=cut,
            calls=[asdict(c) for c in calls]), indent=2, default=str))
        print('FAIL', seed, kind, root, file=sys.stderr, flush=True)
        raise
    finally:
        lab.close()
    shutil.rmtree(root)
    counts = Counter(f'{c.op}:{c.code}' for c in calls)
    counts.update([kind, f'callers={len(batch)}', 'bird' if bird else 'speakers'])
    if boot_revert:
        counts['restart_with_pending'] += 1
    counts.update(f'unknown:{c.value}' for c in calls if c.code == 'UNKNOWN')
    if kind == 'short':
        counts['short_committed' if observed['live'].desc == 'txn' else 'short_unchanged'] += 1
    return counts, duration, max(c.end - c.start for c in calls if c.op not in ('expire', 'lease_expiry'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, default=ROOT / 'target/debug')
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--count', type=int, default=1000)
    parser.add_argument('--jobs', type=int, default=8)
    parser.add_argument('--bird', action='store_true')
    parser.add_argument('--only', type=int, nargs='+', help='replay just these batch indexes (zero-based)')
    args = parser.parse_args()
    if min(args.jobs, args.count) < 1 or (args.only and args.count != 1):
        parser.error('use positive counts and --count 1 with --only')
    start = time.monotonic()
    counts = Counter()
    stop = call = 0
    with ThreadPoolExecutor(args.jobs) as pool:
        for tally, elapsed, longest in pool.map(lambda i: execute(args, i), range(args.seed, args.seed + args.count)):
            counts.update(tally)
            stop, call = max(stop, elapsed), max(call, longest)
    print(json.dumps(counts, sort_keys=True))
    print(f'PASS histories={args.count} elapsed={time.monotonic()-start:.2f}s max_stop={stop/1e9:.3f}s max_call={call/1e9:.3f}s')


if __name__ == '__main__':
    main()
