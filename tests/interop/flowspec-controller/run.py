"""Generate deterministic histories. Save the executed prefix and every UPDATE on failure."""

import argparse
import contextlib
import json
import random
import sys
import tempfile
import time
from pathlib import Path

import grpc

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'proto'))
pb, rpc = grpc.protos_and_services('rustbgpd.proto')
from lab import Lab, free_port
from model import key, rule
from observe import LOCAL, eventually
from refusals import check_limits, check_refusals, _reason


def history(seed):
    rng = random.Random(seed)
    steps = [('pair', 0, 1), ('race', 7), ('page', 4), ('retry', 2), ('add', 3), ('wide', 0), ('add', 0, 1),
             ('delete', 1), ('absent', 1), ('delete', 1), ('watch',)]
    blocks = [[('reload',)], [('apply',), ('add', 0), ('undo',)], [('refresh',)],
              [('disable',), ('add', 0, 1), ('enable',)], [('loss',), ('add', 0), ('reconnect',)],
              [('guard', 5), ('conflict', 5), ('release', 5)], [('planned',)], [('plain',)]]
    if seed % 10 == 0:
        blocks.append([('lease', 6), ('expire', 6)])
    rng.shuffle(blocks)
    for block in blocks:
        for _ in range(rng.randrange(1, 5)):
            i = rng.randrange(8, 64)
            if rng.random() < .25:
                steps.append(('delete', rng.choice([s[1] for s in steps if s[0] == 'add'])))
            else:
                steps.append(('add', i, rng.randrange(2)))
        steps.extend(block)
    return steps


def identity(r):
    return dict(afi_safi=r.afi_safi, rd=r.rd, components=r.components)


def refused(code, method, request, reason=None):
    try:
        method(request, timeout=3)
    except grpc.RpcError as e:
        assert e.code() == code and e.details(), (e.code(), e.details())
        if reason:
            assert _reason(e) == reason, (reason, e)
    else:
        raise AssertionError(('unexpected success', request))


def mutate(lab, step):
    op, i, *args = step
    a, b = lab.controllers
    r = rule(i, args[0] if op == 'add' and args else 0)
    if op == 'wide':
        r.communities.extend((64513 << 16) + n for n in range(1100))
    k = key(r)
    old = lab.rules.get(k)
    expected = 1 if old is None else 3 if r == old else 2
    if op == 'pair':
        other = rule(args[0])
        left, right = a.AddFlowSpec.future(r, timeout=3), b.AddFlowSpec.future(other, timeout=3)
        assert left.result().outcome == right.result().outcome == 1
        lab.rules[key(other)] = other
    elif op == 'race':
        other = rule(i, 1)
        left, right = a.AddFlowSpec.future(r, timeout=3), b.AddFlowSpec.future(other, timeout=3)
        results = left.result().outcome, right.result().outcome
        assert sorted(results) == [1, 2], results
        if results[1] == 2:
            r = other
    elif op == 'retry':
        # Discard the reply, including its status. Reconcile through the first channel.
        issued = b.AddFlowSpec.future(r, timeout=3)
        def unseen():
            view = lab.rib.ListFlowSpecRoutes(pb.ListFlowSpecRequest(afi_safi=r.afi_safi,
                received_peer_address=LOCAL), timeout=3)
            return k not in {key(x.route) for x in view.received_routes}
        eventually(unseen)
        assert b.AddFlowSpec(r, timeout=3).outcome == 3
        issued.cancel()
    elif op == 'page':
        req = pb.ListFlowSpecRequest(page_size=1)
        req.page_token = lab.rib.ListFlowSpecRoutes(req, timeout=3).next_page_token
        assert req.page_token
        assert b.AddFlowSpec(r, timeout=3).outcome == expected
        refused(grpc.StatusCode.ABORTED, lab.rib.ListFlowSpecRoutes, req, 'WALK_INVALIDATED')
        refused(grpc.StatusCode.FAILED_PRECONDITION, a.DeleteFlowSpec,
                pb.DeleteFlowSpecRequest(**identity(r), owner='other'), 'KEY_UNOWNED')
    elif op in ('add', 'wide'):
        assert lab.controllers[i % 2].AddFlowSpec(r, timeout=3).outcome == expected, r
    elif op in ('delete', 'absent'):
        req = pb.DeleteFlowSpecRequest(**identity(r), allow_missing=op == 'delete')
        if op == 'absent':
            assert old is None
            refused(grpc.StatusCode.NOT_FOUND, a.DeleteFlowSpec, req)
        else:
            assert b.DeleteFlowSpec(req, timeout=3).outcome == (1 if old else 2)
            lab.rules.pop(k, None)
        return
    elif op == 'lease':
        resp = a.AddLeasedFlowSpec(pb.AddLeasedFlowSpecRequest(rule=r,
            lease=pb.InjectionLease(owner='short', lease_seconds=5)), timeout=3)
        assert resp.result.outcome == 1
        lab.owners[k] = ('short', 0)
    elif op == 'expire':
        eventually(lambda: a.ListInjectionLeases(pb.ListInjectionLeasesRequest(owner='short'), timeout=3).leases, 9)
        lab.expired['short'] += 1
        del lab.rules[k], lab.owners[k]
        return
    elif op == 'guard':
        window = a.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='edge', window_seconds=60), timeout=3)
        req = pb.AddGuardedFlowSpecRequest(rule=r, lease=pb.InjectionLease(owner='edge', lease_seconds=60),
                                           window=window.window, admission_revision=17)
        assert a.AddGuardedFlowSpec(req, timeout=3).result.outcome == 1
        lab.owners[k] = ('guarded:edge', 17)
    else:
        assert op in ('conflict', 'release')
        req = pb.DeleteGuardedFlowSpecRequest(**identity(r), owner='edge', admission_revision=16 if op == 'conflict' else 17)
        if op == 'conflict':
            refused(grpc.StatusCode.FAILED_PRECONDITION, b.DeleteGuardedFlowSpec, req, 'REVISION_MISMATCH')
            refused(grpc.StatusCode.FAILED_PRECONDITION, b.AddFlowSpec, r, 'OWNER_MISMATCH')
        else:
            assert a.DeleteGuardedFlowSpec(req, timeout=3).outcome == 1
            del lab.rules[k], lab.owners[k]
        return
    lab.rules[k] = r


def run(args, seed, steps):
    path = Path(tempfile.mkdtemp(prefix=f'flow-{seed}-'))
    done = []
    port = free_port()
    if args.vendors:
        from vendors import vendors
        routers = vendors(path, port)
    else:
        routers = contextlib.nullcontext()
    try:
        if seed == args.seed:
            limits = path / 'limits'
            limits.mkdir(mode=0o700)
            with (limits / 'updates').open('w') as log:
                probe = Lab(limits, args.bin_dir, free_port(), None, log)
                try:
                    probe.start(connect_peers=False)
                    print(json.dumps(check_limits(probe.controllers[0], probe.service)), flush=True)
                finally:
                    probe.stop()
        with routers as pair, (path / 'updates').open('w') as log:
            lab = Lab(path, args.bin_dir, port, pair, log)
            try:
                lab.start()
                if seed == args.seed:
                    print(json.dumps(check_refusals(lab.controllers[0], lab.rib)), flush=True)
                    lab.check(0)
                for n, step in enumerate(steps, 1):
                    done.append(step)
                    print(n, step, file=log)
                    if len(step) == 1:
                        lab.lifecycle(step[0])
                    else:
                        mutate(lab, step)
                    lab.check(n)
            finally:
                lab.stop()
    except BaseException:
        (path / 'steps.json').write_text(json.dumps(done))
        print('FAIL', seed, path, done[-1:], file=sys.stderr)
        raise
    if args.keep:
        print(path)
    else:
        import shutil
        shutil.rmtree(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, default=ROOT / 'target/debug')
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--count', type=int, default=10)
    parser.add_argument('--replay', type=Path)
    parser.add_argument('--vendors', action='store_true')
    parser.add_argument('--keep', action='store_true')
    args = parser.parse_args()
    if not __debug__ or args.count < 1:
        parser.error('enable assertions and use a positive count')
    start = time.monotonic()
    for seed in range(args.seed, args.seed + (1 if args.replay or args.vendors else args.count)):
        steps = history(seed)
        if args.vendors:
            steps = [('pair', 0, 1), ('pair', 2, 3)]
            steps.extend(('add', i, 1) for i in range(4))
            steps.extend(('delete', i) for i in range(4))
        if args.replay:
            steps = json.loads(args.replay.read_text())
        run(args, seed, steps)
        print(f'PASS seed={seed} steps={len(steps)} elapsed={time.monotonic()-start:.2f}s', flush=True)


if __name__ == '__main__':
    main()
