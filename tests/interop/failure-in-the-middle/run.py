"""Place external events at observed operator boundaries on a live 20k-route table."""

import argparse
import hashlib
import itertools
import json
import random
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import grpc
import grpc_tools
from grpc_tools import protoc

if not __debug__:
    sys.exit('assertions must be enabled')
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
GNMI = 'github.com/openconfig/gnmi/proto'
with tempfile.TemporaryDirectory() as out:
    assert not protoc.main(['protoc', f'-I{ROOT}/proto', f'-I{Path(grpc_tools.__file__).parent}/_proto',
                            f'--python_out={out}', f'--grpc_python_out={out}', 'rustbgpd.proto',
                            f'{GNMI}/gnmi/gnmi.proto', f'{GNMI}/gnmi_ext/gnmi_ext.proto'])
    sys.path.extend([out, str(HERE.parent / 'daemon-comparison')])
    import rustbgpd_pb2 as pb
    import rustbgpd_pb2_grpc as rpc
    import config_ops
    import operations
    import service_ops
    import wire
    from lab import AUX, Lab
    from peers import COUNT, addr, batch

ACTIONS = {name: module for module in (config_ops, operations, service_ops) for name in module.ACTIONS}
SOURCE = ('down', 'up', 'announce', 'withdraw', 'missing-eor')
EVENTS = (*SOURCE, 'slow', 'refresh', *sorted(AUX), 'disk-full', 'clock-step', 'operator')
PHASES = ('start', 'middle', 'end')


def inject(x, event):
    if event == 'down':
        peer = x.peers.pop(13)
        peer.send(wire.msg(3, b'\x06\x02'))
        peer.close()
        x.connected = x.extra = False
    elif event in ('up', 'missing-eor'):
        x.connected = x.extra = True
        x.missing = event == 'missing-eor'
        x.connect(13)
    elif event in ('announce', 'withdraw'):
        x.extra = event == 'announce'
        x.peers[13].send(b''.join(batch(13, not x.extra)))
    elif event in ('slow', 'refresh'):
        sink = x.peers[12]
        sink.paused = event == 'slow'
        # Requests that overlap may share one answer, so only one more is due.
        sink.refreshes_due = sink.refreshes + 1
        sink.send(wire.refresh('v4'))
    elif event in AUX:
        x.services.begin(event)
    elif event == 'clock-step':
        x.control[0] = 3600
    elif event == 'disk-full':
        x.control[2] = 1
    else:
        assert event == 'operator'
        if x.name in ('drain', 'return'):
            x.call('SetGracefulShutdown', address=addr(11), enabled=True)
            assert x.state(11).graceful_shutdown_advertise_intent
        else:
            x.drain(True)


def recover(x):
    x.peers[12].paused = False
    if x.services:
        x.services.recover(x)
    sink = x.peers[12]
    if x.missing:
        if x.boot == 2 and sink.open['restarting']:
            x.until(lambda: x.state(13).prefixes_received == COUNT)
            sink.pump()
            assert not sink.eor, 'released End-of-RIB before source replay completed'
        x.peers[13].send(wire.eor('v4'))
        x.missing = False
    if x.boot == 2 and x.connected:
        x.until(lambda: sink.eor)
    if x.disk_full and not x.control[3]:
        # Even a read-only action can coincide with disk exhaustion. Verify
        # the fault on a separate, non-mutating streamed plan before relief.
        data = x.path.read_bytes()
        frame = pb.StreamPlanConfigTransactionRequest
        frames = [frame(metadata=pb.StreamPlanConfigMetadata(version=1)), frame(candidate_chunk=data),
                  frame(end=pb.StreamPlanConfigEnd(candidate_length=len(data),
                                                   candidate_sha256=hashlib.sha256(data).digest()))]
        try:
            rpc.ConfigServiceStub(x.ch).StreamPlanConfigTransaction(iter(frames), timeout=5)
        except grpc.RpcError as exc:
            assert x.control[3] and exc.code() not in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED), exc
        else:
            raise AssertionError('spooled candidate despite full disk')
    x.relieve()
    if 'clock-step' in x.events:
        x.call('GetHealth')
        x.until(lambda: x.control[1])
        x.control[0] = 0


def trial(binary, library, case):
    name, events = case
    root = Path(tempfile.mkdtemp(prefix='overlap-'))
    x = Lab(root, binary, library, name, events)
    start = time.monotonic()
    marks = {}

    def hit(phase):
        assert phase == PHASES[len(marks)]
        marks[phase] = round(time.monotonic() - start, 6)
        for event, at in events.items():
            if phase == at:
                inject(x, event)

    result = dict(action=name, events=events, gates=marks)
    try:
        x.configure()
        x.start()
        x.settle()
        if x.services:
            x.services.ready(x)
            assert x.call('ListCaches').caches[0].accepted.protocol_version == 2
            for event in events:
                x.services.prepare(event, x)
        module = ACTIONS[name]
        module.prepare(x, name)
        hit('start')
        module.run(x, name, hit)
        assert tuple(marks) == PHASES
        recover(x)
        if name == 'prepared-restart':
            result['marker'] = x.peers[12].open['restarting']
            result['hold_checked'] = result['marker'] and 'missing-eor' in events
        x.compare()
        result.update(status='PASS', enospc=x.control[3], clock=x.control[1], prepare_refused=x.refused)
    except Exception:
        result.update(status='FAIL', root=str(root), error=traceback.format_exc())
    finally:
        x.close()
    if result['status'] == 'PASS':
        shutil.rmtree(root)
    result['seconds'] = round(time.monotonic() - start, 4)
    print(json.dumps(result), flush=True)
    return result['status'] == 'PASS'


def triples(rng, names, events, phases):
    pairs = [(a, b) for a, b in itertools.combinations(events, 2)
             if not ({a, b} <= set(SOURCE) or {a, b} == {'cache-return', 'cache-loss'})]
    if not pairs:
        sys.exit('--triples needs two --events that can overlap')
    while True:
        yield rng.choice(names), dict(zip(rng.choice(pairs), rng.sample(phases, 2), strict=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT / 'target/ci/rustbgpd')
    parser.add_argument('--actions', nargs='+', choices=ACTIONS, default=list(ACTIONS))
    parser.add_argument('--events', nargs='+', choices=EVENTS, default=EVENTS)
    parser.add_argument('--phases', nargs='+', choices=PHASES, default=PHASES)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--seed', type=int, default=14201)
    parser.add_argument('--triples', type=int, metavar='SECONDS')
    args = parser.parse_args()
    if args.triples is not None and args.triples <= 0:
        parser.error('--triples needs positive seconds')
    if args.triples:
        args.events = list(dict.fromkeys(args.events))
        args.phases = list(dict.fromkeys(args.phases))
        if len(args.phases) < 2:
            parser.error('--triples needs at least two --phases')
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(args.jobs) as pool:
        library = Path(tmp) / 'fault.so'
        subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', '-fPIC', '-shared', HERE / 'fault.c', '-o', library], check=True)
        start = time.monotonic()
        if args.triples:
            cases = triples(random.Random(args.seed), args.actions, args.events, args.phases)
        else:
            cases = ((name, {event: phase}) for name, event, phase in
                     itertools.product(args.actions, args.events, args.phases))
        count = failures = 0
        while not args.triples or time.monotonic() - start < args.triples:
            group = list(itertools.islice(cases, args.jobs))
            if not group:
                break
            results = list(pool.map(lambda case: trial(args.binary, library, case), group))
            failures += results.count(False)
            count += len(group)
            if failures and not args.triples:
                break
        print(json.dumps(dict(total=count, failures=failures, elapsed=time.monotonic() - start)), flush=True)
        return int(not count or bool(failures))


if __name__ == '__main__':
    sys.exit(main())
