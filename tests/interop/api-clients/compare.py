"""Compare four generated clients against an isolated, initially empty daemon."""

import argparse
import asyncio
import os
import random
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import grpc
import grpc_tools
from grpc_tools import protoc

ROOT = Path(__file__).resolve().parents[3]
with tempfile.TemporaryDirectory() as out:
    if protoc.main(['protoc', f'-I{ROOT}/proto', f'-I{Path(grpc_tools.__file__).parent}/_proto',
                    f'--python_out={out}', f'--grpc_python_out={out}', 'rustbgpd.proto']):
        sys.exit('could not generate observer')
    sys.path.insert(0, out)
    import rustbgpd_pb2 as pb
    import rustbgpd_pb2_grpc as rpc

LANGUAGES = ('go', 'ts', 'java', 'cpp')


def pages(call, request, field):
    seen = set()
    while True:
        response = call(request, timeout=10)
        yield from getattr(response, field)
        token = response.next_page_token
        if not token:
            return
        if token in seen:
            raise RuntimeError('repeated continuation token')
        seen.add(token)
        request.page_token = token


def compare(label, expected, observed):
    actual = Counter(observed)
    wanted = Counter(expected)
    if actual != wanted:
        raise RuntimeError(f'{label}: missing {wanted - actual}, unexpected {actual - wanted}')


def check(channel, state):
    injection = rpc.InjectionServiceStub(channel)
    leases = injection.ListInjectionLeases(pb.ListInjectionLeasesRequest(), timeout=10)
    compare('leases', state.keys(), (lease.owner for lease in leases.leases))
    for owner, prefixes in state.items():
        keys = pages(injection.ListLeasedKeys, pb.ListLeasedKeysRequest(owner=owner, page_size=17), 'keys')
        compare(owner, ((p, 32, 0) for p in prefixes),
                ((k.path.prefix, k.path.prefix_length, k.path.path_id) for k in keys))
    rib = rpc.RibServiceStub(channel)
    for label, call, peer in [('best', rib.ListBestRoutes, ''),
                              ('received', rib.ListReceivedRoutes, '0.0.0.0')]:
        routes = pages(call, pb.ListRoutesRequest(neighbor_address=peer, page_size=31), 'routes')
        compare(label, ((p, 32, '192.0.2.1', owner) for owner, group in state.items() for p in group),
                ((r.prefix, r.prefix_length, r.next_hop, r.injection_owner) for r in routes))


async def exchange(process, owner, prefix, prefixes):
    operation = 'del' if prefix in prefixes else 'add'
    process.stdin.write(f'{operation} {prefix}\n'.encode())
    await process.stdin.drain()
    reply = await asyncio.wait_for(process.stdout.readline(), timeout=20)
    if reply != b'OK\n':
        raise RuntimeError(f'{owner} {operation} {prefix}: {reply!r}')
    if operation == 'add':
        prefixes.add(prefix)
    else:
        prefixes.remove(prefix)
    return operation


async def exercise(args, channel):
    rng = random.Random(args.seed)
    clients = {}
    state = {name: set() for name in LANGUAGES}
    counts = Counter()
    try:
        for name in LANGUAGES:
            clients[name] = await asyncio.create_subprocess_exec(
                args.bin / name, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                env={**os.environ, 'SOCKET': str(args.socket.resolve())})
        start = time.monotonic()
        rounds = 0
        while time.monotonic() - start < args.seconds:
            order = list(enumerate(LANGUAGES, 1))
            rng.shuffle(order)
            calls = [exchange(clients[name], name, f'10.{lane}.0.{rng.randrange(1, 255)}', state[name])
                     for lane, name in order]
            counts.update(await asyncio.gather(*calls))
            rounds += 1
            await asyncio.sleep(0.2)
        for client in clients.values():
            client.stdin.close()
        for name, client in clients.items():
            if await asyncio.wait_for(client.wait(), 15) or await client.stdout.read():
                raise RuntimeError(f'{name}: nonzero exit or extra output')
        check(channel, state)
        print(f'seed={args.seed} rounds={rounds} elapsed={time.monotonic()-start:.2f}s', dict(counts),
              'matched:', {name: len(keys) for name, keys in state.items()})
    finally:
        for client in clients.values():
            if client.returncode is None:
                client.kill()
                await client.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('socket', type=Path)
    parser.add_argument('bin', type=Path, help='directory of go, ts, java and cpp executables')
    parser.add_argument('--seed', type=int, default=20261227)
    parser.add_argument('--seconds', type=int, default=600)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 1200:
        parser.error('duration must be 1..1200 seconds (leases last 1800 seconds)')
    with grpc.insecure_channel(f'unix://{args.socket.resolve()}',
                               options=[('grpc.default_authority', 'localhost')]) as channel:
        check(channel, {})
        asyncio.run(exercise(args, channel))
