"""Replay seeded exchanges against both servers inside an isolated lab."""

import argparse
import asyncio as aio
import os
from pathlib import Path
import tempfile
import time

from cases import Generator
from lab import Cache, Lab
from oracle import signature
from peer import Peer

PORTS = {'rustbgpd': 179, 'BIRD': 1179}


def compare(peers, tables, expected):
    best, exports, _ = expected
    for (name, port), got in zip(PORTS.items(), tables):
        for key in sorted(got ^ best):
            yield name, 'best route', key, key in best, key in got
        for ip, want in exports.items():
            if (port, ip) in peers:
                table = peers[port, ip].table
                for net in sorted(want.keys() | table.keys()):
                    pair = [rows.get(net) and signature(rows[net]) for rows in (want, table)]
                    if pair[0] != pair[1]:
                        yield name, ip, net, *pair


async def check(lab, c, peers, expected):
    deadline = time.monotonic() + 8
    while True:
        await aio.sleep(.06)
        errors = [('session closed', *key) for key, peer in peers.items() if peer.task.done()]
        errors += compare(peers, await aio.to_thread(lab.best, c), expected)
        if not errors and time.monotonic() - max(p.changed for p in peers.values()) >= .05:
            break
        assert time.monotonic() < deadline, (len(errors), *errors[:8])
    errors = [('passing announcement', port, ip, net, row) for (port, ip), peer in peers.items()
              for net, row in peer.seen if (ip, net, *signature(row)) not in expected[2]]
    assert not errors, (len(errors), *errors[:8])
    for peer in peers.values():
        peer.seen.clear()


async def exchange(root, seed, cache):
    steps = iter(Generator(seed).history())
    peers, changes = {}, []
    lab = None
    try:
        for change, moved, c, expected in steps:
            changes.append(change)
            lab = lab or Lab(root, c, cache)
            if change == 'drop':
                for port in PORTS.values():
                    await peers.pop((port, *moved)).close()
            else:
                await aio.to_thread(lab.configure, c, change)
                new = {(port, m.ip): Peer(c, m, port) for m in c.members for port in PORTS.values()
                       if (m.ip in moved or change == 'initial') and (port, m.ip) not in peers}
                for key in [key for key in peers if key[1] in moved]:
                    peers[key].tx.write(peers[key].announce(c))
                await aio.gather(*(p.connect() for p in new.values()))
                peers |= new
            up = {m.ip for m in c.members if not m.down}
            for key in [key for key in peers if key[1] not in up]:  # removed, or over its limit
                gone = peers.pop(key)
                await aio.wait([gone.task], timeout=5)
                assert gone.task.done(), ('session still open', *key)
                await gone.close()
            await check(lab, c, peers, expected)
        return changes
    except Exception:
        log = [line for line in (root / 'log').read_text().splitlines() if 'grpc_authz' not in line]
        print('FAIL', seed, *changes, *log[-8:], sep='\n  ')
        raise
    finally:
        await aio.gather(*(p.close() for p in peers.values()))
        if lab:
            lab.close()


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=0)
    size = parser.add_mutually_exclusive_group()
    size.add_argument('--count', type=int)
    size.add_argument('--cycles', type=int, help='complete feature cycles, starting at seed zero')
    parser.add_argument('--keep-going', action='store_true', help='report every failing seed')
    parser.add_argument('--features', action='store_true', help='run the feature scenarios')
    args = parser.parse_args()
    if args.cycles is not None:
        if not args.features or args.seed:
            parser.error('--cycles requires --features and seed zero')
        from features import SCENARIOS
        args.count = args.cycles * len(SCENARIOS)
        print('exchange cases:', *(f'{seed}:{name}' for seed, name in enumerate(SCENARIOS * args.cycles)))
    elif args.count is None:
        args.count = 33 if args.features else 10
    if args.count <= 0:
        parser.error('--count must be positive')
    os.umask(0o077)
    cache = Cache([])
    replay = exchange
    if args.features:
        from features import replay
        from members import aliases
        aliases([3])
        cache.retry = 1
    failed = []
    for seed in range(args.seed, args.seed + args.count):
        start = time.monotonic()
        with tempfile.TemporaryDirectory() as root:
            try:
                changes = await replay(Path(root), seed, cache)
                print('PASS', seed, *changes, f'{time.monotonic() - start:.1f}s')
            except Exception as error:
                if not args.keep_going:
                    raise
                failed.append(seed)
                print(type(error).__name__, *error.args, sep='\n  ')
                if getattr(error, 'stderr', None):
                    print(error.stderr)
    print(f'{args.count - len(failed)} of {args.count} exchanges passed; failed seeds: {failed}')
    raise SystemExit(bool(failed))


if __name__ == '__main__':
    aio.run(main())
