"""Replay a pinned collector window on an isolated internal Docker network."""
import argparse
from importlib import import_module
import json
from pathlib import Path
import subprocess
import sys
import uuid

import birdconf
import frrconf
import goconf
import rustconf
from archive import HERE, address, prepare
from differences import compare

LAB = HERE.parent / 'daemon-comparison'
sys.path.insert(0, str(LAB))

comparison = import_module('compare')
docker = comparison.docker
IMAGES = comparison.IMAGES

ADAPTERS = dict(rust=rustconf, bird2=birdconf, frr=frrconf, go=goconf)


def replay(network, root, feed, sources, name, filtered, args):
    root.mkdir()
    adapter = ADAPTERS[name]
    (root / 'config').write_text(adapter.render(address(2, False), sources, filtered))
    (root / 'sources').write_text(json.dumps(sources))
    command = adapter.command('/lab/config')
    extra = ['-v', f'{args.binary.resolve()}:/lab/rustbgpd:ro'] if name == 'rust' else []
    node = docker('run', '-d', '--network', network, '--ip', address(2, False),
                  '--ip6', address(2, True), '--memory=16g', '--memory-swap=16g',
                  '-v', f'{root}/config:/lab/config:ro', *extra, '--entrypoint', command[0],
                  IMAGES[name][0], *command[1:])
    try:
        with (root / 'counts').open('w') as log:
            subprocess.run(['docker', 'run', '--rm', '--network', network,
                            '--ip', address(250, False), '--ip6', address(250, True),
                            '--cap-add=NET_ADMIN', '--sysctl', 'net.ipv6.conf.all.accept_dad=0',
                            '-v', f'{HERE}:/app:ro', '-v', f'{LAB}:/libbgp:ro',
                            '-v', f'{root}:/data', '-v', f'{feed}:/data/feed:ro',
                            '-e', 'PYTHONPATH=/libbgp', 'python:3.12-slim',
                            'python', '-B', '/app/replay.py', str(args.quiet)],
                           stdout=log, check=True)
    finally:
        with (root / 'log').open('w') as log:
            subprocess.run(['docker', 'logs', '--tail', '5000', node], stdout=log, stderr=log)
        docker('rm', '-f', node)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('data', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--binary', type=Path, default=Path('target/release/rustbgpd'))
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--quiet', type=float, default=1.5)
    parser.add_argument('--daemons', nargs='+', choices=ADAPTERS, default=list(ADAPTERS))
    parser.add_argument('--collector', choices=['gz', 'bz2'], default='bz2')
    args = parser.parse_args()
    if 'rust' not in args.daemons or len(set(args.daemons)) != len(args.daemons):
        parser.error('include rust and specify each daemon once')
    if not args.binary.is_file() or args.quiet <= 0:
        parser.error('provide a daemon binary and a positive quiet interval')
    args.data.mkdir(exist_ok=True, parents=True)
    root = args.output.resolve()
    root.mkdir(parents=True)
    feed = root / 'input'
    sources = prepare(args.data, args.collector, args.full, feed)
    network = 'real-' + uuid.uuid4().hex[:12]
    docker('network', 'create', '--internal', '--ipv6', '--subnet', '10.213.44.0/24',
           '--subnet', 'fd42:213:44::/64', network)
    try:
        for filtered in (False, True):
            for name in args.daemons:
                label = name + ('-filtered' if filtered else '-all')
                print(label, flush=True)
                replay(network, root / label, feed, sources, name, filtered, args)
    finally:
        docker('network', 'rm', network)
    for policy in ('all', 'filtered'):
        for name in args.daemons:
            if name != 'rust':
                compare(root, ['rust', name], policy)


if __name__ == '__main__':
    main()
