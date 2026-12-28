"""Two real StayRTR caches on a private Docker bridge with no published ports."""

import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

IMAGE = (
    'rpki/stayrtr@sha256:'
    'cdb93c0b661d97179a5525e00caf7d9e693a04da3b9002f7e24bebb194d9a77b'
)
SUBNET = '10.231.144.0/24'
ADDRESSES = ('10.231.144.11', '10.231.144.12')
PORT = 3323


def docker(*args, check=True, timeout=40):
    result = subprocess.run(
        ['docker', *args], text=True, capture_output=True, timeout=timeout
    )
    if check and result.returncode:
        raise RuntimeError(
            f'docker {" ".join(args[:3])}: exit {result.returncode}: '
            f'{result.stderr.strip()} {result.stdout.strip()}'
        )
    return result.stdout.strip()


def document(roas, generated=1710000000):
    return {
        'metadata': {'generated': generated, 'valid': 1900000000},
        'roas': roas,
    }


class StayRtrCache:
    """One StayRTR container serving a JSON file whose content can change."""

    def __init__(self, pair, slot, address, roas):
        self.pair = pair
        self.slot = slot
        self.address = address
        self.name = f'{pair.prefix}-cache-{slot}'
        self.dir = pair.root / slot
        self.dir.mkdir(mode=0o755)
        self.path = self.dir / 'vrps.json'
        self.write(roas)

    def write(self, roas):
        """Replace the JSON while StayRTR polls the bind-mounted directory."""
        tmp = self.path.with_suffix('.tmp')
        tmp.write_text(json.dumps(document(roas), indent=2) + '\n')
        tmp.chmod(0o644)
        os.replace(tmp, self.path)

    def start(self):
        self.pair.docker(
            'run', '-d', '--name', self.name,
            '--network', self.pair.network, '--ip', self.address,
            '--label', 'pair-lab=redundant-pair-validation',
            '-v', f'{self.dir}:/data:ro', IMAGE,
            '-cache', '/data/vrps.json', '-bind', f':{PORT}',
            '-checktime=false', '-protocol', '1',
            '-refresh', '1', '-rtr.refresh', '2', '-rtr.retry', '1',
            '-rtr.expire', '600', '--log.verbose',
        )
        deadline = time.monotonic() + 15
        while True:
            logs = self.logs()
            if 'StayRTR Server started' in logs and 'New update' in logs:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(f'{self.name} did not start:\n{logs[-2000:]}')
            time.sleep(0.05)

    def logs(self):
        result = subprocess.run(
            ['docker', 'logs', self.name], stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, timeout=20,
        )
        return result.stdout


class CachePair:
    """Owned network and two real caches; close() removes only what it created."""

    def __init__(self, contents):
        if len(contents) != 2:
            raise ValueError('two cache contents are required')
        self.prefix = f'pair-val-{uuid.uuid4().hex[:8]}'
        self.network = f'{self.prefix}-net'
        self.root = Path(tempfile.mkdtemp(prefix=f'{self.prefix}-'))
        self.root.chmod(0o700)
        self.docker = docker
        self.created = False
        self.caches = []
        try:
            self.docker('network', 'create', '--subnet', SUBNET, self.network)
            self.created = True
            for slot, address, roas in zip(('a', 'b'), ADDRESSES, contents):
                self.caches.append(StayRtrCache(self, slot, address, roas))
            for cache in self.caches:
                cache.start()
        except BaseException:
            self.close()
            raise

    def set_content(self, slot, roas):
        cache = next(c for c in self.caches if c.slot == slot)
        cache.write(roas)

    def logs(self):
        return {c.slot: c.logs() for c in self.caches}

    def close(self):
        for cache in self.caches:
            self.docker('rm', '-f', cache.name, check=False)
        self.caches.clear()
        if self.created:
            self.docker('network', 'rm', self.network, check=False)
            self.created = False
        shutil.rmtree(self.root, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
