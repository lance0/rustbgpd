"""Five passive neighbors on a private bridge; no ports published."""
import json
import secrets
import subprocess
import sys
from contextlib import ExitStack, contextmanager
from functools import partial
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'older-neighbors'))
from run import Node, bird, docker, frr, gopeer, openbgp

VERSIONS = {10: (frr, 'frr10.7'), 11: (bird, 'bird2.20.1'), 12: (bird, 'bird3.4.1'),
            13: (gopeer, 'gobgp4.12'), 14: (openbgp, 'openbgp9.3')}


class Receiver(Node):
    def write(self, text):
        if self.version == 'bird3.4.1':
            lines = [line for line in text.splitlines()
                     if not line.strip().startswith(('long lived ', 'graceful restart time '))]
            text = '\n'.join(lines).replace('graceful restart on;', 'graceful restart off;') + '\n'
        (self.out / f'{self.version}.conf').write_text(text)
        super().write(text)

    def save_log(self):
        (self.out / f'{self.version}.log').write_text(self.exec('test ! -f /log || cat /log'))


def bridge(net):
    # Network creation, not an earlier listing, arbitrates concurrent runs.
    for _ in range(10):
        base = f'10.{secrets.randbelow(256)}.{secrets.randbelow(256)}.'
        prefix = f'2001:db8:{secrets.randbelow(65535)+1:x}::'
        try:
            docker('network', 'create', '--internal', '--ipv6', '--subnet', base + '0/24',
                   '--subnet', prefix + '/64', net)
        except subprocess.CalledProcessError as error:
            if 'overlap' not in error.stderr.lower():
                raise
        else:
            return base, prefix
    raise RuntimeError('no free bridge subnet')


def received(vendor, node):
    if vendor is gopeer:
        # The neighbor-specific command can refuse reads between sessions.
        data = json.loads(node.exec('gobgp global rib -a ipv4 -j'))
        return {prefix for prefix, paths in data.items() if paths}
    return vendor.routes(node)


@contextmanager
def fleet(role, out):
    net = 'restarts-' + uuid4().hex[:12]
    with ExitStack() as stack:
        base, prefix = bridge(net)
        stack.callback(docker, 'network', 'rm', net)
        queries = {}
        for key, (vendor, version) in VERSIONS.items():
            node = Receiver(stack, net, key, base, prefix, vendor.image(version))
            node.version, node.out = version, out
            node.ip, node.server = node.local, node.remote
            node.rr, node.v6 = role == 'rr', False
            node.other, node.asn = 65000, 65000 if node.rr else 65100 + key
            node.password, node.gtsm = '', False
            node.families, node.routes = ['ipv4_unicast', 'ipv6_unicast'], {}
            stack.callback(node.save_log)
            vendor.start(node)
            queries[key] = partial(received, vendor, node)
        yield net, base, queries
