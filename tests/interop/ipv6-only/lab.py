"""Docker bridge with no IPv4 allocation, optionally without 127.0.0.1."""
import os
import secrets
import subprocess
import time
from ipaddress import IPv6Address
from pathlib import Path

BIN = Path(os.environ.get('BIN_DIR', Path(__file__).resolve().parents[3] / 'target/debug')).resolve()
PYTHON = 'python:3-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d'
ALPINE = 'alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f'


def docker(*args, check=True, **kwargs):
    result = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=45, **kwargs)
    if check and result.returncode:
        raise RuntimeError(f'{args}: {result.stdout} {result.stderr}')
    return result


def wait_for(what, predicate, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.25)
    raise AssertionError(f'timed out waiting for {what}')


class Lab:
    def __init__(self, strict):
        self.strict = strict
        token = secrets.token_hex(5)
        self.network = 'v6-' + token
        self.prefix = f'fd{token[:2]}:{int(token[2:6], 16):x}:{int(token[6:], 16):x}:1'
        self.nodes = []

    def __enter__(self):
        docker('network', 'create', '--ipv4=false', '--ipv6', '--subnet', self.prefix + '::/64', self.network)
        return self

    def __exit__(self, *exc):
        if self.nodes:
            docker('rm', '-f', *self.nodes, check=False)
        docker('network', 'rm', self.network)

    def ip(self, number):
        return f'{self.prefix}::{number}'

    def link_local(self, node):
        def ready():
            for line in self.run(node, 'cat', '/proc/net/if_inet6').splitlines():
                address, _, _, _, flags, device = line.split()
                ip = IPv6Address(int(address, 16))
                # Wait for duplicate address detection to finish (IFA_F_TENTATIVE).
                if device == 'eth0' and ip.is_link_local and not int(flags, 16) & 0x40:
                    return str(ip)
            return None

        return wait_for(f'{node} link-local address', ready)

    def name(self, node):
        return self.network + '-' + node

    def start(self, node, number, image=PYTHON, args=()):
        name = self.name(node)
        mounts = []
        for binary in ('rustbgpd', 'rbgp'):
            mounts.extend(['--mount', f'type=bind,source={BIN / binary},target=/bin/{binary},readonly'])
        docker('run', '-d', '--name', name, '--network', self.network, '--ip6', self.ip(number),
               '--cap-add', 'NET_ADMIN', '--user', '0', *mounts, *args, '--entrypoint', 'sh',
               image, '-c', 'exec sleep 3600')
        self.nodes.append(name)
        # Peer images need not include iproute2. Inspect the actual network namespace.
        script = 'set -e; '
        if self.strict:
            script += 'ip -4 addr flush dev lo; '
        addresses = docker('run', '--rm', '--name', name + '-ip', '--network', 'container:' + name,
                           '--cap-add', 'NET_ADMIN',
                           ALPINE, 'sh', '-c', script + 'ip -4 -o addr show').stdout.splitlines()
        expected = not addresses if self.strict else len(addresses) == 1 and ' lo ' in addresses[0]
        if not expected:
            raise RuntimeError(f'{name}: unexpected IPv4 addresses: {addresses}')
        return name

    def exec(self, node, *argv, detach=False, check=True):
        return docker('exec', *(['-d'] if detach else []), self.name(node), *argv, check=check)

    def run(self, node, *argv, check=True):
        return self.exec(node, *argv, check=check).stdout

    def put(self, node, path, text):
        docker('exec', '-i', self.name(node), 'sh', '-c', 'cat > "$1"', 'sh', path, input=text)
