"""Disposable internal links. Only the two binaries come from the host."""

import os
import secrets
import subprocess
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

import bird
import frr
import gopeer

PEERS = {**dict.fromkeys(('race', 'md5', 'ttl'), frr),
         **dict.fromkeys(('global', 'dynamic', 'multi'), gopeer),
         **dict.fromkeys(('scoped', 'interface', 'ao', 'bfd', 'strict'), bird)}
CLI = '/bin/rbgp --addr unix:///state/grpc.sock -j '


def docker(*args, text=None, timeout=12):
    return subprocess.run(['docker', *args], text=True, input=text, capture_output=True,
                          check=True, timeout=timeout).stdout


def shell(node, command, text=None):
    return docker('exec', '-i', node, 'sh', '-ec', command, text=text)


def spawn(node, command):
    docker('exec', '-d', node, 'sh', '-ec', 'echo $$ >/pid; exec > /log 2>&1; ' + command)


def stop(node):
    shell(node, 'p=$(cat /pid); kill -TERM $p; while kill -0 $p 2>/dev/null; do sleep .05; done')


class Lab(ExitStack):
    def __init__(self, kind):
        super().__init__()
        self.kind, self.vendor = kind, PEERS[kind]
        self.net = 'sessions-' + uuid4().hex[:12]
        self.r, self.p = self.net + '-r', self.net + '-p'
        self.asn, self.remote = 4200000001, 4200000099
        self.router = '192.0.2.1'
        self.port = 1179 if kind == 'dynamic' else 179
        self.scoped = kind in ('scoped', 'interface')
        self.v6 = self.scoped or kind == 'global'
        self.bfd = kind in ('strict', 'bfd')
        self.ext = kind != 'bfd'
        self.password = 'first-lab-key' if kind == 'md5' else ''
        self.ttl = kind == 'ttl'
        self.sent, self.received = ('2001:db8:a::/48', '2001:db8:b::/48') if kind == 'global' else (
            '203.0.113.0/24', '198.51.100.0/24')

    def exec(self, command):
        return shell(self.p, command)

    def launch(self, command):
        spawn(self.p, command)

    def write(self, text):
        shell(self.p, 'cat >/lab/peer.conf', text)

    def cli(self, command):
        return shell(self.r, CLI + command)

    def setup(self):
        subnet = f'10.{secrets.randbelow(254) + 1}.{secrets.randbelow(256)}.'
        docker('network', 'create', '--internal', '--ipv6', '--subnet', subnet + '0/24', self.net)
        self.callback(docker, 'network', 'rm', self.net, timeout=60)
        self.local, self.peer, self.guard = (subnet + i for i in '234')
        guard = self.net + '-g'
        binaries = Path(os.getenv('BIN_DIR', Path(__file__).resolve().parents[3] / 'target/debug')).resolve()
        mounts = [x for b in ('rustbgpd', 'rbgp') for x in ('-v', f'{binaries / b}:/bin/{b}:ro')]
        # BIRD binds port zero; RFC 5881 §4 requires 49152–65535.
        ports = ['--sysctl', 'net.ipv4.ip_local_port_range=49152 65535'] if self.bfd else []
        nodes = [(self.r, self.local, bird.IMAGE, mounts), (self.p, self.peer, self.vendor.IMAGE, ports),
                 (guard, self.guard, bird.IMAGE, [])]
        if self.kind == 'multi':
            nodes.append((self.net + '-hop', subnet + '5', bird.IMAGE,
                          ['--sysctl', 'net.ipv4.ip_forward=1', '--sysctl', 'net.ipv4.conf.all.send_redirects=0']))
        for node, ip, image, extra in nodes:
            docker('run', '-d', '--pull=never', '--init', '--user=0', '--network', self.net, '--ip', ip,
                   '--name', node, '--cap-add=NET_ADMIN', '--sysctl', 'net.ipv6.conf.all.disable_ipv6=0',
                   '--memory=384m', '--pids-limit=128', '-e', 'TOKIO_WORKER_THREADS=2', *extra,
                   '--entrypoint', 'sh', image, '-ec', 'mkdir -p /lab; exec sleep infinity')
            self.callback(docker, 'rm', '-f', node, timeout=60)
        guard_target = self.local
        if self.v6:
            prefix = 'fe80::' if self.scoped else '2001:db8:1::'
            self.local, self.peer = prefix + '2', prefix + '3'
            for node, ip in [(self.r, self.local), (self.p, self.peer)]:
                shell(node, f'ip -6 addr flush dev eth0; ip -6 addr add {ip}/64 dev eth0 nodad')
        if self.kind == 'multi':
            self.local, self.peer = '192.0.2.11', '192.0.2.22'
            for node, ip, dst, via in [(self.r, self.local, self.peer, '2'), (self.p, self.peer, self.local, '3')]:
                shell(node, f'ip addr add {ip}/32 dev lo; ip route add {dst} via {subnet}5 src {ip}')
                shell(self.net + '-hop', f'ip route add {ip} via {subnet}{via}')
            shell(guard, f'ip route add {self.local} via {guard_target}')
            guard_target = self.local
        self.target = 'eth0' if self.kind == 'interface' else self.peer + ('%eth0' if self.scoped else '')
        self.bind = [guard_target, self.local] if self.kind == 'global' else [guard_target]
        shell(guard, 'cat >/guard.conf', f'''router id 192.0.2.4;
protocol device {{}}
protocol bgp control {{ local {self.guard} as 64511; neighbor {guard_target} port {self.port} as {self.asn};
 multihop 3; connect retry time 1; connect delay time 0; hold time 9;
 ipv4 {{ import none; export none; }}; }}
''')
        spawn(guard, 'exec bird -f -c /guard.conf -s /guard.sock')
        shell(self.r, 'mkdir -m 700 /state; chmod 700 /lab')

    def start(self, config):
        shell(self.r, 'umask 077; cat >/lab/config.toml', config)
        spawn(self.r, 'exec /bin/rustbgpd /lab/config.toml')
        shell(self.r, 'until test -S /state/grpc.sock; do kill -0 $(cat /pid); sleep .05; done')
        self.cli(f'rib add {self.sent} --next-hop {self.local}')

    def reload(self, config):
        # A replacement socket may already be up before the reload commits.
        # AO selection deliberately stops in awaiting_peer until the next step.
        signal = 'kill -HUP $(cat /pid)' if self.kind == 'ao' else CLI + 'reload --timeout 8'
        shell(self.r, 'umask 077; cat >/lab/config.toml; ' + signal, config)

    def simultaneous(self, config):
        # Hold replies and active opens from the peer until both have dialed.
        shell(self.r, 'tc qdisc add dev eth0 clsact; tc filter add dev eth0 ingress protocol ip '
              f'flower src_ip {self.peer} ip_proto tcp action drop')
        self.vendor.start(self)
        self.start(config)
        for node, dst in [(self.p, self.local), (self.r, self.peer)]:
            shell(node, f"timeout 4 sh -ec 'until ss -Hnt state syn-sent | grep -Fq {dst}:179; do sleep .05; done'")
        shell(self.r, 'tc qdisc del dev eth0 clsact')

    def diagnostics(self):
        for node in (self.r, self.p, self.net + '-g'):
            print(node, shell(node, 'grep -v grpc_authz /log | tail -12')[-2500:])
