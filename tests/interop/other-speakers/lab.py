"""Shared Docker lab for the other-speakers interop checks."""
import json
import os
import random
import re
import subprocess
import time
from pathlib import Path
from shlex import quote
from uuid import uuid4

import images

HERE = Path(__file__).resolve().parent
BIN = Path(os.environ.get('BIN_DIR', HERE.parents[2] / 'target/debug')).resolve()
BASE = 'python@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d'
CLI = 'rbgp --addr unix:///state/grpc.sock -j '


def toml_string(value):
    # TOML rejects UTF-16 surrogate escapes and literal DEL.
    return json.dumps(value, ensure_ascii=False).replace('\x7f', r'\u007f')


def docker(*args, text=None):
    return subprocess.run(['docker', *args], input=text, text=True, capture_output=True,
                          timeout=360 if args[0] in ('rm', 'run', 'network', 'build', 'pull') else 90,
                          check=True).stdout


class Node:
    def __init__(self, stack, net, n, subnet, prefix, image, mounts=(), extra=(), mgmt=False):
        self.name = net + '-' + str(n)
        images.ensure(image)
        self.local, self.local6 = subnet + str(n), prefix + str(n)
        self.remote, self.remote6 = subnet + '2', prefix + '2'
        self.net = net
        if mgmt:
            mgmt_net = 'os-mgmt-' + uuid4().hex[:8]
            docker('network', 'create', '--internal', mgmt_net)
            stack.callback(docker, 'network', 'rm', mgmt_net)
            docker('run', '-d', '--init', '--name', self.name, '--network', mgmt_net, '--user=0',
                   '--cap-add=NET_ADMIN', '--memory=768m', '--pids-limit=192',
                   '-e', 'TOKIO_WORKER_THREADS=2', *extra, *mounts,
                   '--entrypoint', 'sh', image, '-ec', 'mkdir -p /lab; exec sleep infinity')
            docker('network', 'connect', '--ip', self.local, '--ip6', self.local6, net, self.name)
        else:
            docker('run', '-d', '--init', '--name', self.name, '--network', net, '--user=0',
                   '--ip', self.local, '--ip6', self.local6, '--cap-add=NET_ADMIN', '--memory=512m',
                   '--pids-limit=128', '-e', 'TOKIO_WORKER_THREADS=2', *extra, *mounts,
                   '--entrypoint', 'sh', image, '-ec', 'mkdir -p /lab; exec sleep infinity')
        stack.callback(docker, 'rm', '-f', self.name)
        self.shell = subprocess.Popen(['docker', 'exec', '-i', self.name, 'sh'], text=True,
                                      errors='replace', stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT)
        stack.callback(self.shell.wait, timeout=10)
        stack.callback(self.shell.stdin.close)

    def exec(self, cmd, text=None):
        marker = uuid4().hex
        self.shell.stdin.write(f"printf %s {quote(text or '')} | sh -ec {quote(cmd)}; echo {marker}$?\n")
        self.shell.stdin.flush()
        lines = []
        for line in self.shell.stdout:
            if marker in line:
                last, status = line.rsplit(marker, 1)
                output = ''.join(lines) + last
                if int(status):
                    raise subprocess.CalledProcessError(int(status), cmd, output)
                return output
            lines.append(line)
        raise RuntimeError(f'{self.name}: shell exited during {cmd}')

    def write(self, text, path='/lab/peer.conf'):
        self.exec(f'umask 077; cat >{path}', text)

    def launch(self, cmd):
        docker('exec', '-d', self.name, 'sh', '-ec', 'echo $$ >/pid; exec >>/log 2>&1; ' + cmd)

    def stop(self):
        self.exec('test -f /pid || exit 0; p=$(cat /pid); kill -TERM $p 2>/dev/null || true; '
                  'while kill -0 $p 2>/dev/null; do sleep .05; done')

    def cli(self, cmd):
        return self.exec(CLI + cmd)

    def start_rustbgpd(self):
        self.launch('exec rustbgpd /lab/peer.conf')
        self.exec('until test -S /state/grpc.sock; do kill -0 $(cat /pid); sleep .05; done')


def network(stack, label, dual=False):
    net = 'os-' + label + '-' + uuid4().hex[:8]
    subnet = f'10.{random.randrange(1,255)}.{random.randrange(256)}.'
    prefix = f'2001:db8:{random.randrange(1,65536):x}::'
    docker('network', 'create', '--internal', '--ipv6', '--subnet', subnet + '0/24',
           '--subnet', prefix + '/64', net)
    stack.callback(docker, 'network', 'rm', net)
    mounts = [arg for name in ('rustbgpd', 'rbgp') for arg in ('-v', f'{BIN/name}:/bin/{name}:ro')]
    mounts += ['-v', f'{HERE}/wire.py:/wire.py:ro']
    mounts += ['-v', '/usr/sbin/ethtool:/usr/sbin/ethtool:ro',
               '-v', '/lib/x86_64-linux-gnu/libmnl.so.0:/usr/lib/x86_64-linux-gnu/libmnl.so.0:ro']
    r = Node(stack, net, 2, subnet, prefix, BASE, mounts)
    r.exec('ethtool -K eth0 tx off rx off >/dev/null 2>&1 || true')
    return net, subnet, prefix, r


def rustbgpd_config(peers, denied=(), limit=0, role='rs', peers_open=False, add_path=True, graceful_restart=True):
    a = peers[0]
    ap_line = 'add_path = { receive = true, send = true, send_max = 4 }\n' if add_path else ''
    text = f'''config_epoch = 2
[global]
ebgp_requires_policy = true
asn = {a.other}
router_id = "{a.remote}"
listen_port = 179
runtime_state_dir = "/state"
'''
    if role == 'rr':
        text += 'cluster_id = "192.0.2.99"\n'
    text += '''[global.telemetry]
log_format = "text"
[policy.definitions.allow]
default_action = "permit"
[policy.definitions.filter]
default_action = "permit"
'''
    for prefix in sorted(denied):
        text += f'[[policy.definitions.filter.statements]]\nprefix = "{prefix}"\naction = "deny"\n'
    if peers_open:
        x = peers[0]
        group = f'''[peer_groups.lab]
hold_time = 30
families = {json.dumps(x.families)}
import_policy_chain = ["allow"]
export_policy_chain = ["filter"]
graceful_restart = {str(graceful_restart).lower()}
gr_restart_time = 10
llgr_stale_time = 30
{ap_line}ttl_security = {str(x.gtsm).lower()}
'''
        if x.password:
            group += f'md5_password = {toml_string(x.password)}\n'
        if role == 'rs':
            group += 'route_reflector_client = false\nroute_server_client = true\nrole = "route_server"\n'
            group += f'local_ipv6_nexthop = "{x.remote6}"\n'
        elif role == 'rr':
            group += 'route_reflector_client = true\n'
        elif role == 'plain':
            group += 'route_server_client = false\n'
            group += f'local_ipv6_nexthop = "{x.remote6}"\n'
        if limit:
            family = 'ipv4_unicast' if 'ipv4_unicast' in x.families else x.families[0]
            group += f'max_prefixes_{family} = {limit}\n'
        text += group
        for x in peers:
            host_bits = 128 if ':' in x.ip else 32
            text += f'''[[dynamic_neighbors]]
prefix = "{x.ip}/{host_bits}"
peer_group = "lab"
remote_asn = {x.asn}
'''
        return text
    for x in peers:
        text += f'''[[neighbors]]
address = "{x.ip}"
remote_asn = {x.asn}
hold_time = 30
families = {json.dumps(x.families)}
import_policy_chain = ["allow"]
export_policy_chain = ["filter"]
graceful_restart = {str(graceful_restart).lower()}
gr_restart_time = 10
llgr_stale_time = 30
{ap_line}ttl_security = {str(x.gtsm).lower()}
'''
        if x.password:
            text += f'md5_password = {toml_string(x.password)}\n'
        if role == 'rs':
            text += 'route_reflector_client = false\nroute_server_client = true\nrole = "route_server"\n'
            text += f'local_ipv6_nexthop = "{x.remote6}"\n'
        elif role == 'rr':
            text += 'route_reflector_client = true\n'
        elif role == 'plain':
            text += 'route_server_client = false\n'
            text += f'local_ipv6_nexthop = "{x.remote6}"\n'
        if limit and x is a:
            family = 'ipv4_unicast' if 'ipv4_unicast' in x.families else x.families[0]
            text += f'max_prefixes_{family} = {limit}\n'
    return text


def same(label, got, want):
    assert got == want, (label, len(got), len(want), sorted(want - got)[:5], sorted(got - want)[:5])


def settle(probe, seconds=24):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return probe()
        except (AssertionError, subprocess.CalledProcessError, json.JSONDecodeError, KeyError) as err:
            last = err
            time.sleep(.1)
    raise last


def neighbor(r, x):
    return json.loads(r.cli('neighbor ' + x.ip))


def established(r, x):
    state = neighbor(r, x)
    assert state['state'] == 'Established', state
    return state['negotiated_session']


def rib(r):
    return json.loads(r.cli('rib'))


def advertised(r, peer):
    return json.loads(r.cli('rib advertised ' + peer.ip))


def dump_logs(nodes):
    for node in nodes:
        try:
            log = node.exec('test ! -f /log || cat /log; test ! -f /rtr/run/logs/freertr.log || tail -120 /rtr/run/logs/freertr.log')
        except Exception as err:
            print(node.name, 'log unavailable', err)
            continue
        print('LOG', node.name)
        lines = [line for line in log.splitlines() if re.search(
            'warn|error|notification|fail|cease|established|down|closed', line, re.I)]
        print('\n'.join(lines[-40:]) if lines else log[-1200:])
