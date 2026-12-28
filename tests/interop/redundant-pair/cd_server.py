"""Daemon lifecycle and a separate, restartable controller for each speaker."""

import json
import secrets
import select
import subprocess
import sys
import threading
import time
from pathlib import Path

from flow import Controller
from flow_neighbors import CONTROLLERS, NEIGHBORS, docker, wait_for

EDGES = dict(NEIGHBORS[:3], wire='10.231.142.1')


class Speaker(Controller):
    def __init__(self, stack, net, slot, args):
        super().__init__(stack, net, slot, CONTROLLERS[slot], args.bin, args.out)
        self.node.exec('chmod 700 /lab')
        if slot == 'b':
            docker('cp', str(args.previous), self.node.name + ':/usr/local/bin/previous')
        self.credential()
        self.cli_lock = threading.Lock()
        self.child = None
        stack.callback(self.close)
        self.file = args.out / f'wanted-{slot}.json'
        self.file.write_text('{}')

    def cli_raw(self, *args):
        # Limit recovery and operator deletion share Node's single shell.
        # Each command must consume its own reply and end marker.
        with self.cli_lock:
            return super().cli_raw(*args)

    def credential(self):
        self.token = secrets.token_hex(24)
        self.node.exec('umask 077; cat >/lab/new && mv /lab/new /lab/token', self.token)

    def config(self, deny=False):
        text = f'''config_epoch = 2
[global]
asn = 64512
router_id = "{self.ip}"
listen_addresses = ["{self.ip}"]
listen_port = 179
runtime_state_dir = "/state"
[global.telemetry]
log_format = "json"
[global.telemetry.grpc_tcp]
address = "{self.ip}:50051"
token_file = "/lab/token"
principal = "controller"
[security.grpc.roles]
controller = "operator"
[policy]
import_chain = ["reject"]
[policy.definitions.reject]
default_action = "deny"
[policy.definitions.border]
default_action = "permit"
[[policy.definitions.border.statements]]
match_community = ["64512:{1 if deny else 999}"]
action = "deny"
'''
        for name, ip in EDGES.items():
            text += f'''[[neighbors]]
address = "{ip}"
remote_asn = 64512
hold_time = 30
families = ["ipv4_flowspec", "ipv6_flowspec", "ipv4_unicast", "ipv6_unicast"]
local_ipv6_nexthop = "{self.node.local6}"
graceful_restart = true
gr_restart_time = 10
'''
            if name == 'bird':
                text += 'export_policy_chain = ["border"]\n'
        return text

    def close(self):
        if self.child:
            self.child.stdin.close()
            self.child.wait(timeout=10)
            self.child.stdout.close()
        (self.log_dir / f'daemon-{self.slot}.log').write_text(self.log())

    def command(self, op, **args):
        print(json.dumps([op, args]), file=self.child.stdin, flush=True)
        if not select.select([self.child.stdout], [], [], 30)[0]:
            raise TimeoutError((self.slot, op))
        answer = self.child.stdout.readline()
        if not answer:
            raise RuntimeError((self.slot, op, self.child.wait(timeout=5)))
        return json.loads(answer)

    def connect(self):
        if not self.child:
            self.child = subprocess.Popen([sys.executable, '-B', Path(__file__).with_name('cd_client.py'),
                                           self.log_dir, self.slot, self.ip], text=True,
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        return self.command('connect', token=self.token)

    def start(self, binary='rustbgpd'):
        self.node.launch(f'exec {binary} /lab/peer.conf')
        wait_for(self.ready, label=f'{binary} health')
        self.started = True
        return self.connect()

    def established(self):
        peers = self.neighbors()
        return all(peers[ip]['state'] == 'Established' for ip in EDGES.values())

    def check(self):
        wait_for(self.established, 40, label=f'{self.slot} sessions')
        def matches():
            diff = self.command('check', peers=list(EDGES.values()))
            if diff:
                raise AssertionError((self.slot, diff))
            return True
        wait_for(matches, label=f'{self.slot} listings and watch')

    def inject(self, wanted, event, point, key):
        starts = self.command('reconcile', wanted=wanted, stop=point if event == 'stop' else 0,
                              cut=point if event == 'cut' else 0, duplicate=key if event == 'duplicate' else '')
        if event == 'stop':
            self.child.kill()
            assert self.child.wait(timeout=5) == -9
            self.child.stdin.close()
            self.child.stdout.close()
            self.child = None
            starts = starts['paused'] | self.connect()
        elif event == 'operator':
            result = self.cli('flowspec', 'delete', '-a', 'ipv4_flowspec', '--match',
                              'dest=' + key.split()[1], '--owner', 'mitigation-a')
            assert result['outcome'] == 'deleted', result
            repaired = self.command('reconcile')
            assert set(repaired) == {key}, repaired
        return starts

    def maintain(self, event, filtered, replayed):
        if event in ('planned', 'kill', 'upgrade'):
            versions = ('previous', 'rustbgpd') * 2 if event == 'upgrade' else ('rustbgpd',)
            for binary in versions:
                self.stop('KILL' if event == 'kill' else 'TERM', prepare=event == 'planned')
                starts = self.start(binary)
                self.check()
                replayed(binary, starts)
        elif event == 'token':
            self.credential()
            self.node.cli('reload --timeout 15')
            assert self.command('rotate', token=self.token) == json.loads(self.file.read_text())
        elif event == 'reload':
            self.node.write(self.config(True))
            self.node.cli('reload --timeout 15')
            filtered()
            self.node.write(self.config())
            self.node.cli('reload --timeout 15')
        else:
            assert event == 'expire'
            self.node.exec('umask 077; cat >/lab/change.toml', self.config(True))
            plan = json.loads(self.node.cli('config plan /lab/change.toml || test $? = 2'))
            handle = f'cd-{time.time_ns()}'
            reply = self.cli('config', 'apply', '/lab/change.toml', '--confirm-id', handle,
                             '--confirm-timeout', '2', '--plan-token', plan['plan_token'],
                             '--expected-runtime-snapshot-token', plan['runtime_snapshot_token'])
            assert reply['confirmation']['status'] == 'pending', reply
            filtered()

            def reverted():
                receipt = self.cli('config', 'status')['confirmation']
                return receipt['confirm_id'] == handle and receipt['status'] == 'auto_reverted'
            wait_for(reverted, label='matching automatic revert')
