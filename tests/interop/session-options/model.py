"""Desired settings are independent of both speakers' operational reports."""

import json
import subprocess
from pathlib import Path
from shlex import quote

from lab import shell, stop


class Model:
    def __init__(self, lab):
        self.l = lab
        self.key, self.gtsm = lab.password, lab.ttl
        self.address, self.remote = lab.peer, lab.remote
        self.present = self.enabled = True
        self.drained = self.cut = self.frozen = self.bfd_down = self.bgp_down = False
        self.iface = 'eth0'
        self.cold = False
        self.listening = lab.kind != 'global'
        self.hold, self.generation = 9, 1

    @property
    def up(self):
        l = self.l
        return (self.present and self.enabled and self.listening and self.address == l.peer and self.iface == 'eth0'
                and self.remote == l.remote and self.key == l.password and self.gtsm == l.ttl
                and not (self.cut or self.frozen or self.bgp_down)
                and (not self.bfd_down or (self.cold and l.kind == 'bfd')))

    def config(self):
        l = self.l
        bind = f'listen_addresses = {json.dumps(l.bind)}' if l.kind in ('multi', 'global') else ''
        text = f'''[global]
asn = {l.asn}
router_id = "{l.router}"
listen_port = {l.port}
runtime_state_dir = "/state"
ebgp_requires_policy = false
{bind}
[global.telemetry]
log_format = "text"
prometheus_addr = "127.0.0.1:9179"
[[bfd_profiles]]
name = "fast"
min_tx_interval = 300
min_rx_interval = 300
multiplier = 3
[[neighbors]]
address = "{l.guard}"
remote_asn = 64511
hold_time = 9
[peer_groups.edge]
hold_time = {self.hold}
send_hold_time = 25
gr_restart_time = 17
gr_peer_restart_time_max = 13
families = {json.dumps(['ipv4_unicast', 'ipv6_unicast'] if l.scoped else ['ipv6_unicast' if l.v6 else 'ipv4_unicast'])}
ttl_security = {str(self.gtsm).lower()}
'''
        if self.key:
            text += f'md5_password = "{self.key}"\n'
        if not self.present:
            return text
        if l.kind == 'dynamic':
            text += f'[[dynamic_neighbors]]\nprefix = "{l.peer}/32"\n'
        else:
            text += '[[neighbors]]\n'
            if l.kind != 'interface':
                text += f'address = "{self.address}"\n'
            if l.scoped:
                text += f'interface = "{self.iface}"\nlink_local_next_hop = true\n'
        text += f'remote_asn = {self.remote}\npeer_group = "edge"\n'
        if l.bfd:
            text += 'bfd = { profile = "fast", strict = ' + str(l.kind == 'strict').lower() + ' }\n'
        if l.kind == 'ao':
            suffix = ('', '-successor', '-selection', '-deletion')[self.generation - 1]
            fixture = Path(__file__).resolve().parents[1] / 'configs' / f'rustbgpd-m43-tcp-ao{suffix}.toml'
            text += 'tcp_ao =' + fixture.read_text().split('tcp_ao =')[1].split('[security.grpc]')[0]
        return text

    def transaction(self, op):
        l = self.l
        if op == 'reject-plan':
            if l.kind == 'ttl':
                candidate = self.config().replace(f'ttl_security = {str(self.gtsm).lower()}',
                                                  f'ttl_security = {str(not self.gtsm).lower()}')
            else:
                candidate = self.config().replace(f'md5_password = "{self.key}"\n', '')
        else:
            self.hold = 12
            candidate = self.config()
        shell(l.r, 'cat >/lab/new.toml', candidate)
        try:
            result = l.cli('config plan /lab/new.toml')
        except subprocess.CalledProcessError as exc:
            if exc.returncode != (3 if op == 'reject-plan' else 2):
                raise
            result = exc.stdout
        plan = json.loads(result)
        apply = 'config apply /lab/new.toml --expected-runtime-snapshot-token ' + quote(plan['runtime_snapshot_token'])
        if op == 'reject-plan':
            assert plan['status'] == 'rejected' and 'listener MD5/GTSM' in str(plan['unsupported_sections']), plan
            self.refused(apply, 'listener MD5/GTSM')
        else:
            assert plan['status'] == 'committable', plan
            ttl = 4 if op == 'window' else 60
            l.cli(f'{apply} --plan-token {quote(plan["plan_token"])} --confirm-id probe --confirm-timeout {ttl}')

    def refused(self, command, reason):
        try:
            self.l.cli(command)
        except subprocess.CalledProcessError as exc:
            assert reason.lower() in (exc.stdout + exc.stderr).lower(), (exc.stdout, exc.stderr)
        else:
            raise AssertionError(('unexpected success', command))

    def action(self, op):
        l = self.l
        if op in ('disable', 'enable', 'reset', 'refresh-in', 'refresh-out', 'delete', 'add'):
            args = f' --remote-asn {l.remote} --peer-group edge' if op == 'add' else ''
            l.cli(f'neighbor {l.target} {op}{args}')
            if op in ('disable', 'enable'):
                self.enabled = op == 'enable'
            if op in ('delete', 'add'):
                self.present = op == 'add'
        elif op in ('drain', 'clear'):
            self.drained = op == 'drain'
            l.cli('gshut --neighbor ' + l.target + ('' if self.drained else ' --clear'))
        elif op in ('freeze', 'resume'):
            self.frozen = op == 'freeze'
            l.exec('kill -' + ('STOP' if self.frozen else 'CONT') + ' $(cat /pid)')
        elif op in ('cut', 'restore', 'delay', 'clean', 'bfd-off', 'bfd-on', 'bgp-off', 'bgp-on'):
            self.cut, self.bfd_down, self.bgp_down = op == 'cut', op == 'bfd-off', op == 'bgp-off'
            if op in ('cut', 'restore'):
                shell(l.net + '-hop', 'tc qdisc ' + ('add dev eth0 root netem loss 100%' if self.cut else 'del dev eth0 root'))
            elif op == 'delay':
                l.exec('tc qdisc add dev eth0 root netem delay 35ms loss 3%')
                l.cli(f'neighbor {l.target} refresh-in')
            elif self.bfd_down or self.bgp_down:
                rules = ['udp dst_port 3784'] if self.bfd_down else ['tcp src_port 179', 'tcp dst_port 179']
                l.exec('tc qdisc add dev eth0 clsact; ' + '; '.join(
                    'tc filter add dev eth0 egress protocol ip flower ip_proto ' + r + ' action drop' for r in rules))
            else:
                l.exec('tc qdisc del dev eth0 ' + ('clsact' if op.endswith('-on') else 'root'))
                self.cold = False
        elif op in ('restart-peer', 'listen'):
            if op == 'restart-peer':
                stop(l.p)
            l.vendor.start(l)
            self.listening = True
        elif op in ('restart', 'identifier', 'race'):
            stop(l.r)
            if op == 'identifier':
                l.router = '192.0.2.7'
            if op == 'race':
                stop(l.p)
                l.simultaneous(self.config())
            else:
                l.start(self.config())
        elif op in ('apply', 'window', 'reject-plan'):
            self.transaction(op)
        elif op in ('abort', 'expire'):
            if op == 'abort':
                l.cli('config abort probe')
            self.hold = 9
        elif op == 'reject-delete':
            self.refused(f'neighbor {l.target} delete', 'SIGHUP')
        elif op == 'unbound-enable':
            self.refused(f'neighbor {l.target} enable', 'no bound address')
        elif op == 'reject-api':
            shell(l.r, 'cat >/lab/edit.json', json.dumps({'ttl_security': not self.gtsm}))
            self.refused('peer-group set edge --from-file /lab/edit.json', 'SIGHUP')
        elif op in ('match', 'secure'):
            l.password, l.ttl = self.key, self.gtsm
            l.vendor.protect(l)
        elif op == 'switch':
            l.vendor.select(l)
        else:
            if op in ('key', 'unsigned', 'signed'):
                self.key = {'key': 'second-lab-key', 'unsigned': '', 'signed': 'first-lab-key'}[op]
            elif op == 'ordinary':
                self.gtsm = l.ttl = False
                l.vendor.protect(l)
            elif op == 'gate':
                self.gtsm = True
            elif op in ('append', 'select', 'retire'):
                self.generation += 1
            elif op in ('remove', 'return'):
                self.present = op == 'return'
                self.enabled = True
            elif op in ('bad-as', 'correct-as'):
                self.remote = l.remote + int(op == 'bad-as')
            elif op in ('move', 'back'):
                self.address = '192.0.2.77' if op == 'move' else l.peer
            elif op in ('unbind', 'bind'):
                if op == 'unbind':
                    shell(l.r, 'ip link add spare type dummy; ip link set spare up')
                self.iface = 'spare' if op == 'unbind' else 'eth0'
            else:
                raise ValueError(op)
            l.reload(self.config())
