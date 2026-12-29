"""Deploy each exchange to rustbgpd, through its documented path, and to BIRD."""

import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess as sp
import time

from rs_config_render_rpki_export import RtrCache
import bird_config
from cases import host
from inputs import context


class Cache(RtrCache):
    offline = False

    def session(self, stream):
        try:
            if not self.offline:
                super().session(stream)
        finally:
            with self.lock:
                self.sessions = [s for s in self.sessions if s[0] is not stream]
            stream.close()

    @staticmethod
    def prefix_pdu(version, announce, roa):
        if len(roa) == 2:
            from aspa2 import aspa_pdu
            return aspa_pdu(version, announce, roa)
        prefix, size, asn = roa
        net = ipaddress.ip_network(prefix)
        addr = net.network_address.packed
        return (struct.pack('!BBHIBBBx', version, net.version, 0, 16 + len(addr),
                            int(announce), net.prefixlen, size)
                + addr + struct.pack('!I', asn))


def run(*args):
    return sp.check_output(args, text=True, timeout=20, stderr=sp.PIPE)


class Lab:
    def __init__(self, root, case, cache):
        self.root = root
        self.cache = cache
        self.roas = None
        self.handle = f'rs{case.v}'
        self.runtime = root / self.handle
        self.runtime.mkdir()
        self.default = None if case.ixp else Path('/var/lib/rustbgpd')
        if self.default:
            self.default.mkdir(exist_ok=True)
        self.addr = f'unix://{self.default or self.runtime}/grpc.sock'
        self.live = self.runtime / 'activation/current'
        self.live.parent.mkdir()
        self.log = (root / 'log').open('w')
        self.processes = []
        self.pidfile = root / 'pid'
        self.bird = root / 'bird.conf'
        self.control = ['/bird/birdc', '-s', root / 'bird.sock']

    def activate(self, c, step):
        folder = self.root / step
        src = self.root / 'input.json'
        rtr = f'127.0.0.1:{self.cache.port}'
        data = context(c, rtr)
        if hasattr(c, 'configure'):
            c.configure(c, data)
        cmd = ['rs-config-render', '--context', src, '--out-dir', folder]
        if c.ixp:
            shared = ['--router-handle', self.handle, '--runtime-state-dir', self.runtime,
                      '--check-with', '/usr/local/bin/rustbgpd']
            cmd += ['--input-format', 'ixp-manager-v2', '--max-prefix-restart-seconds',
                    str(getattr(c, 'restart_seconds', 300)), *shared]
        else:
            cmd += ['--rtr-cache', rtr]
        src.write_text(json.dumps(data))
        run(*cmd)
        if c.ixp:
            locks = self.root / 'host'
            locks.mkdir(exist_ok=True)
            action = self.root / 'activate'
            action.write_text(f'''#!/bin/sh
set -eu
if test -f {self.pidfile}; then
    kill -HUP "$(cat {self.pidfile})"
else
    rustbgpd {self.live}/config.toml </dev/null >>{self.root}/log 2>&1 &
    echo $! >{self.pidfile}
fi
''')
            action.chmod(0o700)
            run('rs-config-render', 'activate', *shared, '--candidate', folder,
                '--state-dir', self.live.parent, '--host-state-dir', locks,
                '--rbgp', '/usr/local/bin/rbgp', '--rbgp-addr', self.addr,
                '--activation-command', action, *(['--initial'] if step == 'initial' else []))
        else:
            run('rustbgpd', '--check', '--strict', folder / 'config.toml')
            link = self.live.with_name('next')
            link.symlink_to(folder)
            link.replace(self.live)
            if step == 'initial':
                self.start('rustbgpd', self.live / 'config.toml')
            else:
                run('rbgp', '-s', self.addr, 'reload')

    def configure(self, c, step):
        records = set(c.aspas.items()) if hasattr(c, 'aspas') else c.roas
        if new_roas := records != self.roas:
            self.roas = records
            self.cache.publish(records)
            self.cache.offline = False
        if step.startswith('action-'):
            c.action(self, c, step)
        elif step != 'rpki':
            self.activate(c, step)
        if new_roas:
            # Limits depend on arrival order: load the objects before any session starts.
            deadline = time.monotonic() + 10
            while self.serial() != len(self.cache.tables) - 1:
                assert time.monotonic() < deadline, 'RPKI data not loaded'
                time.sleep(.02)
        self.bird.write_text(bird_config.render(c))
        if step == 'initial':
            self.start('/bird/bird', '-d', '-c', self.bird, *self.control[1:])
        else:
            result = run(*self.control, 'configure')
            assert 'Reconfigured' in result or 'Reconfiguration in progress' in result, result
            # Static validation data can change without changing the route.
            # ASPA also gates export of paths accepted on permissive sessions.
            run(*self.control, 'reload in all')
            if hasattr(c, 'aspas'):
                run(*self.control, 'reload out all')

    def serial(self):
        try:
            caches = json.loads(run('rbgp', '-s', self.addr, '-j', 'rpki', 'caches'))['caches']
            return caches[0]['accepted']['serial']
        except (sp.CalledProcessError, TypeError):
            return None  # not started, or no End of Data yet

    def best(self, c):
        rows = json.loads(run('rbgp', '-s', self.addr, '-j', 'rib'))
        rust = {(r['peer_address'], r['prefix']) for r in rows}
        members = {host(m.ip): m.ip for m in c.members}
        bird = {(members[n], net) for net, n in
                re.findall(r'(?m)^([0-9a-f.:]+/\d+)\s+\S+\s+\[m(\d+) ',
                           run(*self.control, 'show route primary'))}
        return rust, bird

    def start(self, *args):
        self.processes.append(sp.Popen(args, stdout=self.log, stderr=sp.STDOUT))

    def close(self):
        if self.pidfile.exists():
            try:
                pid = int(self.pidfile.read_text())
                os.kill(pid, signal.SIGTERM)
                while True:
                    os.kill(pid, 0)
                    time.sleep(.02)
            except ProcessLookupError:
                pass
        self.log.close()
        for proc in self.processes:
            end = (self.root / 'log').stat().st_size
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except sp.TimeoutExpired:
                print('STOP TOO SLOW', (self.root / 'log').read_text()[end:], sep='\n')
                raise
            finally:
                proc.kill()  # the next exchange needs the port
