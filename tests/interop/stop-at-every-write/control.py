"""Control one daemon. Keep logs and the fault channel outside its disk image."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Thread
import time

import grpc
import rustbgpd_pb2_grpc as rpc

from power import snapshot


class Lab:
    boot = stopping = armed = hit = cleaned = recorded = unseen = False
    process = channel = failure = None
    ok = None

    def __init__(self, work, args, name, mode, n):
        self.name, self.mode, self.n = name, mode, n
        self.events, self.changes = [], []
        self.root = work / 'image'
        self.root.mkdir(0o700)
        self.state = self.root / 'state'
        self.state.mkdir(0o700)
        self.path = self.root / 'config.toml'
        self.path.write_text(f'''[global]
asn = 64512
router_id = "192.0.2.1"
listen_addresses = ["127.0.0.1"]
listen_port = 0
runtime_state_dir = "{self.state}"
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:0"
''')
        self.addr = f'unix://{self.state}/grpc.sock'
        self.args, self.log = args, work / 'daemon.log'
        self.env = dict(os.environ, TOKIO_WORKER_THREADS='2', RUST_LOG='info')

    def control(self, sock):
        published = False
        stage = None
        handles = {}
        unlinked = {}
        with sock:
            try:
                while packet := sock.recv(8192):
                    op, path = packet.decode().split(' ', 1)
                    path = Path(os.path.normpath(path))
                    active = self.armed and path.is_relative_to(self.root) and path.name != 'grpc.sock'
                    if self.name == 'upgrade':
                        active &= path.name in ('fib-owned.json', 'fib-owned.json.stale', 'gr-restart.toml')
                    if self.name == 'revert' and self.cleaned:
                        active = False
                    if active:
                        if not self.events and self.mode == 'trace':
                            self.initial = snapshot(self.root, handles)
                        self.events.append((op, path.relative_to(self.root)))
                        if len(self.events) == self.n:
                            self.hit = True
                            if self.mode != 'after':
                                sock.send(b'f' if self.mode == 'error' else b'x')
                                continue
                    sock.send(b'.')
                    result = sock.recv(1)
                    if not result:
                        return
                    if active and self.mode == 'trace':
                        anonymous = None
                        if op == 'delete' and result == b'+':
                            previous = self.changes[-1][2] if self.changes else self.initial
                            unlinked[str(path) + ' (deleted)'] = previous[path]
                        if op in ('write', 'sync') and str(path) in unlinked:
                            node = unlinked[str(path)]
                            fd = handles[node.inode].fileno()
                            anonymous = node._replace(data=os.pread(fd, os.fstat(fd).st_size, 0))
                        image = snapshot(self.root, handles)
                        self.changes.append((op if result == b'+' else 'failed', path, image, anonymous))
                    # Readiness can precede boot recording. Each fresh fixture
                    # adds a row, whose final directory sync ends that writer.
                    if not self.armed and path.parent == self.state / 'config-history' and op == 'rename':
                        published = result == b'+'
                    if not self.armed and path.parent == self.state / 'config-history' and op in ('create', 'delete'):
                        stage = path if op == 'create' else None
                    if not self.armed and op == 'sync' and path == self.state / 'config-history':
                        if published:
                            self.recorded = result == b'+'
                        elif stage and not stage.exists():
                            self.unseen = True  # Its rename did not pass through the library.
                    sock.send(b'x' if self.hit and self.mode == 'after' else b'.')
                    if (active and op == 'sync' and len(self.events) > 1
                            and self.events[-2] in (('delete', Path('state/commit-confirm-v3-prior.cleanup')),
                                                    ('delete', Path('state/commit-confirm-v3-prior.toml')))):
                        self.cleaned = True
            except (ConnectionResetError, BrokenPipeError) as e:
                if self.armed and not self.hit:
                    self.failure = e
            except Exception as e:
                self.failure = e
            finally:
                for handle in handles.values():
                    handle.close()

    def logs(self):
        return self.log.read_text(errors='replace')

    def until(self, probe, timeout=5):
        assert self.process
        end = time.monotonic() + timeout
        while not (value := probe()):
            if self.process.poll() is not None:
                raise ChildProcessError(self.process.returncode, self.logs()[-1500:])
            if time.monotonic() >= end:
                raise TimeoutError(self.logs()[-1000:])
            time.sleep(.003)
        return value

    def start(self, clean=False):
        env = self.env.copy()
        fds = ()
        self.thread = None
        if not clean:
            sock, peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
            self.thread = Thread(target=self.control, args=(sock,))
            env.update(LD_PRELOAD=str(self.args.library), CUT_ROOT=str(self.root), CUT_FD=str(peer.fileno()))
            fds = (peer.fileno(),)
        with self.log.open('w') as log:
            self.process = subprocess.Popen([self.args.bin / 'rustbgpd', self.path], env=env,
                                            stdout=log, stderr=log, pass_fds=fds)
        if not clean:
            peer.close()
            self.thread.start()
        def ready():
            s = self.logs()
            if 'rustbgpd ready:' in s and 'BGP listener bound' in s:
                return s
        text = self.until(ready)
        if not clean and not self.boot:
            self.until(lambda: self.recorded or self.unseen)
            if self.unseen:
                sys.exit("the daemon renames files without libc: it was built without "
                         "RUSTFLAGS='--cfg rustix_use_libc' (see README.md)")
        bound = next(json.loads(line)['fields'] for line in text.splitlines() if 'BGP listener bound' in line)
        self.port = int(bound['addr'].split(':')[-1])
        self.channel = grpc.insecure_channel(self.addr, options=[('grpc.default_authority', 'localhost'),
                                                                 ('grpc.use_local_subchannel_pool', 1)])

    def service(self, name):
        return getattr(rpc, name + 'ServiceStub')(self.channel)

    def cli(self, *args):
        cmd = [self.args.bin / 'rbgp', '-s', self.addr, '-j']
        if (self.root / 'token').exists():
            cmd.extend(['--token-file', self.root / 'token'])
        p = subprocess.run([*cmd, *args], env=self.env, cwd=self.root.parent,
                           capture_output=True, text=True, timeout=10)
        if p.returncode and not (args[0] == 'doctor' and p.returncode == 2):
            raise subprocess.CalledProcessError(p.returncode, p.args, p.stdout, p.stderr)
        return json.loads(p.stdout)

    def close(self):
        if self.channel:
            self.channel.close()
            self.channel = None
        if self.process:
            self.process.kill()
            self.process.wait(timeout=3)
            if self.thread:
                self.thread.join(timeout=3)
                assert not self.thread.is_alive()
            if self.failure:
                raise self.failure
