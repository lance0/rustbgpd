"""Run beside the daemon, outside its clock and descriptor limits."""

import contextlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess

import disk
import network
import process


shared = Path('/run/lab')
config = Path('/state/config.toml')
log = Path('/tmp/daemon.log')
uid = 65534


def limits(**values):
    with open('/generated/request', 'w') as f:
        print(*(f'--{k.replace("_", "-")}={v}' for k, v in values.items()), file=f)
    with open('/generated/reply') as f:
        assert f.readline().strip() == 'ok', values


def start():
    with log.open('ab') as out:
        return subprocess.Popen(['rustbgpd', str(config)], user=uid, group=uid, extra_groups=[],
                                env=dict(os.environ, LD_PRELOAD='/generated/fault.so'),
                                stdout=out, stderr=subprocess.STDOUT)


def sample(child):
    assert child.poll() is None, child.returncode
    root = Path(f'/proc/{child.pid}')
    return [len(list((root / kind).iterdir())) for kind in ('fd', 'task')] + [
        int((root / 'statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')]


def clock(seconds):
    fd = os.open(shared / 'offset', os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        os.pwrite(fd, struct.pack('i', seconds), 0)
    finally:
        os.close(fd)


def new_lines(offset):
    # The daemon can be writing. Leave an incomplete last line for the next read.
    with log.open('rb') as f:
        f.seek(offset)
        data = f.read()
    data = data[:data.rfind(b'\n') + 1]
    return data.decode(), offset + len(data)


def serve(conn):
    offset = 0
    faults = contextlib.ExitStack()
    with faults, conn.makefile('r') as requests:
        config.write_text(json.loads(next(requests))[1])
        for path in (config, shared / 'key'):
            os.chown(path, uid, uid)
            path.chmod(0o600)
        clock(0)
        child = start()
        conn.sendall(b'null\n')
        for line in requests:
            cmd, *args = json.loads(line)
            result = None
            if cmd == 'sample':
                result = sample(child)
            elif cmd == 'logs':
                result, offset = new_lines(offset)
            elif cmd == 'saved':
                result = config.read_text()
            elif cmd == 'kill':
                child.kill()
                assert child.wait(timeout=5) == -9
            elif cmd == 'restart':
                child = start()
            elif cmd == 'clear':
                faults.close()
            elif cmd == 'clock':
                clock(args[0])
                faults.callback(clock, 0)
            elif cmd == 'doctor':
                try:
                    p = subprocess.run(['rbgp', '-s', 'unix:///run/lab/grpc.sock', '-j', 'doctor'],
                                       cwd=None if args[1] else '/tmp',
                                       capture_output=True, text=True, timeout=args[0],
                                       user=uid, group=uid, extra_groups=[])
                    result = p.stdout or p.stderr
                except subprocess.TimeoutExpired:
                    result = 'timeout'
            elif cmd in ('full', 'readonly', 'slow', 'removed'):
                faults.enter_context(disk.fault(cmd, *args))
            elif cmd in ('stop', 'memory', 'cpu', 'fds', 'threads'):
                faults.enter_context(process.fault(cmd, *args, child.pid, limits))
            else:
                faults.enter_context(network.fault(cmd, *args))
            conn.sendall((json.dumps(result) + '\n').encode())


os.mkdir('/history', 0o700)
for folder in (shared, '/history'):
    os.chown(folder, uid, uid)
shared.chmod(0o700)
with socket.socket(socket.AF_UNIX) as server:
    server.bind(str(shared / 'control'))
    server.listen()
    try:
        serve(server.accept()[0])
    finally:
        if log.exists():
            print(log.read_text()[-4000:])
