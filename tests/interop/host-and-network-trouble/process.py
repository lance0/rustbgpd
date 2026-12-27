"""Change only the daemon's soft fd limit, execution state or container quota."""

from contextlib import contextmanager, suppress
import os
from pathlib import Path
import resource
import signal


@contextmanager
def fault(name, value, pid, limits):
    group = Path('/sys/fs/cgroup')
    if name == 'stop':
        os.kill(pid, signal.SIGSTOP)
        try:
            yield
        finally:
            with suppress(ProcessLookupError):  # crash history
                os.kill(pid, signal.SIGCONT)
    elif name == 'fds':
        # Lowering the soft ceiling leaves established sockets intact. Not even
        # a hole below the highest descriptor should be available to accept().
        opened = {int(path.name) for path in Path(f'/proc/{pid}/fd').iterdir()}
        first = next(i for i in range(len(opened) + 1) if i not in opened)
        old = resource.prlimit(pid, resource.RLIMIT_NOFILE)
        resource.prlimit(pid, resource.RLIMIT_NOFILE, (first, old[1]))
        try:
            yield
        finally:
            with suppress(ProcessLookupError):
                resource.prlimit(pid, resource.RLIMIT_NOFILE, old)
    else:
        if name == 'threads':
            limit = int((group / 'pids.current').read_text())
            limits(pids_limit=limit)
            restore = dict(pids_limit=256)
        elif name == 'memory':
            limit = int((group / 'memory.current').read_text()) + (8 << 20)
            limits(memory=limit, memory_swap=limit)
            restore = dict(memory=512 << 20, memory_swap=512 << 20)
        else:
            assert name == 'cpu'
            limits(cpus=value)
            restore = dict(cpus=2)
        try:
            yield
        finally:
            limits(**restore)
