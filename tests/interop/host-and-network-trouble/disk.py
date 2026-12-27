"""The config directory is an 8 MiB tmpfs, not the host volume."""

from contextlib import contextmanager
import errno
from pathlib import Path


@contextmanager
def fault(name, value):
    state = Path('/state')
    if name == 'full':
        assert state.is_mount()
        filler = state / 'filler'
        try:
            with filler.open('xb', buffering=0) as f:
                block = bytes(65536)
                try:
                    for _ in range(130):
                        f.write(block)
                except OSError as e:
                    if e.errno != errno.ENOSPC:
                        raise
                else:
                    raise AssertionError('expected full tmpfs')
            yield
        finally:
            filler.unlink()
    elif name == 'readonly':
        state.chmod(0o500)
        try:
            yield
        finally:
            state.chmod(0o700)
    elif name == 'slow':
        flag = Path('/run/delay')
        flag.write_text(str(value))
        try:
            yield
        finally:
            flag.unlink()
    elif name == 'removed':
        # The daemon cannot create a new directory under root.
        saved = Path('/history').rename('/old-history')
        try:
            yield
        finally:
            saved.rename('/history')
    else:
        raise ValueError(name)
