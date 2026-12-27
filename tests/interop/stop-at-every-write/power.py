"""Replay the observed image deltas. File and directory syncs are separate fences."""
import os
import random
import shutil
import stat
from typing import NamedTuple


class Node(NamedTuple):
    inode: int
    mode: int
    modified: int
    data: bytes | None


def snapshot(root, handles):
    files = {}
    for path in root.rglob('*'):
        info = path.lstat()
        if stat.S_ISSOCK(info.st_mode):
            continue
        assert path.is_file() or path.is_dir(), path
        data = None
        if stat.S_ISREG(info.st_mode):
            # Hold the inode until tracing ends. Otherwise an unlinked spool
            # can be assigned a later config stage's bytes by inode reuse.
            if info.st_ino not in handles:
                handles[info.st_ino] = path.open('rb', buffering=0)
            data = os.pread(handles[info.st_ino].fileno(), info.st_size, 0)
        node = Node(info.st_ino, stat.S_IMODE(info.st_mode), info.st_mtime_ns, data)
        files[path] = node
        # The v3 metadata records the actual prior inode. Retain it outside
        # the image, including across a successful confirm that unlinks it.
        if path.name == 'commit-confirm-v3-prior.toml':
            pin = root.parent / str(node.inode)
            if not pin.exists():
                os.link(path, pin)
    return files


def restore(root, image):
    shutil.rmtree(root)
    root.mkdir(0o700)
    links = {}
    for path, node in sorted(image.items()):
        if node.data is None:
            path.mkdir(node.mode)
            continue
        pin = root.parent / str(node.inode)
        if node.inode in links:
            os.link(links[node.inode], path)
            continue
        if pin.exists():
            os.link(pin, path)
        path.write_bytes(node.data)
        path.chmod(node.mode)
        os.utime(path, ns=(node.modified, node.modified))
        links[node.inode] = path


def names(image):
    return {p: node.inode for p, node in image.items()}


def replay(start, changes, seed):
    """Sample a legal subset, keeping rename atomic and dependent names ordered."""
    rng = random.Random(seed)
    stable = {v.inode: v for v in start.values()}
    latest = stable.copy()
    directory = names(start)
    before = directory.copy()
    pending = []
    for op, path, image, anonymous in changes:
        own = image[path].inode if path in image else None
        for node in image.values():
            # `upgrade` numbers only two files. Their history row is written
            # and synced beside them, without an event: take it as synced.
            if node.inode != own and latest.get(node.inode) != node:
                stable[node.inode] = node
            latest[node.inode] = node
        if anonymous:
            latest[anonymous.inode] = anonymous
        after = names(image)
        delta = {p: (before.get(p), after.get(p)) for p in before.keys() | after.keys()
                 if before.get(p) != after.get(p)}
        if delta:
            pending.append(delta)
        before = after
        if op != 'sync':
            continue
        if anonymous:  # an unlinked file: its contents are safe, no name is
            stable[anonymous.inode] = anonymous
        elif path in image and image[path].data is not None:
            stable[image[path].inode] = image[path]
        else:
            assert not path.name.endswith(' (deleted)'), path
            # The writers rename within one directory. Commit all changes
            # in that directory, not the contents of its children.
            for change in pending.copy():
                if any(p.parent == path for p in change):
                    assert all(p.parent == path for p in change), change
                    pending.remove(change)
                    for p in change:
                        directory[p] = after.get(p)
    # A permutation permits independent edits to reach storage out of order.
    rng.shuffle(pending)
    for change in pending:
        if rng.getrandbits(1) and all(directory.get(p) == old for p, (old, _) in change.items()):
            directory.update((p, new) for p, (_, new) in change.items())
    data = {}
    for ino in dict.fromkeys(directory[p] for p in sorted(directory) if directory[p] is not None):
        node = latest[ino]
        older = stable.get(ino, node._replace(data=b''))
        if node.data is not None and older.data != node.data:
            half = len(node.data) // 2
            torn = node.data[:half] + older.data[half:]
            node = rng.choice((older, node, node._replace(data=torn)))
        data[ino] = node
    result = {}
    root = next(p.parent for p in start if p.parent not in start)
    for p, ino in sorted(directory.items()):
        if ino is not None and (p.parent in result or p.parent == root):
            result[p] = data[ino]
    return result
