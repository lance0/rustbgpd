"""Reconstruct receiver tables. Compare only changed keys after the first cut."""
from collections import Counter
from itertools import zip_longest
from pathlib import Path
import sys

from archive import HEADER, attributes


def prefixes(data, add):
    pos = 0
    while pos < len(data):
        path = data[pos:pos + 4] if add else b''
        pos += len(path)
        end = pos + 1 + (data[pos] + 7) // 8
        if end > len(data):
            raise ValueError('short prefix')
        yield data[pos:end], path
        pos = end


def changes(body, channel):
    add = channel % 10 == 4
    end = 2 + int.from_bytes(body[:2])
    tail = end + 2 + int.from_bytes(body[end:end + 2])
    withdrawn, announced = body[2:end], body[tail:]
    attrs = []
    for code, value, raw in attributes(body[end + 2:tail]):
        if code == 15:
            withdrawn = value[3:]
            continue
        if code == 14:
            size = value[3]
            announced = value[5 + size:]
            value = value[4:4 + size]
        elif code in (8, 16, 32):
            width = {8: 4, 16: 8, 32: 12}[code]
            value = b''.join(sorted(value[i:i + width] for i in range(0, len(value), width)))
        # Use one packed block per UPDATE. Keep Partial; ignore length encoding.
        attrs.append(bytes((raw[0] & 0xe0 | 16, code)) + len(value).to_bytes(2) + value)
    for prefix, path in prefixes(withdrawn, add):
        yield prefix, path, None
    block = b''.join(sorted(attrs))
    for prefix, path in prefixes(announced, add):
        yield prefix, path, block


def checkpoints(file, table):
    changed = set()
    with file.open('rb') as stream:
        while header := stream.read(HEADER.size):
            step, channel, length = HEADER.unpack(header)
            if not channel:
                yield step, changed
                changed = set()
                continue
            body = stream.read(length)
            if len(body) != length:
                raise EOFError(file)
            for prefix, path, attrs in changes(body, channel):
                key = bytes([channel]) + prefix
                changed.add(key)
                if attrs is None:
                    paths = table.get(key)
                    if paths:
                        paths.pop(path, None)
                        if not paths:
                            del table[key]
                else:
                    table.setdefault(key, {})[path] = attrs
    if changed:
        raise EOFError('missing final checkpoint')


def reason(a, b):
    if not a and not b:
        return None
    if not a or not b:
        return 'reference-only' if b else 'rust-only'
    if len(a) != len(b):
        return 'path count'
    if sorted(a.values()) == sorted(b.values()):
        return None
    def values(paths):
        return Counter((code, raw[0], value) for block in paths.values()
                       for code, value, raw in attributes(block))
    x, y = values(a), values(b)
    codes = sorted({code for code, _, _ in (x - y) + (y - x)})
    if len(a) == len(b) == 1 and codes and set(codes) <= {3, 14}:
        return 'different next hop'
    return 'attributes ' + ','.join(map(str, codes)) if codes else 'attribute pairing'


def compare(root, names, policy):
    tables = [{} for _ in names]
    streams = [checkpoints(root / f'{name}-{policy}' / 'received', table)
               for name, table in zip(names, tables)]
    active = [{} for _ in names]
    last = -1
    for batch in zip_longest(*streams):
        if None in batch or len({cut[0] for cut in batch}) != 1:
            raise ValueError('inconsistent checkpoints')
        last = batch[0][0]
        for i, (step, changed) in enumerate(batch):
            if not i:
                continue
            changed.update(batch[0][1])
            for key in changed:
                why = reason(tables[0].get(key), tables[i].get(key))
                if why:
                    active[i][key] = ('all' if key[0] % 10 == 4 else 'best', why)
                else:
                    active[i].pop(key, None)
            print(policy, step, names[i], len(tables[0]), len(tables[i]),
                  Counter(active[i].values()), flush=True)
    if last < 1 or any(not table for table in tables):
        raise ValueError('missing table or update phase')


if __name__ == '__main__':
    for policy in ('all', 'filtered'):
        for reference in ('bird2', 'frr', 'go'):
            compare(Path(sys.argv[1]), ['rust', reference], policy)
