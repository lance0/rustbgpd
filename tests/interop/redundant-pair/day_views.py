"""Compare each native client with itself, not with another vendor's spelling."""

import re

# FRR 10.7.1 'detail' emits a separate header even for the second path.
# Keep the AS path, source RR, next hops, validity, stale flags, and the entire
# attribute block. Exclude selection annotations, table version and clock.
_SELECTION = re.compile(r', (?:multipath|best \([^)]*\))')
_TOTAL = re.compile(r'Displayed \d+ routes and (\d+) total paths')


def frr(text, family):
    entries = text.split('BGP routing table entry for ')
    total = _TOTAL.search(entries[-1])
    if not total or int(total[1]) != len(entries) - 1:
        raise ValueError(f'incomplete {family} table: {text[-300:]}')
    for i in range(1, len(entries)):
        entry = entries[i]
        key, _, body = entry.partition(', version ')
        path, sep, attrs = body.partition(' from ')
        if not sep:
            raise ValueError(entry[:400])
        if attrs.startswith(('0.0.0.0 ', ':: ')):
            continue  # locally originated
        attrs, end, _ = attrs.partition('\n      Last update:')
        if not end or 'Origin ' not in attrs:
            raise ValueError(entry[:400])
        route = path.rsplit('\n', 2)[-2:]
        yield f'{family} {key} ' + '\n'.join(route) + ' from ' + _SELECTION.sub('', attrs)


def bird(n, protocols=('rr1', 'rr2')):
    for protocol in protocols:
        text = n.exec(f'birdc -s /lab/bird.ctl show route all protocol {protocol}')
        prefix = None
        fields = []
        for line in text.splitlines():
            if f'[{protocol} ' in line:
                # Additional Add-Paths omit the repeated prefix.
                if line[0] != ' ':
                    prefix = line.split()[0]
                fields = []
            elif line.startswith('\tInternal route handling values:'):
                if not prefix or not any('bgp_next_hop:' in field for field in fields):
                    raise ValueError(f'incomplete BIRD path: {prefix} {fields}')
                yield f'{protocol} {prefix} ' + '\n'.join(fields)
                fields = []
            elif line.startswith('\t'):
                fields.append(line.strip())
        if fields:
            raise ValueError(f'truncated BIRD output: {fields}')


def snapshot(n, out):
    node = int(n.local.split('.')[-1])
    if node == 16:
        return sorted(bird(n))
    families = ['ipv4 unicast', 'ipv6 unicast']
    if node in (14, 15):
        families.extend(['ipv4 vpn', 'ipv6 vpn'])
    rows = []
    for family in families:
        name = f'{node}-{family.replace(" ", "-")}.rib'
        n.exec(f"vtysh -c 'show bgp {family} detail' >/work/{name}")
        rows.extend(frr((out / name).read_text(), family))
    return sorted(rows)
