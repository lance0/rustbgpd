"""Dataset reload, MRT retention and config-history rotation (no event database)."""
import hashlib
import json
from pathlib import Path
import struct

import transactions

CASES = ('stores_dataset_reload', 'stores_mrt_dump', 'stores_history_rotation')
RPOL = '''dataset asn-set customers
policy origin-guard {
  term customers { if route.origin-as in customers { accept } }
  term rest { reject }
}
'''
OLD = {'rib.20240101.000000.000000001.mrt': b'older old dump\n',
       'rib.20240101.000000.000000002.mrt': b'newer old dump\n'}


def seed_history(d):
    # Boot adds the twentieth row. Reload must then evict before publication.
    history = d.state / 'config-history'
    history.mkdir(mode=0o700)
    toml = 'asn = 64512\n'
    digest = hashlib.sha256(toml.encode()).digest()
    source = hashlib.sha256(b'rustbgpd.config-source.v2\0' + (32).to_bytes(8, 'big') + digest
                            + ((8).to_bytes(8, 'big') + bytes(8)) * 2).hexdigest()
    for seq in range(1, 20):
        ts = 1_700_000_000 + seq
        row = {'version': 2, 'sequence': seq, 'timestamp_unix_seconds': ts,
               'sha256': digest.hex(), 'source_sha256': source, 'normalized_toml': toml,
               'manifest': {'toml_sha256': digest.hex(), 'rpol_units': [], 'datasets': []}}
        path = history / f'v2-{seq:020d}-{ts}-{source}.json'
        path.write_bytes(json.dumps(row, separators=(',', ':')).encode() + b'\n')
        path.chmod(0o600)


def setup(d):
    with d.path.open('a') as config:
        if d.name == 'stores_mrt_dump':
            d.out = d.root / 'mrt'
            d.out.mkdir(mode=0o700)
            for name, data in OLD.items():
                (d.out / name).write_bytes(data)
            config.write(f'[mrt]\noutput_dir = "{d.out}"\ndump_interval = 3600\nfile_prefix = "rib"\nmax_files = 2\n')
        else:
            if d.name == 'stores_history_rotation':
                seed_history(d)
            (d.root / 'site.rpol').write_text(RPOL)
            (d.root / 'customers.list').write_text('64500\n')
            config.write('[policy]\nrpol_files = ["site.rpol"]\n[policy.datasets.customers]\npath = "customers.list"\n')
    d.start()
    if d.name != 'stores_mrt_dump':
        tmp = d.root / '.customers.list.next'
        tmp.write_text('64500\n64501\n')
        tmp.replace(d.root / 'customers.list')


def act(d):
    if d.name == 'stores_mrt_dump':
        d.mrt_path = d.cli('mrt-dump')['file_path']
    else:
        transactions.reload_config(d)


def check_mrt(d):
    assert not list(d.out.glob('.rib.*'))
    new = [p for p in d.out.glob('rib.*.mrt') if p.name not in OLD]
    assert len(new) <= 1, new
    older, newer = sorted(OLD)
    assert (d.out / newer).read_bytes() == OLD[newer]
    if d.mode == 'trace':
        assert not (d.out / older).exists(), 'max_files = 2 kept a third dump'
    if (d.out / older).exists():
        assert (d.out / older).read_bytes() == OLD[older]
    else:
        assert new, 'old dump removed without a published replacement'
    if d.ok:
        assert new and new[0].name == Path(d.mrt_path).name
    if new:
        data = new[0].read_bytes()
        offset = 0
        while offset < len(data):
            _, kind, subtype, length = struct.unpack_from('>IHHI', data, offset)
            assert kind == 13 and (offset or subtype == 1), 'expected TABLE_DUMP_V2 with peer index first'
            offset += 12 + length
        assert offset and offset == len(data), 'truncated MRT record'


def dataset(d):
    rows = [r for r in d.cli('policy', 'stats', '--direction', 'both')['datasets'] if r['name'] == 'customers']
    assert len(rows) == 1, rows
    return rows[0]


def check(d):
    if d.name == 'stores_mrt_dump':
        return check_mrt(d)
    rows = d.history['entries']
    assert len(rows) == (20 if d.name == 'stores_history_rotation' else 2)
    assert all(e['provenance_status'] == 'recorded' for e in rows)
    stats = dataset(d)
    assert stats['records'] == 2 and not stats.get('last_error'), stats


def live(d):
    if d.name == 'stores_mrt_dump':
        return check_mrt(d)
    stats = dataset(d)
    if d.ok:
        assert stats['records'] == 2 and stats['generation'] >= 2 and not stats.get('last_error'), stats
    else:
        assert stats['records'] == 1 and stats['generation'] == 1, stats
