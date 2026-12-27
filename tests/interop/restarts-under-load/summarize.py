"""Render per-kind recovery times and identify evidence requiring review."""
import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from oracle import NAMES, VENDORS

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from m105_capture_oracle import capabilities


def gr(peer, which):
    caps = capabilities(bytes.fromhex(peer[which]))
    return caps.get(64, [b''])[-1]


def owes(peer):
    remote = gr(peer, 'remote')
    return bool(gr(peer, 'open') and remote and not remote[0] & 128)


def investigate(row):
    peers = row['peers']
    for name in row.get('late', []):
        yield name, 'no full table at 45 seconds'
    stop = row.get('first', row)
    prepared = {int(p['address'].split('.')[-1]): p for p in stop.get('prepare', {}).get('neighbors', [])}
    if 'before' in stop and not stop['before']['event']:
        yield 'API', 'add absent from bounded history before stop'
    for key, peer in peers.items():
        name = NAMES[int(key)]
        local = gr(peer, 'open')
        if local and bool(local[0] & 128) != row['marker']:
            yield name, 'R bit differs from marker'
        if row['marker'] and owes(peer):
            if key == '5' and peer.get('eor', float('inf')) - row['start'] < 1:
                yield name, 'EOR before replay grace'
            if peer.get('eor_missing') or peer.get('eor_extra'):
                yield name, 'incomplete replay at held EOR'
            if 'eor' not in peer:
                yield name, 'absent EOR'
            elif any(owes(p) and ('sent_eor' not in p or p['sent_eor'] > peer['eor'])
                     for p in peers.values()):
                yield name, 'EOR before last helper input'
        if peer['withdrawn']:
            yield name, 'stable prefix withdrawn'
        if row.get('first') and 'eor' in stop['interrupted'][key] and owes(stop['interrupted'][key]):
            yield name, 'held EOR on interrupted start'
        plan = prepared.get(int(key))
        if stop.get('close', {}).get(key, {}).get('withdrawn'):
            yield name, 'withdrawal before close (check policy change)'
        if plan and plan['without_notification'] == ('cease' in stop['close'][key]):
            yield name, 'close differs from preparation'
        if row.get('kind') == 'ordinary' and stop['close'][key].get('cease') != '0602':
            yield name, 'ordinary stop missing Administrative Shutdown'
        table = row['tables'].get(key)
        if table:
            if table['missing'] and plan and plan['keeps_routes_seconds']:
                if table['first_gap'] < stop['start']:
                    yield name, 'gap observed before new start'
                elif 'first' in row:
                    yield name, 'gap during interrupted recovery'
                elif gr(peer, 'remote')[0] & 128:
                    yield name, 'gap with receiver Restart State'
                else:
                    yield name, 'gap after prepared restart'
            if table['stale_after_eor']:
                yield name, 'old prefix observed after EOR'


def times(row):
    up, right = [], []
    start = row['stop']
    for k, peer in row['peers'].items():
        end = peer['right']
        if int(k) in VENDORS:
            end = max(end, row['tables'][k]['right'])
        up.append(peer['session'] - start)
        right.append(end - start)
        yield NAMES[int(k)], up[-1], right[-1]
    yield 'all', max(up), max(right)


def report(rows):
    groups = defaultdict(list)
    leads = Counter()
    for row in rows:
        kind = row['kind']
        for name, up, right in times(row):
            groups[kind, name].append((up, right))
            if 'first' in row:
                elapsed = row['stop'] - row['first']['stop']
                groups['returning (both stops)', name].append((up + elapsed, right + elapsed))
        for name, reason in investigate(row):
            leads[row['role'], kind, name, reason] += 1
    print('| Restart | Neighbor | n | Up median (s) | Up max | Right median (s) | Right max |')
    print('|---|---|---:|---:|---:|---:|---:|')
    for (kind, name), pairs in sorted(groups.items()):
        up, right = zip(*pairs)
        print(f'| {kind} | {name} | {len(up)} | {median(up):.3f} | {max(up):.3f} | '
              f'{median(right):.3f} | {max(right):.3f} |')
    if leads:
        print('\n| Role | Restart | Neighbor | Observation to review | n |\n|---|---|---|---|---:|')
        for (role, kind, name, why), n in sorted(leads.items()):
            print(f'| {role} | {kind} | {name} | {why} | {n} |')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', nargs='+', type=Path)
    args = parser.parse_args()
    report(json.loads(line) for path in args.files for line in path.read_text().splitlines())
