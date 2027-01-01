"""Expected tables from inputs only, never from a daemon observation.

The generated traffic varies AS path length, router ID, validation and interior
cost. ORIGIN, LOCAL_PREF and MED never break ties. See design.md (best path),
configuration.md (per_client_best, Add-Path send, ORR and RTC), operations.md
(graceful shutdown), RFC 4684 section 3.2 and ADR-0148 (ASPA ranking).
"""
from collections import Counter, defaultdict
from ipaddress import IPv4Network
from struct import unpack

from layout import add, families, ip, row

VRP = IPv4Network('10.40.0.0/24')


def accepted(s, src, f, key, attrs):
    if src == 6 and s.cap_blocked and key == '10.32.0.0/24':
        return False  # the first prefix already occupies the only slot
    path = attrs['path']
    if src in (1, 2) and any(c == 65200 and p != 65101 for p, c in zip(path, path[1:])):
        return False
    if f != 'v4' or not IPv4Network(key).subnet_of(VRP):
        return True
    return key == str(VRP) and attrs['path'][-1] == 65200 + s.invalid


def imported(s, key, attrs):
    if s.import_med is not None and key == '10.1.0.0/24':
        return dict(attrs, med=s.import_med)
    return attrs


def rank(candidate, distance):
    src, pid, attrs = candidate
    path = attrs['path']
    # Invalid paths were rejected on ingress. Unknown and valid have equal ASPA rank.
    # Router IDs increase with source number; the local RTC default has an
    # empty path and outranks the received default. No mixed-validity ties.
    return len(path), distance.get(attrs.get('nh'), 65536), src, pid


TAG = 65000 << 16 | 666


def permitted(s, i, f, key, attrs):
    if i == 3 and f == 'v4':
        if (s.policy and key == '10.1.0.0/24') or (s.blocked and key == '10.2.0.0/24'):
            return False
    if i == 8 and s.mppolicy and TAG in attrs.get('comm', ()):
        return False
    return True


def _collect(s):
    """Candidates, receivers, and IGP distances from inputs only."""
    groups = defaultdict(list)
    targets = defaultdict(list)
    distance = {}
    for i in s.peers:
        if i in s.down and i not in s.restarting:
            continue
        if i not in s.down:
            for f in families(i):
                targets[f].append(i)
        for (f, key, pid), attrs in s.sent[i].items():
            if accepted(s, i, f, key, attrs):
                groups[f, key].append((i, pid, imported(s, key, attrs)))
            if f == 'ls':
                # Direct links from the vantage, no alternate paths.
                src, dst = unpack('!4s4x4s', bytes.fromhex(key)[-12:])
                if src == bytes([192, 0, 2, 1]):
                    distance['.'.join(map(str, dst))] = int(attrs['unknown'][0][2][-4:], 16)
    if s.local:
        groups['v4', '10.50.0.0/24'].append((0, 0, dict(nh='192.0.2.50', path=[])))
    groups['rtc', '*'].append((0, 0, dict(nh='0.0.0.0', path=[])))
    return groups, targets, distance


def reference(s):
    """Sender-derived Adj-RIB-In rows and Loc-RIB winners for every family.

    received: {(peer_address, family, key, path_id): attrs}
    best:     {(family, key): (winner_peer, path_id, attrs)}
    """
    groups, _, _ = _collect(s)
    received = {}
    for i in s.peers:
        if i in s.down and i not in s.restarting:
            continue
        for (f, key, pid), attrs in s.sent[i].items():
            if accepted(s, i, f, key, attrs):
                received[ip(i), f, key, pid] = imported(s, key, attrs)
    best = {}
    for (f, key), candidates in groups.items():
        ordered = sorted(candidates, key=lambda c: rank(c, {})) if len(candidates) > 1 else candidates
        i, pid, attrs = ordered[0]
        best[f, key] = (ip(i), pid, attrs)
    return received, best


def expected(s):
    groups, targets, distance = _collect(s)
    loc = Counter()
    out = {i: Counter() for i in s.peers}
    for (f, key), candidates in groups.items():
        if len(candidates) > 1:
            candidates.sort(key=lambda c: rank(c, {}))
        best = candidates[0]
        loc[row(f, key, best[2])] += 1
        for i in targets[f]:
            if not permitted(s, i, f, key, best[2]):
                continue
            if f in ('vpn', 'vpn6', 'evpn') and ('rtc', '*', 0) not in s.sent[i]:
                continue  # only default membership is generated
            if i <= 4 or add(i):
                choices = candidates
            elif i == 8 and f == 'v4':
                choices = (min(candidates, key=lambda c: rank(c, distance)),)
            else:
                choices = (best,)
            for src, _, attrs in choices:
                if src == i:
                    continue
                if f == 'rtc':
                    # RFC notes: a loopback transport uses the router ID for the default.
                    attrs = dict(attrs, nh='192.0.2.254')
                if i == 4 and s.drain:
                    attrs = dict(attrs, comm=[0xffff0000])
                out[i][row(f, key, attrs)] += 1
                if not add(i):
                    break
    return out, loc
