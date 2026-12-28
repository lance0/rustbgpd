"""Add-Path refresh limits, batched withdrawal ordering and EoRR sweeps."""

import json

from lab import Router, attrs, eventually, ip, reflect, wire
from replay import refresh
from siblings import verify


def _negotiated(peer):
    asn, _, families, _, refresh, caps = wire.parse_open(peer.open, details=True)
    assert asn == 65000 and refresh
    return families, caps


def _rows(prefix, paths):
    return [('v4', prefix, a) for a in paths]


def add_path_refresh(rng):
    tag = rng.randrange(1, 224)
    prefix = f'10.{tag}.1.0/24'
    send = 'add_path = { send = true, send_max = 2 }'
    r = Router(1, {11: 'v4', 12: 'v4'},
               {11: 'add_path = { receive = true }', 12: send})
    source, observer = r.peer(11, add=True), r.peer(12, add=True)
    source_families, source_caps = _negotiated(source)
    observer_families, observer_caps = _negotiated(observer)
    assert 'v4' in source_families and source_caps['add_path'].get('v4', 0) & 1
    assert 'v4' in observer_families and observer_caps['add_path'].get('v4', 0) & 2

    def announce(pid, med):
        a = attrs(nh=ip(11), med=med)
        source.put('v4', prefix, a, pid)
        return reflect(a, 11, r)

    a = announce(41, 10)
    b = announce(42, 20)
    c = announce(43, 30)
    source.send(wire.eor('v4'))
    for phase in ('initial', 'reconnected'):
        if phase == 'reconnected':
            observer.close()
            eventually(lambda: json.loads(r.cli('-j', 'neighbor', ip(12)))['state']
                       != 'Established')
            observer = r.peer(12, add=True)
        verify(r, 12, observer, prefix, [a, b], f'{phase}.limit', [a, b, c])
        refresh(observer, 'v4', False, _rows(prefix, [a, b]))
        verify(r, 12, observer, prefix, [a, b], f'{phase}.refreshed', [a, b, c])

    source.put('v4', prefix, None, 42)
    verify(r, 12, observer, prefix, [a, c], 'refresh_paths.refill', [a])
    source.send(wire.update('v4', [], [(prefix, 41), (prefix, 43)], {}, add=True))
    verify(r, 12, observer, prefix, [], 'refresh_paths.withdraw-empty', [c])


def batched_replace_withdraw(rng):
    tag = rng.randrange(1, 224)
    prefix = f'10.{tag}.2.0/24'
    r = Router(2, {21: 'v4', 22: 'v4'})
    source, observer = r.peer(21), r.peer(22)
    families, caps = _negotiated(source)
    assert 'v4' in families and caps['restart'] is None and not caps['add_path']

    first = attrs(nh=ip(21), med=10, comm=[(65000 << 16) | 1])
    second = attrs(nh=ip(21), med=20, comm=[(65000 << 16) | 2])
    source.put('v4', prefix, first)
    observer.expect([('v4', prefix, reflect(first, 21, r))])

    replace = wire.update('v4', [(prefix, 0)], [], second)
    withdraw = wire.update('v4', [], [(prefix, 0)], {})
    source.send(replace + withdraw)
    observer.expect([], timeout=8, rule='refresh_paths.batch-update-withdraw',
                    mutant=[('v4', prefix, reflect(second, 21, r))])


def borr_eorr_without_graceful_restart(rng):
    tag = rng.randrange(1, 224)
    keep = f'10.{tag}.3.0/24'
    omit = f'10.{tag}.4.0/24'
    r = Router(3, {31: 'v4', 32: 'v4'})
    source, observer = r.peer(31, enhanced=True), r.peer(32)
    families, caps = _negotiated(source)
    assert 'v4' in families and caps['enhanced']
    assert caps['restart'] is None and not caps['gr'] and not caps['llgr']

    kept_a, omitted_a = attrs(nh=ip(31), med=10), attrs(nh=ip(31), med=20)
    kept, omitted = reflect(kept_a, 31, r), reflect(omitted_a, 31, r)
    source.put('v4', keep, kept_a)
    source.put('v4', omit, omitted_a)
    source.send(wire.eor('v4'))
    observer.expect([('v4', keep, kept), ('v4', omit, omitted)])

    source.send(wire.refresh('v4', 1))
    source.put('v4', keep, kept_a)
    source.send(wire.refresh('v4', 2))
    observer.expect([('v4', keep, kept)], timeout=8,
                    rule='refresh_paths.eorr-sweep-no-gr',
                    mutant=[('v4', keep, kept), ('v4', omit, omitted)])


def run(rng):
    add_path_refresh(rng)
    batched_replace_withdraw(rng)
    borr_eorr_without_graceful_restart(rng)
