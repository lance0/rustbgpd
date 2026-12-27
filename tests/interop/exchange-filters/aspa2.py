"""Upstream ASPA validation on a route server (draft-34 sections 5.5 and 5.8)."""

from itertools import groupby, pairwise
import struct

from features import add, net


def aspa_pdu(version, announce, record):
    assert version == 2
    customer, providers = record
    values = (customer, *providers) if announce else (customer,)
    return struct.pack(f'!BBBxI{len(values)}I', version, 11, announce, 8 + 4 * len(values), *values)


def bird_header(c):
    lines = ['aspa table ASPA;', 'protocol static providers_rs { aspa { table ASPA; };']
    for customer, providers in c.aspas.items():
        lines.append(f"route aspa {customer} providers {', '.join(map(str, providers))};")
    return '\n'.join(lines) + '\n}\n'


def verdict(c, route):
    path = (asn for asn, _ in groupby(reversed(route['path'])))
    state = 'valid'
    for customer, provider in pairwise(path):
        if customer not in c.aspas:
            state = 'unknown'
        elif provider not in c.aspas[customer]:
            return 'invalid'
    return state


def configure(c, data):
    cfg = data['cfg']
    cfg['rpki_aspas'] = {'source': 'rtr'}
    cfg['filtering']['rpki_aspa_verification'] = {'enabled': True, 'reject_invalid': True}
    data['aspa_supported_by_target'] = True
    data['rpki_aspas'] = []
    for client in data['clients']:
        if client['ip'] == c.permissive:
            client['cfg']['filtering']['rpki_aspa_verification'] = {'reject_invalid': False}


def accept(c, member, prefix, route, state):
    return None if member.ip != c.permissive and verdict(c, route) == 'invalid' else state


def export(c, target, route, out, prefix):
    return None if verdict(c, route) == 'invalid' else out


def rank(c, member, route, state):
    return state, verdict(c, route) == 'invalid', len(route['path']), route['med'], c.members.index(member)


def bird(c, member):
    invalid = 'aspa_check_upstream(ASPA) = ASPA_INVALID'
    action = 'preference = preference - 1' if member.ip == c.permissive else 'reject'
    return f'if {invalid} then {action};', f'if {invalid} then reject;'


def history(c, rng):
    a, b, d, e = rng.sample(c.members, 4)
    c.permissive = a.ip
    c.aspas = {d.asn: (b.asn,), e.asn: (a.asn,)}
    p = net(c, 10)
    add(c, a, p, [a.asn, d.asn], med=0)  # eligible but not exportable when Invalid
    add(c, b, p, [b.asn, d.asn])
    add(c, b, net(c, 11), [b.asn, b.asn, e.asn])
    add(c, d, net(c, 12), [d.asn, a.asn])  # Unknown
    add(c, a, net(c, 13), [a.asn, b.asn, e.asn])
    yield 'initial', ()
    c.aspas = {d.asn: (a.asn,), a.asn: (e.asn,)}
    yield 'rpki', ()
    c.aspas.clear()
    yield 'rpki', ()
    c.aspas = {d.asn: tuple(sorted((a.asn, b.asn))), e.asn: (b.asn,)}
    yield 'rpki', ()
