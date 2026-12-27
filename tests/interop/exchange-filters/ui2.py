"""Ordered IXP Manager UI actions on advertised and received routes."""

from cases import RS
from features import add, net
from oracle import prepends

COPIES = {'PREPEND_ONCE': 1, 'PREPEND_TWICE': 2, 'PREPEND_THRICE': 3}


def configure(c, data):
    data['ui_filters'] = sorted(c.filters, key=lambda r: r['customer_id'])
    data['complete']['ui_filter_count'] = len(c.filters)


def rows(c, asn):
    return (r for r in c.filters if r['customer_id'] == asn)


def control(row):
    action = row['action_advertise']
    return [RS, 0 if action == 'NO_ADVERTISE' else 100 + COPIES[action],
            row['peer']['asn'] if row['peer'] else 0]


def export(c, target, route, out, prefix, sender=None):
    if out is None:
        return None
    source = route['path'][0]
    tags = [control(r) for r in rows(sender or c, source) if r['action_advertise'] != 'AS_IS'
            and r['advertised_prefix'] in (None, prefix)]
    copies = prepends(dict(route, large=tags), target.asn)
    if copies is None:
        return None
    for r in rows(c, target.asn):
        if r['peer'] and r['peer']['asn'] != source or r['received_prefix'] not in (None, prefix):
            continue
        action = r['action_receive']
        if action == 'NO_ADVERTISE':
            return None
        if action == 'AS_IS':
            break
        copies += COPIES[action]
    return dict(out, path=[source] * copies + route['path'])


def passing(c, old, target, route, out, prefix):
    # Import replay and receiver policy commit separately. Never admit a route
    # denied at both endpoints, even if mixing the two rules would allow it.
    if export(c, target, route, out, prefix) or export(old, target, route, out, prefix):
        yield export(c, target, route, out, prefix, old)
        yield export(old, target, route, out, prefix, c)


def bird(c, m):
    inbound, outbound = [], []
    for r in rows(c, m.asn):
        if r['action_advertise'] != 'AS_IS':
            guard = f"if net = {r['advertised_prefix']} then " if r['advertised_prefix'] else ''
            inbound.append(f'{guard}bgp_large_community.add({tuple(control(r))});')
        tests = []
        if r['peer']:
            tests.append(f"bgp_path.first = {r['peer']['asn']}")
        if r['received_prefix']:
            tests.append(f"net = {r['received_prefix']}")
        guard = ' && '.join(tests) or 'true'
        action = r['action_receive']
        if action == 'AS_IS':
            outbound.append(f'if !({guard}) then {{')
        else:
            stmt = 'reject;' if action == 'NO_ADVERTISE' else f'copies({COPIES[action]});'
            outbound.append(f'if {guard} then {stmt}')
    return '\n'.join(inbound), '\n'.join(outbound) + '}' * sum(s.endswith('{') for s in outbound)


def history(c, rng):
    c.ixp, c.filters = True, []
    a, b, d, e = c.members
    pa, pb = net(c, 1), net(c, 2)
    add(c, a, net(c, rng.randint(10, 200)))

    def row(m, peer=None, rp=None, ap=None, adv='AS_IS', recv='AS_IS'):
        c.filters.append(dict(id=len(c.filters) + 1, customer_id=m.asn, protocol=c.v,
                              peer=peer and dict(customer_id=peer.asn, asn=peer.asn),
                              received_prefix=rp, advertised_prefix=ap, action_advertise=adv,
                              action_receive=recv, order_by=1 + len(list(rows(c, m.asn)))))

    yield 'initial', ()
    row(b, a, pa, pb, 'PREPEND_THRICE', 'PREPEND_TWICE')
    row(a, b, pb, pa, 'NO_ADVERTISE', 'PREPEND_ONCE')
    yield 'ui-both', ()
    row(d, adv='PREPEND_TWICE', recv='PREPEND_ONCE')
    row(d, b, pb, recv='NO_ADVERTISE')
    row(e, b, pb)  # AS_IS stops before the global prepend
    row(e, recv='PREPEND_ONCE')
    row(e, a, pa, recv='PREPEND_TWICE')
    yield 'ui-overlap', ()
    c.filters.clear()
    yield 'ui-remove', ()
