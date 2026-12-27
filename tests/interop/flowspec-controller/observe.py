"""Compare the same settled cut at the API, CLI, metrics and receiver boundaries."""

import re
import time
from collections import Counter

import rustbgpd_pb2 as pb
from model import admin, attrs, check_row, key, order

NAMES = {3: 'ipv4_flowspec', 4: 'ipv6_flowspec', 13: 'l3vpn_ipv4_flowspec', 14: 'l3vpn_ipv6_flowspec'}
LOCAL = '0.0.0.0'


def eventually(probe, seconds=5):
    end = time.monotonic() + seconds
    while True:
        difference = probe()
        if not difference:
            return
        if time.monotonic() >= end:
            raise AssertionError(difference)
        time.sleep(.01)


def exported(rules, families, policy):
    # Outbound prefix maxima apply only to unicast, not to these four families.
    for r in rules:
        # Neither receiver offers Extended Messages. In the wide replacement
        # the standard communities alone exceed the entire UPDATE budget.
        if r.afi_safi not in families or 4 * len(r.communities) > 4096:
            continue
        if policy and (64512 << 16 | 1) in r.communities:
            continue
        if policy and (64512 << 16 | 2) in r.communities:
            copy = pb.AddFlowSpecRequest()
            copy.CopyFrom(r)
            copy.communities.append(64512 << 16 | 100)
            r = copy
        yield r


def listing(rib, expected, peer, family, size, owners):
    req = pb.ListFlowSpecRequest(afi_safi=family, page_size=size,
                                 received_peer_address=peer if peer == LOCAL else '',
                                 advertised_peer_address=peer if peer != LOCAL else '')
    wanted = [r for r in expected if (r.afi_safi == family if family else r.afi_safi < 10)]
    rows, version = [], None
    while True:
        page = rib.ListFlowSpecRoutes(req, timeout=3)
        assert page.received_view == (peer == LOCAL) and page.advertised_view == bool(req.advertised_peer_address)
        assert not (page.routes if page.received_view else page.received_routes)
        chunk = page.routes
        if peer == LOCAL:
            assert all(item.selected for item in page.received_routes)
            chunk = [item.route for item in page.received_routes]
        if size:
            assert page.HasField('page_version') and page.total_count == len(wanted), (peer, family, page, wanted)
            assert len(chunk) <= size and (version is None or version == page.page_version)
            version = page.page_version
        rows.extend(chunk)
        if not page.next_page_token:
            break
        assert size and chunk and len(rows) < len(wanted)
        req.page_token = page.next_page_token
    # Cursor order groups by AFI and RD. It is not packet-match precedence.
    if size:
        groups = [order(r)[:2] for r in rows]
        assert groups == sorted(groups), groups
    assert len(rows) == len(wanted), (peer, family, rows, wanted)
    for r, row in zip(sorted(wanted, key=order), sorted(rows, key=order)):
        check_row(r, row)
        owner, revision = owners.get(key(r), ('', 0)) if peer == LOCAL else ('', 0)
        assert (row.injection_owner, row.admission_revision) == (owner, revision), row
        assert row.HasField('lease_generation') == row.HasField('lease_remaining_ms') == bool(owner)
    return rows


def action(a):
    kind = a.WhichOneof('action')
    v = getattr(a, kind)
    if kind == 'traffic_rate':
        return f'rate={v.rate:g}' if v.rate else 'drop'
    if kind == 'traffic_rate_packets':
        return f'rate-pps={v.rate:g}'
    if kind == 'traffic_action':
        return ','.join(k for k in ('sample', 'terminal') if getattr(v, k))
    if kind == 'traffic_marking':
        return f'mark-dscp={v.dscp}'
    if kind == 'redirect':
        return f'redirect={v.route_target}'
    return ('copy-to-ip=' if v.copy else 'redirect-to-ip=') + v.address


def check_cli(cli, family, rows, paged):
    actual = cli('flowspec', *(['-a', NAMES[family]] if family else []))
    assert len(actual) == len(rows), (actual, rows)
    def priority(item):
        return order(pb.FlowSpecRouteEntry(afi_safi=next(f for f in NAMES if NAMES[f] == item['afi_safi']),
                     rd=item.get('rd', ''), components=item['component_details']))
    if not paged:
        actual.sort(key=priority)
        rows.sort(key=order)
    for item, r in zip(actual, rows):
        assert item['afi_safi'] == NAMES[r.afi_safi] and item['peer_address'] == LOCAL
        assert item['component_details'] == [dict(type=c.type, prefix=c.prefix, value=c.value, offset=c.offset)
                                             for c in r.components], (item, r)
        assert item['actions'] == list(map(action, r.actions)), (item, r)
        assert item['communities'] == [f'{c >> 16}:{c & 65535}' for c in r.communities], item
        assert item.get('rd', '') == r.rd and item.get('route_targets', []) == list(r.route_targets)
        raw = [int.from_bytes(admin(s[3:], 2), 'big') if s.startswith('RT:') else int(s, 16)
               for s in item['extended_communities']]
        assert raw == list(r.extended_communities), item
        assert item.get('ipv6_extended_communities', []) == list(map(list, r.ipv6_extended_communities))


def metrics(http):
    http.request('GET', '/metrics')
    response = http.getresponse()
    assert response.status == 200
    samples = {}
    for line in response.read().splitlines():
        if line.startswith((b'bgp_rib_loc_prefixes{', b'bgp_rib_prefixes{', b'bgp_rib_adj_out_prefixes{',
                            b'bgp_messages_sent_total{', b'bgp_injection_lease_expiries_total{',
                            b'bgp_sighup_reload_outcomes_total{')):
            name, labels = line.decode().split('{')
            fields, value = labels.split('} ')
            d = dict(re.findall(r'(\w+)="([^"]*)"', fields))
            samples[name, d.get('peer', ''), d.get('family') or d.get('type') or d.get('owner') or d.get('outcome')] = float(value)
    return samples


def settled(lab, views):
    tables = {p: {key(r): attrs(r) for r in views[p.address]} for p in lab.peers}
    gauges = {}
    for peer, rules in views.items():
        name = {'': 'bgp_rib_loc_prefixes', LOCAL: 'bgp_rib_prefixes'}.get(peer, 'bgp_rib_adj_out_prefixes')
        count = Counter(r.afi_safi for r in rules)
        for f, label in NAMES.items():
            gauges[name, peer, label] = count[f]

    def diff():
        for p, expected in tables.items():
            p.drain()
            if p.sock and (p.refreshing or p.eor != set(p.families)):
                return p.address, 'incomplete replay', p.refreshing, p.eor
            if p.table != expected:
                return p.address, 'wire actual/expected', p.table.items() - expected.items(), expected.items() - p.table.items()
        samples = metrics(lab.http)
        for p in tables:
            gauges['bgp_messages_sent_total', p.address, 'update'] = p.count
        gauges['bgp_sighup_reload_outcomes_total', '', 'complete'] = lab.reloads
        for owner, n in lab.expired.items():
            gauges['bgp_injection_lease_expiries_total', '', owner] = n
        return {k: (samples.get(k), n) for k, n in gauges.items() if samples.get(k, 0) != n}

    eventually(diff)
