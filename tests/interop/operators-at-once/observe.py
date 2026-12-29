"""Observe one settled history and require every surface to agree.

The returned dict holds the eight observed State fields for explain(). File,
running config, rbgp, neighbor/session lists, leases, routes, event histories,
metrics and the structured audit log are checked against each other.
"""

import json
import re
import time
import tomllib
from collections import Counter
from pathlib import Path
from urllib.request import urlopen

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from callers import METHODS
from oracle import Config

ADDRS = ('127.0.0.11', '127.0.0.12', '127.0.0.13', '127.0.0.14')
A11, A12, A13, A14 = ADDRS
PATH, FLOW, LOCAL = ('198.51.100.0', 24), '203.0.113.0/24', '0.0.0.0'
V4, FS = pb.ADDRESS_FAMILY_IPV4_UNICAST, pb.ADDRESS_FAMILY_IPV4_FLOWSPEC
STATUS = ('unspecified', 'none', 'pending', 'confirmed', 'aborted',
          'auto_reverted', 'auto_revert_failed', 'abort_failed')
OWNERS = ('a', 'b')
PE, PD = pb.BGP_EVENT_TYPE_PEER_ENABLED, pb.BGP_EVENT_TYPE_PEER_DISABLED
PA, PR = pb.BGP_EVENT_TYPE_PEER_ADDED, pb.BGP_EVENT_TYPE_PEER_REMOVED
SE, SL = pb.BGP_EVENT_TYPE_SESSION_ESTABLISHED, pb.BGP_EVENT_TYPE_SESSION_LOST


def eventually(probe, seconds=8):
    end = time.monotonic() + seconds
    while True:
        try:
            return probe()
        except AssertionError:
            if time.monotonic() >= end:
                raise
        time.sleep(.02)


def config_of(doc):
    rows = doc.get('neighbors', [])
    by = {n['address']: n for n in rows}
    assert len(by) == len(rows), ('duplicate neighbor', rows)
    present = A14 in by
    assert set(by) == {A11, A12, A13} | ({A14} if present else set()), sorted(by)
    edge = doc['policy']['definitions']['edge']
    assert edge.get('default_action') in ('permit', 'deny') and by[A11].get('export_policy_chain') == ['edge']
    assert all(not n.get('export_policy_chain') for a, n in by.items() if a != A11), by
    return Config(by[A11].get('description', ''), present, edge['default_action'] == 'deny')


def audit_records(path):
    """Structured grpc_authz audit decisions from one daemon log path."""
    out = []
    for line in Path(path).read_text().split('\n')[:-1]:
        entry = json.loads(line) if line.strip() else {}
        fields = entry.get('fields', entry)
        if (fields.get('message', entry.get('message')) == 'gRPC authorization audit decision'
                and entry.get('target', fields.get('target')) in (None, 'grpc_authz')):
            out.append(fields)
    return out


def check_audit(lab, calls, log=None):
    """Match caller RPCs to the audit log; plan and stream-plan setup excluded."""
    want, ambiguous = Counter(), Counter()
    for call in calls:
        method = METHODS.get(call.op)
        if method:
            if call.code in ('UNKNOWN', 'CANCELLED', 'DEADLINE_EXCEEDED', 'UNAVAILABLE'):
                ambiguous[method] += 1
            else:
                result = 'handler_ok' if call.code == 'OK' else 'handler_' + call.code.lower()
                want[method, result] += 1
    want['PlanConfigTransaction', 'handler_ok'] += 1  # Lab.start() plans; token calls are in calls
    tracked = set(METHODS.values())
    have = Counter((f.get('method'), f.get('result')) for f in audit_records(log or lab.log)
                   if f.get('method') in tracked)
    for method in {m for m, _ in want} | {m for m, _ in have}:
        pair = [(k, v) for k, v in want.items() if k[0] == method]
        needed, got = sum(n for _, n in pair), sum(n for (m, _), n in have.items() if m == method)
        assert needed <= got <= needed + ambiguous[method] and all(have[m, r] >= n for (m, r), n in pair), (
            method, needed, got, ambiguous[method], have)


def metrics(lab):
    with urlopen(f'http://127.0.0.1:{lab.metrics}/metrics', timeout=5) as response:
        text = response.read().decode()
    out = {}
    for line in text.splitlines():
        if line and not line.startswith('#'):
            key, _, value = line.rpartition(' ')
            name, _, labels = key.partition('{')
            out[name, tuple(sorted(dict(re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', labels)).items()))] = float(value)
    return out


def gauge(samples, name, **labels):
    return samples.get((name, tuple(sorted(labels.items()))), 0.0)


def generation(holder):
    return int(holder.incarnation), int(holder.sequence)


def flow_parts(route):
    return [(c.type, c.prefix, c.value, c.offset) for c in route.components]


def _observe(lab, calls):
    running = tomllib.loads(lab.cfg.GetEffectiveConfig(pb.GetEffectiveConfigRequest(), timeout=5).toml)
    saved = config_of(tomllib.loads(Path(lab.path).read_text()))
    live = config_of(running)
    status = int(lab.cfg.GetConfigTransactionStatus(
        pb.GetConfigTransactionStatusRequest(), timeout=5).confirmation.status)
    assert 0 <= status < len(STATUS), status
    ns, rs, ins, evs = (rpc.NeighborServiceStub(lab.ch), rpc.RibServiceStub(lab.ch),
                        rpc.InjectionServiceStub(lab.ch), rpc.EventServiceStub(lab.ch))
    listed = ns.ListNeighbors(pb.ListNeighborsRequest(), timeout=5)
    rows = {r.config.address: r for r in listed.neighbors}
    expected = {A11, A12, A13} | ({A14} if live.present else set())
    assert listed.rib_status == pb.NEIGHBOR_RIB_STATUS_AVAILABLE and len(rows) == len(listed.neighbors)
    assert set(rows) == expected and all(not r.stale for r in rows.values()), (sorted(rows), sorted(expected))
    drained = bool(rows[A12].graceful_shutdown_advertise_intent)
    disabled = rows[A13].admin_state == pb.NEIGHBOR_ADMIN_STATE_OPERATOR_DISABLED
    assert all(r.HasField('graceful_shutdown_advertise_intent')
               and (r.admin_state in (pb.NEIGHBOR_ADMIN_STATE_ENABLED, pb.NEIGHBOR_ADMIN_STATE_OPERATOR_DISABLED)
                    if a == A13 else r.admin_state == pb.NEIGHBOR_ADMIN_STATE_ENABLED)
               and bool(r.graceful_shutdown_advertise_intent) == (a == A12 and drained)
               and r.config.description == (live.desc if a == A11 else a) for a, r in rows.items()), rows
    assert rows[A11].state == rows[A12].state == pb.SESSION_STATE_ESTABLISHED
    assert rows[A13].state == (pb.SESSION_STATE_IDLE if disabled else pb.SESSION_STATE_ESTABLISHED)
    assert lab.cli('config', 'effective') == running
    cli_status = lab.cli('config', 'status')['confirmation']
    assert cli_status['status'] == STATUS[status], cli_status
    lease_rows = ins.ListInjectionLeases(pb.ListInjectionLeasesRequest(), timeout=5).leases
    assert len({e.owner for e in lease_rows}) == len(lease_rows) and all(
        e.owner in OWNERS and e.lease_seconds == 120 and e.lease_remaining_ms > 0 for e in lease_rows)
    observed_leases = tuple(sorted((e.owner, generation(e.generation)) for e in lease_rows))
    by_owner = dict(observed_leases)
    attested = {c.arg for c in calls if c.op in ('path', 'flow') and c.code == 'OK'}
    leases = tuple(sorted((owner, gen if owner in attested else None) for owner, gen in observed_leases))
    recv = rs.ListReceivedRoutes(pb.ListRoutesRequest(neighbor_address=LOCAL, afi_safi=V4), timeout=5)
    assert not recv.next_page_token and len(recv.routes) <= 1, recv.routes
    route = recv.routes[0] if recv.routes else None
    if route:
        owner = route.injection_owner
        assert (route.prefix, route.prefix_length, route.peer_address, route.next_hop, route.HasField('lease_generation'), route.HasField('lease_remaining_ms')) == (PATH[0], PATH[1], LOCAL, '192.0.2.1', True, True), route
        assert owner in by_owner and generation(route.lease_generation) == by_owner[owner] and route.lease_remaining_ms > 0
    path = route.injection_owner if route else ''
    best = rs.ListBestRoutes(pb.ListRoutesRequest(afi_safi=V4), timeout=5)
    assert not best.next_page_token and [(r.prefix, r.prefix_length, r.peer_address, r.next_hop) for r in best.routes] == ([(PATH[0], PATH[1], LOCAL, '192.0.2.1')] if path else [])
    fsr = rs.ListFlowSpecRoutes(pb.ListFlowSpecRequest(afi_safi=FS, received_peer_address=LOCAL, page_size=1000), timeout=5)
    assert fsr.received_view and not fsr.advertised_view and len(fsr.received_routes) <= 1
    entry = fsr.received_routes[0] if fsr.received_routes else None
    flow_route = entry.route if entry else None
    if flow_route:
        owner = flow_route.injection_owner
        assert entry.selected and (flow_route.peer_address, flow_route.rd, flow_route.afi_safi) == (LOCAL, '', FS)
        assert flow_parts(flow_route) == [(1, FLOW, '', 0)] and [a.WhichOneof('action') for a in flow_route.actions] == ['traffic_rate']
        assert flow_route.actions[0].traffic_rate.rate == 0.0 and flow_route.HasField('lease_generation') and flow_route.HasField('lease_remaining_ms')
        assert owner in by_owner and generation(flow_route.lease_generation) == by_owner[owner] and flow_route.lease_remaining_ms > 0
    flow = flow_route.injection_owner if flow_route else ''
    loc_fs = rs.ListFlowSpecRoutes(pb.ListFlowSpecRequest(afi_safi=FS, page_size=1000), timeout=5)
    assert len(loc_fs.routes) == int(bool(flow)) and all(r.peer_address == LOCAL and flow_parts(r)[0][:2] == (1, FLOW) for r in loc_fs.routes)
    for owner, gen in by_owner.items():
        keys = ins.ListLeasedKeys(pb.ListLeasedKeysRequest(owner=owner), timeout=5)
        assert keys.HasField('generation') and generation(keys.generation) == gen and not keys.next_page_token
        assert all(k.lease_remaining_ms > 0 and generation(k.generation) == gen for k in keys.keys)
        modes = [(k.WhichOneof('key'), (k.path.prefix, k.path.prefix_length, k.path.path_id) if k.WhichOneof('key') == 'path'
                  else (k.flow_spec.afi_safi, flow_parts(k.flow_spec), k.flow_spec.rd)) for k in keys.keys]
        want = ([('path', (PATH[0], PATH[1], 0))] if path == owner else []) + ([('flow_spec', (FS, [(1, FLOW, '', 0)], ''))] if flow == owner else [])
        assert modes == want, (owner, modes)
    route_events = rs.ListRouteEvents(pb.ListRouteEventsRequest(limit=4096), timeout=5).events
    ids = [e.event_id for e in route_events]
    assert all(i > 0 for i in ids) and ids == sorted(set(ids)), ids
    for event in route_events:
        source = (event.previous_peer_address if event.event_type == pb.ROUTE_EVENT_TYPE_WITHDRAWN
                  else event.peer_address)
        assert (event.prefix, event.prefix_length) == PATH and source == LOCAL, event
    kinds = [e.event_type for e in route_events if e.event_type != pb.ROUTE_EVENT_TYPE_POLICY_FILTERED]
    assert all(e.target_peer_address == A11 and live.deny for e in route_events
               if e.event_type == pb.ROUTE_EVENT_TYPE_POLICY_FILTERED)
    expired = any(c.op == 'lease_expiry' for c in calls)
    expected_events = [pb.ROUTE_EVENT_TYPE_ADDED] if path or expired else []
    if expired:
        expected_events.append(pb.ROUTE_EVENT_TYPE_WITHDRAWN)
    assert kinds == expected_events, route_events

    session_events = evs.ListSessionEvents(pb.ListSessionEventsRequest(limit=4096), timeout=5).events
    last_admin, last_presence, last_est = {}, {}, {}
    for event in session_events:
        body, stamp = event.session, event.timestamp_unix_ms
        assert event.category == pb.EVENT_CATEGORY_SESSION and event.HasField('session') and event.peer_address == body.peer_address in ADDRS
        assert event.event_type == body.event_type and stamp == body.timestamp_unix_ms > 0
        for bucket, ets in ((last_admin, (PE, PD)), (last_presence, (PA, PR)), (last_est, (SE, SL))):
            if event.event_type in ets:
                bucket[body.peer_address] = event.event_type
    assert last_admin == {a: PD if a == A13 and disabled else PE for a in ADDRS}, last_admin
    assert last_presence == {a: PR if a == A14 and not live.present else PA for a in ADDRS}, last_presence
    assert all(last_est.get(a) == SE for a in [A11, A12] + ([A13] if not disabled else []))
    assert not disabled or A13 not in last_est or last_est[A13] == SL, last_est
    samples = metrics(lab)
    assert gauge(samples, 'bgp_injection_leases') == len(observed_leases), observed_leases
    assert gauge(samples, 'bgp_injection_lease_expiries_total', owner='a') == sum(c.op == 'lease_expiry' for c in calls)
    for operation, expected_count in [('boot_revert', lab.boot_revert), ('confirm', status == 3),
                                      ('abort', status == 4), ('auto_revert', status == 5)]:
        assert gauge(samples, 'bgp_config_transaction_lifecycle_total',
                     operation=operation, outcome='success') == expected_count, (operation, status)
    assert gauge(samples, 'bgp_peer_admin_enabled', interface='', peer=A13) == (0 if disabled else 1)
    for addr in expected - {A13}:
        assert gauge(samples, 'bgp_peer_admin_enabled', interface='', peer=addr) == 1, addr
    for name, labels, wanted in [
            ('bgp_rib_loc_prefixes', {'family': 'ipv4_unicast'}, bool(path)),
            ('bgp_rib_loc_prefixes', {'family': 'ipv4_flowspec'}, bool(flow)),
            ('bgp_rib_prefixes', {'peer': LOCAL, 'family': 'ipv4_unicast'}, bool(path)),
            ('bgp_rib_prefixes', {'peer': LOCAL, 'family': 'ipv4_flowspec'}, bool(flow))]:
        assert gauge(samples, name, **labels) == int(wanted), (name, labels, wanted)
    for addr, row in rows.items():
        if addr == A13 and disabled:
            continue
        assert row.state == pb.SESSION_STATE_ESTABLISHED and row.rib_status == pb.NEIGHBOR_RIB_STATUS_AVAILABLE, row
        families, allowed = set(row.config.families), not (addr == A11 and live.deny)
        want_v4 = int(bool(path) and allowed and 'ipv4_unicast' in families)
        want_fs = int(bool(flow) and allowed and 'ipv4_flowspec' in families)
        ads = rs.ListAdvertisedRoutes(pb.ListRoutesRequest(neighbor_address=addr, afi_safi=V4), timeout=5)
        assert not ads.next_page_token and len(ads.routes) == want_v4 and (not want_v4 or (ads.routes[0].prefix, ads.routes[0].prefix_length, ads.routes[0].next_hop) == (PATH[0], PATH[1], '192.0.2.1'))
        if 'ipv4_flowspec' in families:
            fads = rs.ListFlowSpecRoutes(pb.ListFlowSpecRequest(afi_safi=FS, advertised_peer_address=addr, page_size=1000), timeout=5)
            assert fads.advertised_view and not fads.received_view and len(fads.routes) == want_fs and (not want_fs or (fads.routes[0].peer_address == LOCAL and flow_parts(fads.routes[0])[0][:2] == (1, FLOW)))
        assert gauge(samples, 'bgp_rib_adj_out_prefixes', peer=addr, family='ipv4_unicast') == want_v4, addr
        assert gauge(samples, 'bgp_rib_adj_out_prefixes', peer=addr, family='ipv4_flowspec') == want_fs, addr
    check_audit(lab, calls)
    return {'saved': saved, 'live': live, 'status': status, 'disabled': disabled,
            'drained': drained, 'path': path, 'flow': flow, 'leases': leases}


def capture(lab, calls):
    """Return the observed State fields once every checked surface agrees."""
    return eventually(lambda: _observe(lab, calls))
