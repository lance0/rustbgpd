"""Native API and CLI limits: sizes, pages, streams, events, leases, injection, transactions."""
import re, time
from lab import Lab, config, pb, refused, until

def metric(d, name):
    return sum(float(m.group(1)) for line in d.metrics().splitlines()
               if (m := re.match(rf'{re.escape(name)}(?:\{{.*\}})? (\S+)$', line)))

def route(n=0): return pb.AddPathRequest(prefix='198.51.100.0', prefix_length=24, next_hop='192.0.2.2', path_id=n)
def lease(owner, seconds=5): return pb.InjectionLease(owner=owner, lease_seconds=seconds)

def flow_rule(rate=0.0):
    return pb.AddFlowSpecRequest(afi_safi=pb.ADDRESS_FAMILY_IPV4_FLOWSPEC,
        components=[pb.FlowSpecComponent(type=1, prefix='203.0.113.0/24')],
        actions=[pb.FlowSpecAction(traffic_rate=pb.FlowSpecTrafficRate(rate=rate))])

def case_watch_slots_release_retry():
    with Lab(config()) as d:
        event = d.service('Event')
        calls = [event.WatchEvents(pb.WatchEventsRequest(categories=[pb.EVENT_CATEGORY_ROUTE]), timeout=60) for _ in range(64)]
        until(lambda: metric(d, 'bgp_event_stream_subscribers') == 64)
        with refused('RESOURCE_EXHAUSTED', 'all 64 WatchEvents streams', 'WATCH_EVENTS_STREAM_LIMIT'):
            list(event.WatchEvents(pb.WatchEventsRequest(), timeout=2))
        calls.pop().cancel()
        until(lambda: metric(d, 'bgp_event_stream_subscribers') == 63)
        replacement = event.WatchEvents(pb.WatchEventsRequest(categories=[pb.EVENT_CATEGORY_ROUTE]), timeout=60)
        until(lambda: metric(d, 'bgp_event_stream_subscribers') == 64)
        calls.append(replacement)
        for call in calls:
            call.cancel()
        until(lambda: metric(d, 'bgp_event_stream_subscribers') == 0)

def case_injection_bounds_and_sizes():
    with Lab(config()) as d:
        inj = d.service('Injection')
        for value, pattern in [('', '1..=64'), ('x' * 65, '1..=64'), ('bad!', 'only A-Z')]:
            with refused('INVALID_ARGUMENT', pattern):
                inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(), lease=lease(value)))
        inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(1), lease=lease('a' * 64, 5)))
        for seconds, pattern in [(4, '5..=3600'), (3601, '5..=3600')]:
            with refused('INVALID_ARGUMENT', pattern):
                inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(2), lease=lease('b', seconds)))
        inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(2), lease=lease('b', 3600)))
        win = inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='w', window_seconds=1))
        assert win.window_remaining_ms == 1000
        assert inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='w', window_seconds=120)).window_remaining_ms == 120000
        for seconds in [0, 121]:
            with refused('INVALID_ARGUMENT', '1..=120'):
                inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='w', window_seconds=seconds))
        with refused('INVALID_ARGUMENT', '1..=64'):
            inj.ListLeasedKeys(pb.ListLeasedKeysRequest(owner='x' * 65))
        good = [pb.LeasedPathKey(prefix=f'10.{i >> 8}.{i & 255}.0', prefix_length=24) for i in range(1000)]
        assert len(inj.BatchListPathExportDispositions(
            pb.BatchListPathExportDispositionsRequest(keys=good, page_size=1001)).routes) == 1000
        for keys in ([], good + [pb.LeasedPathKey(prefix='10.9.9.0', prefix_length=24)]):
            with refused('INVALID_ARGUMENT', '1 to 1000'):
                inj.BatchListPathExportDispositions(pb.BatchListPathExportDispositionsRequest(keys=keys))
        huge = pb.AddPathRequest(prefix='198.51.100.1', prefix_length=32, next_hop='192.0.2.2', communities=list(range(20000)))
        with refused('INVALID_ARGUMENT', 'one UPDATE carries at most 65535'):
            inj.AddPath(huge)
        assert inj.AddPath(pb.AddPathRequest(prefix='198.51.100.1', prefix_length=32, next_hop='192.0.2.2', communities=[1])).outcome == 1
        big = ' & '.join(f'={i}' for i in range(2200))
        with refused('INVALID_ARGUMENT', 'FlowSpec NLRI rule length'):
            inj.AddFlowSpec(pb.AddFlowSpecRequest(afi_safi=pb.ADDRESS_FAMILY_IPV4_FLOWSPEC,
                components=[pb.FlowSpecComponent(type=4, value=big)]))
        assert inj.AddFlowSpec(flow_rule()).outcome == 1
        with refused('FAILED_PRECONDITION', 'held by no owner', 'KEY_UNOWNED'):
            inj.AddLeasedPath(pb.AddLeasedPathRequest(path=pb.AddPathRequest(prefix='198.51.100.1',
                prefix_length=32, next_hop='192.0.2.2'), lease=lease('late')))

def case_route_pages_and_event_history():
    count = 4097
    with Lab(config()) as d:
        inj, rib = d.service('Injection'), d.service('Rib')
        for i in range(count):
            inj.AddPath(pb.AddPathRequest(prefix=f'10.{(i >> 8) & 255}.{i & 255}.0', prefix_length=24, next_hop='192.0.2.2'))
        first = rib.ListBestRoutes(pb.ListRoutesRequest(page_size=1001))
        assert first.total_count == count and len(first.routes) == 1000
        assert len(rib.ListBestRoutes(pb.ListRoutesRequest(page_size=0)).routes) == 100
        bad_token = first.next_page_token
        seen, token = 0, bad_token
        while token:
            seen += len(first.routes)
            first = rib.ListBestRoutes(pb.ListRoutesRequest(page_size=1000, page_token=token))
            token = first.next_page_token
        assert seen + len(first.routes) == count
        with refused('INVALID_ARGUMENT', 'different|scope|filter|token'):
            rib.ListBestRoutes(pb.ListRoutesRequest(page_size=10, page_token=bad_token, prefix_filter='10.0.0.0', prefix_filter_length=24))
        events = rib.ListRouteEvents(pb.ListRouteEventsRequest(limit=0)).events
        assert len(events) == 4096 and events == sorted(events, key=lambda e: e.event_id)
        assert len(rib.ListRouteEvents(pb.ListRouteEventsRequest(limit=10000)).events) == 4096
        assert list(rib.ListRouteEvents(pb.ListRouteEventsRequest(limit=1)).events) == [events[-1]]
        inj.DeletePath(pb.DeletePathRequest(prefix='10.0.0.0', prefix_length=24))
        newest = rib.ListRouteEvents(pb.ListRouteEventsRequest(limit=1)).events[0]
        assert newest.event_id > events[-1].event_id
        assert 'route limit must be from 1 through 1000' in d.cli('rib', '--limit', '0', ok=False)
        assert 'route limit must be from 1 through 1000' in d.cli('rib', '--limit', '1001', ok=False)
        assert '0 is not a limit' in d.cli('events', '--limit', '0', ok=False)

def case_session_event_history():
    with Lab(config(extra='[[neighbors]]\naddress = "192.0.2.2"\nremote_asn = 65001\n')) as d:
        nbr, ev = d.service('Neighbor'), d.service('Event')
        for _ in range(2050):
            nbr.DisableNeighbor(pb.DisableNeighborRequest(address='192.0.2.2'))
            nbr.EnableNeighbor(pb.EnableNeighborRequest(address='192.0.2.2'))
        page = ev.ListSessionEvents(pb.ListSessionEventsRequest(limit=0))
        assert len(page.events) == 4096 and page.evicted_total >= 4 and page.oldest_retained_unix_ms > 0
        one = ev.ListSessionEvents(pb.ListSessionEventsRequest(limit=1)).events
        assert len(one) == 1 and one[0].timestamp_unix_ms >= page.oldest_retained_unix_ms
        assert len(ev.ListSessionEvents(pb.ListSessionEventsRequest(limit=10000)).events) == 4096
        assert 'evicted' in d.cli('events', 'sessions', '--limit', '1').lower()

def case_evpn_event_pages_and_history():
    with Lab(config()) as d:
        inj, ev = d.service('Injection'), d.service('Event')
        add = pb.AddEvpnRouteRequest(route_type=2, rd='65000:100', ethernet_tag=0, mac='02:00:00:aa:bb:cc',
            ip='10.0.0.5', label=100, next_hop='10.0.0.2', route_targets=['65000:100'])
        delete = pb.DeleteEvpnRouteRequest(route_type=2, rd='65000:100', ethernet_tag=0, mac='02:00:00:aa:bb:cc', ip='10.0.0.5')
        for _ in range(2050):
            inj.AddEvpnRoute(add)
            inj.DeleteEvpnRoute(delete)
        page = ev.ListEvpnEvents(pb.ListEvpnEventsRequest(limit=10000))
        assert len(page.events) == 256 and page.next_page_token
        total, pages = 0, 0
        while True:
            total += len(page.events)
            pages += 1
            if not page.next_page_token:
                break
            page = ev.ListEvpnEvents(pb.ListEvpnEventsRequest(limit=0, page_token=page.next_page_token))
        assert total == 4096 and pages == 16
        token = ev.ListEvpnEvents(pb.ListEvpnEventsRequest(limit=1)).next_page_token
        with refused('INVALID_ARGUMENT', 'token'):
            ev.ListEvpnEvents(pb.ListEvpnEventsRequest(limit=1, page_token=token, route_type_filter=3))

def case_lease_owner_cap_release_retry():
    with Lab(config()) as d:
        inj, rib = d.service('Injection'), d.service('Rib')
        for i in range(64):
            inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(i + 1), lease=lease(f'o{i}', 5)))
        assert len(inj.ListInjectionLeases(pb.ListInjectionLeasesRequest()).leases) == 64
        assert metric(d, 'bgp_injection_leases') == 64
        with refused('RESOURCE_EXHAUSTED', 'at most 64 owners', 'LEASE_OWNER_LIMIT'):
            inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(100), lease=lease('o64', 5)))
        until(lambda: metric(d, 'bgp_injection_leases') == 0, timeout=8)
        assert inj.ListInjectionLeases(pb.ListInjectionLeasesRequest()).leases == []
        assert metric(d, 'bgp_injection_lease_expiries_total') >= 64
        assert d.logs().count('injection lease expired') >= 64
        assert len(rib.ListReceivedRoutes(pb.ListRoutesRequest(neighbor_address='0.0.0.0')).routes) == 0
        assert inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(100), lease=lease('o64', 5))).result.outcome == 1

def case_lease_key_cap_and_paging():
    with Lab(config()) as d:
        inj = d.service('Injection')
        for i in range(16384):
            inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(i + 1), lease=lease('big', 60)))
        with refused('RESOURCE_EXHAUSTED', 'already holds 16384', 'LEASE_KEY_LIMIT'):
            inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(16385), lease=lease('big', 60)))
        page = inj.ListLeasedKeys(pb.ListLeasedKeysRequest(owner='big', page_size=1001))
        assert len(page.keys) == 1000 and page.next_page_token
        assert len(inj.ListLeasedKeys(pb.ListLeasedKeysRequest(owner='big', page_size=0)).keys) == 100
        inj.DeletePath(pb.DeletePathRequest(prefix='198.51.100.0', prefix_length=24, path_id=1, owner='big'))
        assert inj.AddLeasedPath(pb.AddLeasedPathRequest(path=route(16385), lease=lease('big', 60))).result.outcome == 1

def case_mutation_window_caps_release_retry():
    with Lab(config()) as d:
        inj = d.service('Injection')
        for _ in range(64):
            assert inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='one', window_seconds=1)).window_remaining_ms == 1000
        with refused('RESOURCE_EXHAUSTED', 'at most 64 live mutation windows', 'OWNER_WINDOW_LIMIT'):
            inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='one', window_seconds=1))
        time.sleep(1.1)
        assert inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='one', window_seconds=120)).window_remaining_ms == 120000
        # One window from owner "one" is live; fill the remaining 4095 slots.
        for owner in range(63):
            for _ in range(64):
                inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner=f'm{owner}', window_seconds=120))
        for _ in range(63): inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='m63', window_seconds=120))
        with refused('RESOURCE_EXHAUSTED', 'at most 4096 live mutation windows', 'GLOBAL_WINDOW_LIMIT'):
            inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='m63', window_seconds=120))

def case_guarded_flowspec_and_reasons():
    with Lab(config()) as d:
        inj = d.service('Injection')
        w = inj.IssueMutationWindow(pb.IssueMutationWindowRequest(owner='scrub', window_seconds=1)).window
        req = pb.AddGuardedFlowSpecRequest(rule=flow_rule(), lease=lease('scrub', 10), window=w, admission_revision=1)
        assert inj.AddGuardedFlowSpec(req).result.outcome == 1
        with refused('INVALID_ARGUMENT', 'nonzero|required|invalid'):
            inj.AddGuardedFlowSpec(pb.AddGuardedFlowSpecRequest(rule=flow_rule(1), lease=lease('scrub', 10),
                                                               window=w, admission_revision=0))
        with refused('FAILED_PRECONDITION', 'revision|payload', 'REVISION_MISMATCH'):
            inj.AddGuardedFlowSpec(pb.AddGuardedFlowSpecRequest(rule=flow_rule(1), lease=lease('scrub', 10), window=w, admission_revision=1))
        key = [pb.FlowSpecComponent(type=1, prefix='203.0.113.0/24')]
        with refused('FAILED_PRECONDITION', 'revision', 'REVISION_MISMATCH'):
            inj.DeleteGuardedFlowSpec(pb.DeleteGuardedFlowSpecRequest(afi_safi=pb.ADDRESS_FAMILY_IPV4_FLOWSPEC, components=key, owner='scrub', admission_revision=2))
        assert inj.DeleteGuardedFlowSpec(pb.DeleteGuardedFlowSpecRequest(afi_safi=pb.ADDRESS_FAMILY_IPV4_FLOWSPEC, components=key,
            owner='scrub', admission_revision=1)).outcome == pb.FLOW_SPEC_DELETE_OUTCOME_DELETED
        time.sleep(1.1)
        with refused('FAILED_PRECONDITION', 'window', 'WINDOW_NOT_LIVE'):
            inj.AddGuardedFlowSpec(pb.AddGuardedFlowSpecRequest(rule=flow_rule(), lease=lease('scrub', 10),
                                                               window=w, admission_revision=2))

def case_confirmed_transaction_timers():
    candidate = config(extra='[[neighbors]]\naddress = "192.0.2.50"\nremote_asn = 65001\n')
    with Lab(config()) as d:
        before = d.effective()
        plan = d.plan(candidate)
        assert plan.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, plan.human_text
        for kwargs, pattern in [({'confirm_id': 'x' * 129}, 'at most 128'),
                                ({'confirm_id': 'x', 'confirm_timeout_seconds': 86401}, '<= 86400'),
                                ({'confirm_timeout_seconds': 120}, 'confirm_id is required'),
                                ({'confirm_id': '   '}, 'confirm_id is required'),
                                ({'confirm_id': 'bad\nid'}, 'control characters')]:
            with d.unchanged(), refused('INVALID_ARGUMENT', pattern):
                d.cfg.ApplyConfigTransaction(pb.ApplyConfigTransactionRequest(
                    candidate_toml=candidate, expected_runtime_snapshot_token=d.plan(candidate).runtime_snapshot_token, **kwargs))
        assert '128 characters' in d.cli('config', 'apply', str(d.file), '--expected-runtime-snapshot-token', 't',
                                        '--confirm-id', 'x' * 129, ok=False)
        assert '86400' in d.cli('config', 'apply', str(d.file), '--expected-runtime-snapshot-token', 't',
                                '--confirm-id', 'x', '--confirm-timeout', '86401', ok=False)
        with refused('INVALID_ARGUMENT', '>= 1'):
            d.cfg.RollbackConfigTransaction(pb.RollbackConfigTransactionRequest(index=0))
        with refused('INVALID_ARGUMENT', '>= 1'):
            d.cfg.PreviewConfigRollback(pb.PreviewConfigRollbackRequest(index=0))
        result = d.apply(candidate, confirm_id='x' * 128)
        assert result.confirmation.timeout_seconds == 600
        assert result.confirmation.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_PENDING
        d.cfg.AbortConfigTransaction(pb.AbortConfigTransactionRequest(confirm_id='x' * 128))
        assert d.effective() == before
        result = d.apply(candidate, confirm_id='max', confirm_timeout_seconds=86400)
        assert result.confirmation.timeout_seconds == 86400
        d.cfg.AbortConfigTransaction(pb.AbortConfigTransactionRequest(confirm_id='max'))
        result = d.apply(candidate, confirm_id='short', confirm_timeout_seconds=1)
        assert result.confirmation.timeout_seconds == 1
        until(lambda: d.cfg.GetConfigTransactionStatus(pb.GetConfigTransactionStatusRequest()).confirmation.status
              == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_AUTO_REVERTED, timeout=10)
        assert d.effective() == before and '192.0.2.50' not in d.file.read_text()
        with refused('FAILED_PRECONDITION', 'pending', 'CONFIG_NO_PENDING_TRANSACTION'):
            d.cfg.AbortConfigTransaction(pb.AbortConfigTransactionRequest(confirm_id='short'))
        with refused('FAILED_PRECONDITION', 'pending', 'CONFIG_NO_PENDING_TRANSACTION'):
            d.cfg.ConfirmConfigTransaction(pb.ConfirmConfigTransactionRequest(confirm_id='short'))
        assert d.apply(candidate, confirm_id='retry').confirmation.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_PENDING
        d.cfg.AbortConfigTransaction(pb.AbortConfigTransactionRequest(confirm_id='retry'))
        assert d.effective() == before
