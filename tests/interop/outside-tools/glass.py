"""Real Alice-LG 6.2.0 over the Birdwatcher adapter, plus Bird's Eye routes."""
import json, subprocess as sp, time
import urllib.error as ue, urllib.parse as up, urllib.request as ur
from collections import Counter

REJECT, PAGE = '198.51.100.0/24', 100
NOT_UP = {'down', 'start', 'active', 'opensent', 'openconfirm'}
REASONS = {  # kind -> adapter field, token, detail fragment, large community
    'reject': ('reject_reason', 'policy_reject', 'inbound', [64496, 65520, 1]),
    'split': ('noexport_reason', 'split_horizon', 'split horizon', [64496, 65521, 1]),
    'export': ('noexport_reason', 'export_policy', 'outbound', [64496, 65521, 7])}
REJECT_LABELS = {1: 'Denied by import policy'}
NOEXPORT_LABELS = {1: 'Route originated from the target peer', 7: 'Denied by export policy'}

_q = lambda value: up.quote(value, safe='')

def _med(route):
    med = (route.get('bgp') or {}).get('med'); assert type(med) is int, route; return med

def _counter(routes):
    return Counter((prefix, int(med)) for (prefix, _), med in routes.items())

class Reader:
    def __init__(self, lab):
        self.lab, self.root, self.procs = lab, lab.root, {}
        self.ap, self.ah = lab.port(), lab.port()
        self.adapter, self.alice = f'http://{lab.host}:{self.ap}', f'http://{lab.host}:{self.ah}'

    def config(self):
        return ''

    def _get(self, base, path):
        try:
            with ur.urlopen(base + path, timeout=10) as response:
                assert response.status == 200, response.status
                return json.load(response)
        except ue.HTTPError as error:
            raise AssertionError(f'{path}: HTTP {error.code} {error.read(500).decode("utf-8", "replace")}') from None
        except (OSError, ue.URLError, json.JSONDecodeError) as error:
            for name, proc in self.procs.items():
                if proc.poll() is not None:
                    log = self.root / f'glass-{name}.log'
                    raise AssertionError(f'{name} exited {proc.returncode}: {log.read_text(errors="replace")[-1000:]}') from None
            raise AssertionError(f'{path}: {error}') from None

    def _spawn(self, name, argv):
        with (self.root / f'glass-{name}.log').open('wb') as out:
            self.procs[name] = sp.Popen(argv, stdout=out, stderr=sp.STDOUT, stdin=sp.DEVNULL)

    def start(self):
        def ready(base, path, check):
            def probe():
                doc = self._get(base, path); assert check(doc), doc; return doc
            self.lab.until(probe)
        self._spawn('adapter', [
            'birdwatcher-adapter', '--grpc-addr', f'unix://{self.root / "grpc.sock"}',
            '--listen', f'{self.lab.host}:{self.ap}', '--max-routes', '100000',
            '--max-scan-routes', '100000', '--max-lpm-scan-routes', '100000'])
        ready(self.adapter, '/status', lambda d: d['api']['version'].startswith('rustbgpd ')
              and d['status']['router_id'] == '10.254.0.1')
        reject = '\n'.join(f'64496:65520:{i} = {v}' for i, v in REJECT_LABELS.items())
        noexport = '\n'.join(f'64496:65521:{i} = {v}' for i, v in NOEXPORT_LABELS.items())
        (self.root / 'alice.conf').write_text('\n'.join([
            '[server]', f'listen_http = {self.lab.host}:{self.ah}', 'http_timeout = 15',
            'enable_prefix_lookup = true', 'enable_neighbors_status_refresh = true',
            'routes_store_refresh_interval = 1', 'neighbors_store_refresh_interval = 1', 'asn = 65000',
            '[pagination]', f'routes_filtered_page_size = {PAGE}', f'routes_accepted_page_size = {PAGE}',
            f'routes_not_exported_page_size = {PAGE}', '[rejection_reasons]', reject,
            '[noexport]', 'load_on_demand = true', '[noexport_reasons]', noexport,
            '[source.rs0]', '[source.rs0.birdwatcher]', f'api = {self.adapter}', 'type = single_table',
            'servertime_short = 2006-01-02 15:04:05']) + '\n')
        self._spawn('alice', ['alice-lg', '-config', str(self.root / 'alice.conf')])
        ready(self.alice, '/api/v1/status', lambda d: d.get('version') == '6.2.0')
        cfg = self._get(self.alice, '/api/v1/config')
        assert cfg['prefix_lookup_enabled'] is True and cfg['noexport']['load_on_demand'] is True, cfg
        for section, base, labels in (('reject_reasons', '64496:65520', REJECT_LABELS),
                                      ('noexport_reasons', '64496:65521', NOEXPORT_LABELS)):
            for i, label in labels.items():
                value = cfg[section]
                for part in f'{base}:{i}'.split(':'):
                    value = value[part]
                assert value == label, (section, i, value)

    def _model(self, state):
        configured, up = sorted(state.configured), state.up
        accepted, best, exported = state.accepted, state.best, state.exported
        rejected = {k: state.sent[k] for k in state.rejected}
        exported_prefixes = {prefix for prefix, _ in exported}
        return dict(cfg=configured, up=up, accepted=accepted, best=best, exported=exported, rejected=rejected,
                    pid={n: 'bgp_' + self.lab.peers[n].replace(':', '_') for n in configured},
                    counts={n: ((len({p for p, _ in accepted}), len(rejected), 0) if n == 'a'
                                else (0, 0, len(exported)) if n == 'b' else (0, 0, 0)) for n in configured},
                    noexport={'a': dict(best) if 'a' in up else {},
                              'b': {k: v for k, v in best.items() if k[0] not in exported_prefixes} if 'b' in up else {}})

    def _inventory(self, model):
        status = self._get(self.adapter, '/status')
        assert status['status']['router_id'] == '10.254.0.1' and status['status']['message'] == 'rustbgpd AS65000', status
        ids = sorted(model['pid'].values())
        symbols = self._get(self.adapter, '/symbols')['symbols']
        assert symbols == {'protocol': ids, 'routing table': ['master']}, symbols
        protocols = self._get(self.adapter, '/protocols/bgp')['protocols']
        assert set(protocols) == set(ids), sorted(protocols)
        neighbors = self._get(self.alice, '/api/v1/routeservers/rs0/neighbors')['neighbors']
        by_id = {row['id']: row for row in neighbors}
        assert len(by_id) == len(neighbors) and set(by_id) == set(ids), sorted(by_id)
        strip = lambda value: {k: v for k, v in value.items() if k != 'state_changed'}
        for name in model['cfg']:
            ip, asn, pid = self.lab.peers[name], self.lab.asn(name), model['pid'][name]
            is_up, (imported, filtered, exported) = name in model['up'], model['counts'][name]
            row, alice = protocols[pid], by_id[pid]
            assert row['protocol'] == pid and row['bird_protocol'] == 'BGP' and row['table'] == 'master', row
            assert row['neighbor_address'] == ip and row['neighbor_as'] == asn, row
            assert (row['state'] == 'up') == is_up and (is_up or row['state'] in NOT_UP), (name, row)
            assert row['routes'] == {'imported': imported, 'filtered': filtered, 'exported': exported}, (name, row)
            detail = self._get(self.adapter, f'/protocol/{pid}')['protocol']
            assert strip(detail) == strip(row), (name, detail, row)
            assert alice['address'] == ip and alice['asn'] == asn and alice['routeserver_id'] == 'rs0', alice
            assert (alice['state'] == 'up') == is_up and (is_up or alice['state'] in NOT_UP), (name, alice)
            assert (alice['routes_accepted'], alice['routes_filtered'], alice['routes_exported'],
                    alice['routes_received'], alice['routes_preferred']) == (
                imported, filtered, exported, imported + filtered, 0), (name, alice)

    def _reason(self, row, kind, community=None):
        field, token, fragment, default = REASONS[kind]
        assert (community or default) in ((row.get('bgp') or {}).get('large_communities') or []), (kind, row)
        if field in row:
            detail = str(row.get(field + '_detail', ''))
            assert row[field] == token and fragment in detail.lower(), (kind, row)

    def _adapter(self, path, expected, from_pid, reason=None, community=None, primaries=None):
        rows = self._get(self.adapter, path)['routes']
        if reason == 'reject':
            # Rejected-route retention omits MED (documented adapter shape).
            assert isinstance(rows, list) and Counter(r['network'] for r in rows) == Counter(p for p, _ in expected), (path, rows, expected)
            assert all('med' not in ((r.get('bgp') or {})) for r in rows), (path, rows)
        else:
            assert isinstance(rows, list) and Counter((r['network'], _med(r)) for r in rows) == _counter(expected), (path, rows, expected)
        for row in rows:
            assert row.get('from_protocol') == from_pid and isinstance(row.get('primary'), bool), (path, row)
            if reason:
                self._reason(row, reason, community)
        if primaries is not None:
            assert sum(row['primary'] for row in rows) == primaries, (path, rows, primaries)
        return rows

    def _alice(self, model, name, kind, expected, from_pid, reason=None):
        base = f'/api/v1/routeservers/rs0/neighbors/{model["pid"][name]}/routes/{kind}'
        key = {'received': 'imported', 'filtered': 'filtered', 'not-exported': 'not_exported'}[kind]
        total, rows = len(expected), []
        pages = (total + PAGE - 1) // PAGE
        for page in range(pages + 1):
            document = self._get(self.alice, base + ('' if page == 0 else f'?page={page}'))
            assert document['pagination'] == {'page': page, 'page_size': PAGE, 'total_pages': pages,
                                              'total_results': total}, (name, kind, page, document.get('pagination'), total)
            part = document[key]
            assert isinstance(part, list) and len(part) == min(PAGE, max(0, total - page * PAGE)), (name, kind, page, part)
            rows += part if page < pages else []
        assert Counter(row['network'] for row in rows) == Counter(prefix for prefix, _ in expected), (name, kind, rows, expected)
        for row in rows:
            # Alice-LG 6.2.0 parses only string BGP.med; the adapter's numeric
            # med becomes 0. Equal-prefix rows also collapse to the last path.
            assert _med(row) == 0 and row.get('neighbor_id') == from_pid, (name, kind, row)
            age = row.get('age')
            assert type(age) is int and 0 <= age < 10**18, (name, kind, row)
            if reason:
                self._reason(row, reason)

    def _views(self, model):
        accepted, best = model['accepted'], model['best']
        exported, rejected = model['exported'], model['rejected']
        a_id, b_id = model['pid'].get('a'), model['pid'].get('b')
        for name in model['cfg']:
            received, filtered, noexport = (
                (best, rejected, model['noexport']['a']) if name == 'a'
                else ({}, {}, model['noexport']['b']) if name == 'b' else ({}, {}, {}))
            pid = model['pid'][name]
            self._alice(model, name, 'received', received, pid)
            self._alice(model, name, 'filtered', filtered, pid, 'reject' if filtered else None)
            self._alice(model, name, 'not-exported', noexport, a_id if noexport else pid,
                        ('split' if name == 'a' else 'export') if noexport else None)
            routes = accepted if name == 'a' else {}
            self._adapter(f'/routes/protocol/{pid}', routes, pid, primaries=len(received))
            self._adapter(f'/routes/export/{pid}', exported if name == 'b' else {}, a_id)
            self._adapter(f'/routes/filtered/{pid}', filtered, pid, 'reject' if filtered else None)
            self._adapter(f'/routes/noexport/{pid}', noexport, a_id, 'split' if name == 'a' else 'export')
        self._adapter('/routes/table/master', accepted, a_id, primaries=len(best))
        self._adapter('/routes/table/master/filtered', rejected, a_id, 'reject' if rejected else None)
        if a_id is not None:
            self._adapter(f'/routes/lc-zwild/protocol/{a_id}/65000/1101', rejected, a_id,
                          'reject' if rejected else None, community=[65000, 1101, 0])
        prefixes = sorted({prefix for prefix, _ in accepted})
        samples = [next((p for p in prefixes if (':' in p) == v6), None) for v6 in (False, True)]
        samples.extend(p for p, i in accepted if i == 8)
        for prefix in dict.fromkeys(p for p in samples if p):
            wanted = {k: v for k, v in accepted.items() if k[0] == prefix}
            self._adapter(f'/route/{_q(prefix)}/protocol/{a_id}', wanted, a_id, primaries=1)
            rows = self._adapter(f'/route/{_q(prefix)}/table/master', wanted, a_id, primaries=1)
            assert rows[0]['primary'] and (prefix, _med(rows[0])) in _counter(best), rows
            if any(k[0] == prefix for k in exported):
                exp = {k: v for k, v in exported.items() if k[0] == prefix}
                self._adapter(f'/route/{_q(prefix)}/export/{b_id}', exp, a_id)

    def _slow(self, model):
        accepted, rejected = model['accepted'], model['rejected']
        prefix = min(p for p, _ in accepted)
        a_id, deadline, last = model['pid']['a'], time.monotonic() + 150, None
        queries = [prefix, REJECT, next(p for p, _ in accepted if ':' in p)]
        while time.monotonic() < deadline:
            try:
                status = self._get(self.alice, '/api/v1/status')
                assert status['routes']['total_routes'] == {'imported': len(accepted), 'filtered': len(rejected)}, status.get('routes')
                for query in queries:
                    doc = self._get(self.alice, f'/api/v1/lookup/prefix?q={_q(query)}&page_imported=0&page_filtered=0')
                    for side, routes in (('imported', accepted), ('filtered', rejected)):
                        wanted = {k: v for k, v in routes.items() if k[0].startswith(query)}
                        look, total = doc[side], len(wanted)
                        assert look['pagination'] == {'page': 0, 'page_size': PAGE,
                                                      'total_pages': (total + PAGE - 1) // PAGE,
                                                      'total_results': total}, (query, side, look.get('pagination'))
                        rows = look['routes']
                        assert isinstance(rows, list) and Counter(r['network'] for r in rows) == Counter(p for p, _ in wanted), (query, side, rows, wanted)
                        for row in rows:
                            assert _med(row) == 0 and row.get('neighbor_id') == a_id and row['neighbor']['id'] == a_id, (query, side, row)
                            assert row.get('state') == side and row['routeserver']['id'] == 'rs0', (query, side, row)
                            if side == 'filtered':
                                self._reason(row, 'reject')
                return
            except AssertionError as error:
                last, _ = error, time.sleep(1)
        raise last or AssertionError('slow prefix lookup timed out')

    def reverse(self, wrong):
        model = self._model(wrong)
        self.lab.reject('neighbors', self._inventory, model)
        pid = model['pid']['a']
        self.lab.reject('alice', self._alice, model, 'a', 'received', model['best'], pid)
        self.lab.reject('table', self._adapter, '/routes/table/master', model['accepted'], pid)

    def check(self, state):
        model = self._model(state)
        self.lab.until(lambda: self._inventory(model))
        self.lab.until(lambda: self._views(model))
        if self.lab.slow and state.event == 'large':
            self._slow(model)

    def close(self):
        for proc in self.procs.values():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except sp.TimeoutExpired:
                    proc.kill(); proc.wait()
        self.procs.clear()
