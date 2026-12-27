"""Documented policy, .rpol and dataset limits on a running daemon."""
import re
from neighbors import connect, ready
from lab import Lab, config, pb, refused, until

BASE = '[[neighbors]]\naddress = "192.0.2.2"\nremote_asn = 65001\nadmin_down = true\n'
LIVE = '[[neighbors]]\naddress = "127.0.0.2"\nremote_asn = 65001\n'
def _cfg(extra='', neighbor=BASE):
    return config(extra=neighbor + extra, global_='ebgp_requires_policy = false\n')
def _ok(d, text):
    r = d.reload(text); assert r.outcome == 'complete', (r.outcome, r.failure_detail, d.logs()[-1500:]); return r
def _reject(d, text, pattern):
    offset = len(d.logs())
    r = d.reload(text); detail = r.failure_detail + '\n' + d.logs()[offset:]
    assert r.outcome == 'rejected_no_effect', (r.outcome, detail[-2500:])
    assert re.search(pattern, detail), (pattern, detail[-3000:]); return r
def _stats(d):
    resp = d.service('Policy').GetPolicyStats(pb.GetPolicyStatsRequest(direction='both'))
    return {x.name: x for x in resp.datasets}
def case_policy_catalog_references_and_names():
    with Lab(_cfg()) as d:
        ps, empty = d.service('Policy'), pb.PolicyDefinition(default_action='permit')
        for name, pattern in [('  ', 'name is required'), ('x(1)', r"must not contain '\(' or '\)'"),
                              ('rfc8212_missing_import_policy', 'reserved')]:
            with refused('INVALID_ARGUMENT', pattern):
                ps.SetPolicy(pb.SetPolicyRequest(name=name, definition=empty))
        with refused('INVALID_ARGUMENT', 'invalid policy action'):
            ps.SetPolicy(pb.SetPolicyRequest(name='bad', definition=pb.PolicyDefinition(default_action='allow')))
        with refused('INVALID_ARGUMENT', 'outside the supported range 1-6'):
            ps.SetPolicy(pb.SetPolicyRequest(name='bad', definition=pb.PolicyDefinition(default_action='permit',
                statements=[pb.PolicyStatement(action='permit', match_evpn_route_type=0)])))
        assert not ps.ListPolicies(pb.ListPoliciesRequest()).policies
        ps.SetPolicy(pb.SetPolicyRequest(name='tag', definition=pb.PolicyDefinition(default_action='permit',
            statements=[pb.PolicyStatement(action='permit', prefix='10.0.0.0/8')])))
        ps.SetNeighborSet(pb.SetNeighborSetRequest(name='peers', definition=pb.NeighborSetDefinition(addresses=['192.0.2.2'])))
        ps.SetPolicy(pb.SetPolicyRequest(name='uses-set', definition=pb.PolicyDefinition(default_action='permit',
            statements=[pb.PolicyStatement(action='permit', match_neighbor_set='peers')])))
        with refused('FAILED_PRECONDITION', 'still referenced'):
            ps.DeleteNeighborSet(pb.DeleteNeighborSetRequest(name='peers'))
        ps.DeletePolicy(pb.DeletePolicyRequest(name='uses-set'))
        ps.DeleteNeighborSet(pb.DeleteNeighborSetRequest(name='peers'))
        with refused('NOT_FOUND', 'not found'):
            ps.DeleteNeighborSet(pb.DeleteNeighborSetRequest(name='peers'))
        ps.SetNeighborSet(pb.SetNeighborSetRequest(name='peers', definition=pb.NeighborSetDefinition(remote_asns=[65001])))
        assert list(ps.GetNeighborSet(pb.GetNeighborSetRequest(name='peers')).definition.remote_asns) == [65001]
        ps.SetGlobalImportChain(pb.SetGlobalImportChainRequest(policy_names=['tag']))
        with refused('FAILED_PRECONDITION', 'still referenced'):
            ps.DeletePolicy(pb.DeletePolicyRequest(name='tag'))
        assert list(ps.GetGlobalPolicyChains(pb.GetGlobalPolicyChainsRequest()).import_policy_names) == ['tag']
        ps.ClearGlobalImportChain(pb.ClearGlobalImportChainRequest())
        ps.DeletePolicy(pb.DeletePolicyRequest(name='tag'))
        with refused('NOT_FOUND', 'not found'):
            ps.DeletePolicy(pb.DeletePolicyRequest(name='tag'))
        ps.SetPolicy(pb.SetPolicyRequest(name='tag', definition=empty))
        assert ps.GetPolicy(pb.GetPolicyRequest(name='tag')).name == 'tag'
        with refused('INVALID_ARGUMENT', 'name is required'):
            ps.SetNeighborSet(pb.SetNeighborSetRequest(name='   ', definition=pb.NeighborSetDefinition(remote_asns=[1])))
def case_rpol_module_graph_limits():
    with Lab(_cfg()) as d:
        root = d.file.parent / 'graph'
        deep = root / 'deep'; deep.mkdir(parents=True)
        (deep / 'm8.rpol').write_text('prefix-set ok { 192.0.2.0/24 }\n')
        for i in range(1, 8):
            (deep / f'm{i}.rpol').write_text(f'import "m{i+1}.rpol"\n')
        (deep / 'main.rpol').write_text('import "m1.rpol"\n')
        deep_cfg = _cfg('[policy]\nrpol_files = ["graph/deep/main.rpol"]\n')
        _ok(d, deep_cfg)
        (deep / 'm9.rpol').write_text('prefix-set x { 10.0.0.0/8 }\n')
        (deep / 'm8.rpol').write_text('import "m9.rpol"\n')
        _reject(d, deep_cfg, 'imports nest more than 8 deep')
        many = root / 'many'; many.mkdir()
        for i in range(63):
            (many / f'leaf{i}.rpol').write_text('# leaf\n')
        write_main = lambda count: (many / 'main.rpol').write_text(
            ''.join(f'import "leaf{i}.rpol"\n' for i in range(count)))
        write_main(63)
        many_cfg = _cfg('[policy]\nrpol_files = ["graph/many/main.rpol"]\n')
        _ok(d, many_cfg)
        (many / 'leaf63.rpol').write_text('# leaf\n'); write_main(64)
        _reject(d, many_cfg, 'module graph has more than 64 files')
        budget = root / 'budget'; budget.mkdir()
        main, head, size = budget / 'main.rpol', 'policy p { term t { accept } }\n#', 1024 * 1024
        main.write_text(head + 'x' * (size - len(head) - 1) + '\n')
        budget_cfg = _cfg('[policy]\nrpol_files = ["graph/budget/main.rpol"]\nrpol_max_graph_bytes = 1048576\n')
        _ok(d, budget_cfg)
        main.write_text(head + 'x' * (size - len(head)) + '\n')
        _reject(d, budget_cfg, 'resolved module graph exceeds 1048576 total source bytes')
        for value in [0, 1048575, 4294967297]:
            _reject(d, _cfg(f'[policy]\nrpol_max_graph_bytes = {value}\n'),
                    r'out of range; expected 1048576\.\.=4294967296')
        _ok(d, _cfg('[policy]\nrpol_max_graph_bytes = 4294967296\n'))
def case_rpol_compile_and_chain_bounds():
    with Lab(_cfg(neighbor=LIVE)) as d:
        peer = connect('127.0.0.2')
        ready(d, '127.0.0.2')
        root = d.file.parent / 'rp'; root.mkdir()
        members = ', '.join(str(n) for n in range(1, 4097))
        terms = '\n'.join(f'  term t{i} {{ for a in s {{ if a in deny {{ reject }} }} }}' for i in range(81))
        (root / 'c.rpol').write_text(
            f'asn-set deny {{ 65501 }}\nasn-set s {{ {members} }}\npolicy p {{\n{terms}\n}}\n'
            'policy p200 { term t { prepend as 65001 200; accept } }\n'
            'policy p100 { term t { prepend as 65001 100; accept } }\n')
        _ok(d, _cfg('[policy]\nrpol_files = ["rp/c.rpol"]\n', neighbor=LIVE))
        ps = d.service('Policy')
        chain = lambda: list(ps.GetGlobalPolicyChains(pb.GetGlobalPolicyChainsRequest()).import_policy_names)
        set_chain = lambda names: ps.SetGlobalImportChain(pb.SetGlobalImportChainRequest(policy_names=names))
        set_chain(['p'] * 3); assert chain() == ['p'] * 3  # 3 * 81 * 4096 <= MAX_EVAL_COST
        with refused('INVALID_ARGUMENT', 'MAX_EVAL_COST|policy chain too large'): set_chain(['p'] * 4)
        assert chain() == ['p'] * 3
        ps.ClearGlobalImportChain(pb.ClearGlobalImportChainRequest())
        with refused('INVALID_ARGUMENT', 'prepend.*255|at most 255'): set_chain(['p200', 'p100'])
        assert chain() == []
        set_chain(['p200']); assert chain() == ['p200']
        ps.ClearGlobalImportChain(pb.ClearGlobalImportChainRequest())
        test = lambda src, **kw: ps.TestPolicy(pb.TestPolicyRequest(
            rpol_source=src, policy='p', direction='export', **kw))
        def compiles(src, expected, pattern=None):
            r = test(src); assert r.compiled is expected, (src[:120], r.diagnostics)
            if pattern: assert re.search(pattern, r.diagnostics), r.diagnostics
        nested_if = lambda d: 'policy p { term t { ' + 'if route.med >= 0 { ' * d + 'accept' + ' }' * d + ' } }'
        arithmetic = lambda n: 'policy p { term t { set med 1' + ' + 1' * n + '; accept } }'
        nested_loop = lambda d: ('asn-set s { 1, 2 }\npolicy p { term t { ' +
            ''.join(f'for {c} in s {{ ' for c in 'abcde'[:d]) + 'add community 65009:9' + ' }' * d + ' accept } }')
        lets = lambda n: f'policy p {{ term t {{ {" ".join(f"let v{i} = {i};" for i in range(n))} accept }} }}'
        fn_chain = lambda n: (''.join(f'fn f{i}(x: u32) -> u32 {{ f{i+1}(x) + 1 }}\n' for i in range(1, n)) +
            f'fn f{n}(x: u32) -> u32 {{ x + 1 }}\n'
            'policy p { term t { if f1(route.med) >= 1000 { reject } accept } }')
        apply_chain = lambda n: 'policy p0 { term t { if route.med == 0 { accept } } }\n' + ''.join(
            f'policy {"p" if i == n else f"p{i}"} {{ term t {{ if apply(p{i-1}) {{ accept }} }} }}\n'
            for i in range(1, n + 1))
        aspath = lambda n, entry=None: (
            'as-path-set sp { ' + ', '.join(f'"{entry(i) if entry else f"_6{4512+i}_"}"' for i in range(n)) +
            ' }\npolicy p { term t { if route.as-path in sp { reject } accept } }')
        for src, ok, pat in [
            (arithmetic(127), True, None), (arithmetic(129), False, 'expression nesting exceeds 128 levels'),
            (re.sub(r'apply\(p\d+\)', lambda m: ' || '.join([m[0]]*4), apply_chain(8)),
             False, 'expands past 100000 IR nodes'),
            (nested_if(4), True, None), (nested_if(5), False, r'`if` statements nest more than 4 deep'),
            (nested_loop(4), True, None), (nested_loop(5), False, r'loops nest more than 4 deep'),
            (lets(64), True, None), (lets(65), False, r'more than 64 `let` bindings in one scope'),
            (fn_chain(8), True, None), (fn_chain(9), False, r'function call chain nests more than 8 deep'),
            (apply_chain(8), True, None), (apply_chain(9), False, r'`apply` chain nests policies more than 8 deep'),
            (aspath(512), True, None), (aspath(513), False, r'as-path-set `sp` exceeds the limit of 512 members'),
            (aspath(512, lambda _: '_64512_' + '|_64512_' * 17), False, r'exceeds the limit of 512 members or 65536'),
            ('policy p { term t { prepend as 65000 255; accept } }', True, None),
            ('policy p { term t { prepend as 65000 256; accept } }', False, r'prepend count 256 out of range'),
        ]:
            compiles(src, ok, pat)
        # Dry-run request bounds.
        simple = 'policy p { term t { accept } }'
        compiles(simple + '\n#' + 'x' * (4 * 1024 * 1024 - 100), True)
        with refused('OUT_OF_RANGE', r'decoded message length too large.*4194304'):
            test(simple + '\n#' + 'x' * (4 * 1024 * 1024 + 100))
        assert test(simple, show_changes=1000, show_rejected=1000).compiled
        for field in ['show_changes', 'show_rejected']:
            with refused('INVALID_ARGUMENT', f'{field} exceeds 1000'): test(simple, **{field: 1001})
        decls = lambda n: ''.join(f'dataset asn-set d{i}\n' for i in range(n))
        bound = [pb.TestPolicyDataset(name=f'd{i}', entries='64500\n') for i in range(16)]
        assert test(decls(16) + simple, datasets=bound).compiled
        with refused('INVALID_ARGUMENT', 'too many candidate datasets'):
            test(decls(16) + simple, datasets=bound + [pb.TestPolicyDataset(name='d16', entries='64500\n')])
        probe = decls(1) + 'policy p { term t { if peer.asn in d0 { reject } accept } }'
        with refused('INVALID_ARGUMENT', 'unbound candidate dataset|no binding'): test(probe)
        with refused('INVALID_ARGUMENT', 'duplicate candidate dataset'):
            test(probe, datasets=[pb.TestPolicyDataset(name='d0', entries='64500\n')] * 2)
        with refused('INVALID_ARGUMENT', 'candidate dataset "d0": line 1'):
            test(probe, datasets=[pb.TestPolicyDataset(name='d0', entries='bad\n')])
        cp = lambda **kw: ps.ComparePolicy(pb.ComparePolicyRequest(
            rpol_source=simple, peer='127.0.0.2', direction='export', **kw))
        assert cp(policies=['p'] * 64, max_samples=1000).compiled
        for policies in ([], ['p'] * 65):
            with refused('INVALID_ARGUMENT', 'policies must name 1 to 64 candidate members'): cp(policies=policies)
        with refused('INVALID_ARGUMENT', 'max_samples exceeds 1000'): cp(policies=['p'], max_samples=1001)
        peer.close()
def case_dataset_refresh_removal_and_reuse():
    with Lab(_cfg()) as d:
        root = d.file.parent / 'ds'; root.mkdir()
        (root / 'd.rpol').write_text('dataset asn-set customers\n'
            'policy ds { term t { if route.origin-as in customers { reject } accept } }\n')
        data = root / 'customers.list'; data.write_text('64500\n')
        cfg = _cfg('[policy]\nrpol_files = ["ds/d.rpol"]\n[policy.datasets.customers]\npath = "ds/customers.list"\n')
        _ok(d, cfg)
        row = until(lambda: _stats(d).get('customers'))
        assert (row.records, row.generation, row.last_error) == (1, 1, '')
        data.write_text('64501\n64500\n64502\n'); _ok(d, cfg)
        row = until(lambda: _stats(d)['customers'].records == 3 and _stats(d)['customers'])
        assert row.generation == 2 and row.last_error == ''
        _ok(d, cfg); assert _stats(d)['customers'].generation == 2  # same content is a no-op
        data.write_text('not-an-asn\n'); _reject(d, cfg, 'customers')
        row = _stats(d)['customers']
        assert (row.records, row.generation) == (3, 2) and 'line 1' in row.last_error
        assert re.search(r'bgp_policy_dataset_refresh_errors_total\{dataset="customers"\} 1', d.metrics())
        data.write_text('64501\n64500\n64502\n')  # accepted unchanged content clears the error
        _ok(d, cfg); row = _stats(d)['customers']
        assert (row.records, row.generation, row.last_error) == (3, 2, '')
        _ok(d, _cfg())  # remove rpol file and binding
        assert until(lambda: not _stats(d))
        until(lambda: 'dataset="customers"' not in d.metrics())
        _ok(d, cfg)  # reuse the name and file
        assert _stats(d)['customers'].records == 3 and _stats(d)['customers'].generation == 1

def case_dataset_declaration_chain_and_data_bounds():
    with Lab(_cfg()) as d:
        root = d.file.parent / 'bounds'; root.mkdir()
        bindings = lambda names: ''.join(f'[policy.datasets.{n}]\npath = "bounds/{n}.list"\n' for n in names)
        make = lambda names: [(root / f'{n}.list').write_text('64500\n') for n in names]
        unit = lambda ns: ''.join(f'dataset asn-set {n}\n' for n in ns)
        names = [f'd{i}' for i in range(16)]; make(names)
        (root / 'u.rpol').write_text(unit(names) + 'policy u { term t { if peer.asn in d0 { reject } accept } }\n')
        cfg16 = _cfg('[policy]\nrpol_files = ["bounds/u.rpol"]\n\n' + bindings(names))
        _ok(d, cfg16); assert until(lambda: len(_stats(d)) == 16)
        make(['d16'])
        (root / 'u.rpol').write_text(unit(names + ['d16']) +
            'policy u { term t { if peer.asn in d0 { reject } accept } }\n')
        cfg17 = _cfg('[policy]\nrpol_files = ["bounds/u.rpol"]\n\n' + bindings(names + ['d16']))
        _reject(d, cfg17, 'more than 16 dataset declarations in one compilation unit')
        assert len(_stats(d)) == 16
        def chain_unit(tag, count):
            ns = [f'{tag}{i}' for i in range(count)]; make(ns)
            probes = ' && '.join(f'peer.asn in {n}' for n in ns)
            (root / f'{tag}.rpol').write_text(unit(ns) +
                f'policy p{tag} {{ term t {{ if {probes} {{ reject }} accept }} }}\n')
            return ns
        a, b = chain_unit('a', 8), chain_unit('b', 8)
        chain_cfg = lambda ns: _cfg('[policy]\nrpol_files = ["bounds/a.rpol", "bounds/b.rpol"]\n'
            'import_chain = ["pa", "pb"]\n\n' + bindings(ns))
        _ok(d, chain_cfg(a + b)); assert until(lambda: len(_stats(d)) == 16)
        b9 = chain_unit('b', 9)
        _reject(d, chain_cfg(a + b9), r'references 17 datasets.*MAX_UNIT_DATASETS \(16\)')
        assert 'b8' not in _stats(d)
        (root / 'u.rpol').write_text(unit(names) +
            'policy u { term t { if peer.asn in d0 { reject } accept } }\n')
        _ok(d, cfg16); assert len(_stats(d)) == 16  # chain removed, 16 unused datasets remain
        # One dataset file: records and byte bounds.
        make(['one'])
        (root / 'one.rpol').write_text('dataset asn-set one\npolicy one { term t { accept } }\n')
        one_cfg = _cfg('[policy]\nrpol_files = ["bounds/one.rpol"]\n\n' + bindings(['one']))
        path = root / 'one.list'
        path.write_text('1\n' * 1_000_000); _ok(d, one_cfg)
        assert until(lambda: _stats(d).get('one')).records == 1  # canonical duplicates collapse
        path.write_text('1\n' * 1_000_001); _reject(d, one_cfg, 'more than 1000000 records')
        assert _stats(d)['one'].records == 1 and 'line 1000001' in _stats(d)['one'].last_error
        limit = 64 * 1024 * 1024
        path.write_bytes(b'#' + b'x' * (limit - 2) + b'\n'); _ok(d, one_cfg)
        path.write_bytes(b'#' + b'x' * (limit - 1) + b'\n')
        _reject(d, one_cfg, 'larger than the 67108864-byte bound')
        assert _stats(d)['one'].last_error
