"""Check the running and durable sides separately, including refused writes."""

import tomllib

import grpc
import rustbgpd_pb2 as pb

from peers import addr

PREFIX = '127.0.0.32/27'
DESC = 'description = "control peer"'
EDGE = '[policy.definitions.edge]\ndefault_action = "permit"'
RELOADS = {
    'reload-hot-metadata': (DESC, 'description = "edited"'),
    'reload-session-rebuild': ('hold_time = 90', 'hold_time = 45'),
    'reload-policy-export': (EDGE, EDGE.replace('permit', 'deny')),
    'reload-import-policy': ('set_local_pref = 100', 'set_local_pref = 200'),
    'reload-restart-pinned': ('tcp_mss = 1200', 'tcp_mss = 1300'),
    'reload-group': ('hold_time = 90', 'hold_time = 45'),
    'reload-admission': ('enabled = false', 'enabled = true'),
}
ACTIONS = (*RELOADS, 'txn-commit', 'txn-commit-confirm', 'txn-rollback', 'dynamic-range-add', 'dynamic-range-remove')


def config(x, name):
    text = f'''[policy.definitions.guard]
default_action = "permit"
[[policy.definitions.guard.statements]]
action = "deny"
prefix = "22.0.0.0/8"
le = 32
{EDGE}
[[neighbors]]
address = "127.0.0.14"
remote_asn = 64514
families = ["ipv4_unicast"]
{DESC}
export_policy_chain = ["silent"]
'''
    if name == 'reload-import-policy':
        text += '''[policy]
import_chain = ["import-edge"]
[policy.definitions.import-edge]
[[policy.definitions.import-edge.statements]]
action = "permit"
prefix = "0.0.0.0/0"
le = 32
set_local_pref = 100
'''
    elif name == 'prepared-restart':
        text += 'graceful_restart = false\n'
    elif name == 'reload-session-rebuild':
        text += 'hold_time = 90\n'
    elif name == 'reload-group':
        text += 'peer_group = "control"\n[peer_groups.control]\nhold_time = 90\n'
    elif name == 'reload-restart-pinned':
        text += 'tcp_mss = 1200\n'
    elif name == 'reload-admission':
        text += '[inbound_admission]\nenabled = false\n'
    elif name.startswith('dynamic-range'):
        text += '[peer_groups.lab]\nfamilies = ["ipv4_unicast"]\nexport_policy_chain = ["silent"]\n'
        if name.endswith('remove'):
            text += f'[[dynamic_neighbors]]\nprefix = "{PREFIX}"\npeer_group = "lab"\nremote_asn = 64511\n'
    return text


def control(doc):
    return next(row for row in doc['neighbors'] if row['address'] == addr(14))


def effective(x):
    return tomllib.loads(x.call('GetEffectiveConfig').toml)


def reload_config(x, name, hit):
    old, new = RELOADS[name]
    assert x.text().count(old) == 1
    x.path.write_text(x.text().replace(old, new))
    record = x.reload(hit)
    hit('end')
    live = effective(x)
    peer = control(live)
    if name == 'reload-hot-metadata':
        assert peer['description'] == 'edited'
    elif name in ('reload-session-rebuild', 'reload-group'):
        assert peer['hold_time'] == 45, peer
    elif name == 'reload-policy-export':
        assert live['policy']['definitions']['edge']['default_action'] == 'deny'
    elif name == 'reload-import-policy':
        x.until(lambda: x.peers[11].requests and x.call(
            'ExplainBestPath', prefix='20.0.0.1', prefix_length=32).best_route.local_pref == 200)
    elif name == 'reload-restart-pinned':
        assert record.pending_restart_required_fields and peer['tcp_mss'] == 1200, record
    else:
        assert record.pending_restart_required_fields and not live.get('inbound_admission', {}).get('enabled'), record


def prepare(x, name):
    if name == 'txn-rollback':
        candidate = x.text().replace(DESC, 'description = "edited"')
        token = x.call('PlanConfigTransaction', candidate_toml=candidate).runtime_snapshot_token
        reply = x.call('ApplyConfigTransaction', candidate_toml=candidate, expected_runtime_snapshot_token=token)
        assert reply.status == 2 and control(effective(x))['description'] == 'edited', reply


def run(x, name, hit):
    if name in RELOADS:
        return reload_config(x, name, hit)
    before, live = x.path.read_text(), effective(x)
    dynamic = name.startswith('dynamic-range')
    confirm = name == 'txn-commit-confirm'
    if dynamic:
        adding = name.endswith('add')
        assert bool(x.call('ListDynamicNeighbors').ranges) != adding
        method = 'AddDynamicNeighbor' if adding else 'DeleteDynamicNeighbor'
        kwargs = ({'range': pb.DynamicNeighborRange(prefix=PREFIX, peer_group='lab', remote_asn=64511)}
                  if adding else {'prefix': PREFIX})
    else:
        if name == 'txn-rollback':
            method, kwargs = 'RollbackConfigTransaction', {'index': 1}
            plan = x.call('PreviewConfigRollback', **kwargs)
        else:
            method = 'ApplyConfigTransaction'
            kwargs = {'candidate_toml': before.replace(DESC, 'description = "edited"')}
            plan = x.call('PlanConfigTransaction', **kwargs)
        assert plan.status == 2 and plan.runtime_snapshot_token, plan
        kwargs['expected_runtime_snapshot_token'] = plan.runtime_snapshot_token
        if confirm:
            kwargs.update(confirm_id='review', confirm_timeout_seconds=120)
    if not confirm:
        hit('middle')
    try:
        reply = x.call(method, **kwargs)
    except grpc.RpcError as error:
        detail = error.details().lower()
        if 'snapshot changed' in detail:
            # Group membership can invalidate the plan before the first write.
            assert not dynamic and error.code() == grpc.StatusCode.FAILED_PRECONDITION, error
        else:
            assert x.disk_full and x.control[3], error
            assert error.code() in (grpc.StatusCode.INTERNAL, grpc.StatusCode.FAILED_PRECONDITION), error
            assert 'space' in detail or 'persist' in detail, error
        if confirm:
            hit('middle')
        assert before == x.path.read_text()
        hit('end')
        assert live == effective(x)
        return
    assert not x.disk_full, reply
    if not dynamic:
        assert reply.status == 2 and reply.committed_sections, reply
    if confirm:
        assert reply.confirmation.status == 2, reply
        hit('middle')
        result = x.call('ConfirmConfigTransaction', confirm_id='review')
        assert result.confirmation.status == 3, result
    hit('end')
    saved = tomllib.loads(x.path.read_text())
    if dynamic:
        want = [PREFIX] if adding else []
        assert [r.prefix for r in x.call('ListDynamicNeighbors').ranges] == want
        assert [r['prefix'] for r in saved.get('dynamic_neighbors', [])] == want
    else:
        expected = 'control peer' if name == 'txn-rollback' else 'edited'
        assert control(saved)['description'] == control(effective(x))['description'] == expected
