"""Distinguish a refused mutation from a lost reply and a terminal decision."""
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import time
import tomllib

from google.protobuf.field_mask_pb2 import FieldMask
import rustbgpd_pb2 as pb

CASES = ('reload', 'apply', 'mixed_new_neighbor', 'mixed_existing_neighbor', 'stream', 'start', 'confirm', 'expiry', 'abort', 'revert', 'rollback', 'api')
PEER = '[[neighbors]]\naddress = "127.0.0.12"\nremote_asn = 64512\nadmin_down = true\n'
CUSTOMER = '''peer_group = "customer"
[peer_groups.customer]
import_policy_chain = ["customer-in"]
[policy.definitions.customer-in]
default_action = "deny"
'''


def status(d):
    return d.service('Config').GetConfigTransactionStatus(pb.GetConfigTransactionStatusRequest(), timeout=3).confirmation


def apply(d, text, **kwargs):
    cfg = d.service('Config')
    plan = cfg.PlanConfigTransaction(pb.PlanConfigTransactionRequest(candidate_toml=text), timeout=3)
    assert plan.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, plan
    result = cfg.ApplyConfigTransaction(pb.ApplyConfigTransactionRequest(
        candidate_toml=text, expected_runtime_snapshot_token=plan.runtime_snapshot_token, **kwargs), timeout=8)
    assert result.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, result
    return result


def pending(d, seconds):
    earliest = int(time.time()) + seconds
    reply = apply(d, d.text, confirm_id='hold', confirm_timeout_seconds=seconds).confirmation
    meta = json.loads((d.state / 'commit-confirm-v3-metadata.json').read_bytes())
    assert d.locator.exists() and meta['confirm_id'] == reply.confirm_id == 'hold'
    assert reply.timeout_seconds == seconds and reply.deadline_unix_seconds > 0
    # Metadata predates the commit. The actual countdown starts at commit.
    assert reply.deadline_unix_seconds == status(d).deadline_unix_seconds
    assert earliest <= meta['deadline_unix_seconds'] <= reply.deadline_unix_seconds <= int(time.time()) + seconds
    assert (d.state / 'commit-confirm-v3-prior.toml').read_bytes() == d.prior


def setup(d):
    d.start()
    d.old = d.path.read_bytes()
    history = d.state / 'config-history'
    first = d.until(lambda: next(history.glob('v*.json'), None))
    d.prior = json.loads(first.read_bytes())['normalized_toml'].encode()
    d.locator = d.root / 'config.toml.commit-confirm-locator.json'
    d.text = d.old.decode() + PEER
    if d.name == 'mixed_new_neighbor':
        d.text += CUSTOMER
    if d.name == 'mixed_existing_neighbor':
        apply(d, d.text + CUSTOMER)
        d.old = d.prior = d.path.read_bytes()
        d.text = (d.text + CUSTOMER).replace('"deny"', '"permit"').replace('admin_down = true\n', 'admin_down = true\nhold_time = 45\n')
        d.text += PEER.replace('127.0.0.12', '127.0.0.13')
    if d.name == 'reload':
        d.path.write_text(d.text)
    if d.name in ('confirm', 'abort', 'expiry', 'revert'):
        pending(d, 1 if d.name == 'expiry' else 600)
    if d.name == 'revert':
        d.close()
        d.boot = True
    if d.name == 'rollback':
        apply(d, d.text)
    d.before = d.path.read_bytes()


def reload_config(d):
    cfg = d.service('Config')
    d.process.send_signal(signal.SIGHUP)
    result = d.until(lambda: cfg.GetLastSighupReload(pb.GetLastSighupReloadRequest(), timeout=3).record.outcome)
    if result != 'complete':
        assert result == 'rejected_no_effect', result
        raise subprocess.CalledProcessError(1, 'SIGHUP', result)


def act(d):
    if d.boot:
        d.start()
        return
    cfg = d.service('Config')
    if d.name == 'reload':
        reload_config(d)
    elif d.name in ('apply', 'mixed_new_neighbor', 'mixed_existing_neighbor'):
        apply(d, d.text)
    elif d.name == 'stream':
        data = d.text.encode()
        end = pb.StreamPlanConfigEnd(candidate_length=len(data), candidate_sha256=hashlib.sha256(data).digest())
        plan = pb.StreamPlanConfigTransactionRequest
        reply = cfg.StreamPlanConfigTransaction(iter([plan(metadata=pb.StreamPlanConfigMetadata(version=1)),
            plan(candidate_chunk=data), plan(end=end)]), timeout=3)
        assert reply.plan_token
        frame = pb.StreamApplyConfigTransactionRequest
        meta = pb.StreamApplyConfigMetadata(version=1, plan_token=reply.plan_token,
                                            expected_runtime_snapshot_token=reply.plan.runtime_snapshot_token)
        result = cfg.StreamApplyConfigTransaction(iter([frame(metadata=meta), frame(candidate_chunk=data),
                                                        frame(end=end)]), timeout=8)
        assert result.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, result
    elif d.name == 'start':
        pending(d, 600)
    elif d.name == 'confirm':
        cfg.ConfirmConfigTransaction(pb.ConfirmConfigTransactionRequest(confirm_id='hold'), timeout=5)
    elif d.name == 'abort':
        cfg.AbortConfigTransaction(pb.AbortConfigTransactionRequest(confirm_id='hold'), timeout=5)
    elif d.name == 'expiry':
        d.until(lambda: status(d).status in (pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_AUTO_REVERTED,
                                             pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_AUTO_REVERT_FAILED), timeout=9)
    elif d.name == 'rollback':
        cfg.RollbackConfigTransaction(pb.RollbackConfigTransactionRequest(index=1), timeout=5)
    elif d.name == 'api':
        add_peer(d)


def add_peer(d):
    d.service('Neighbor').AddNeighbor(pb.AddNeighborRequest(intent=pb.NeighborCreateIntent(
        config=pb.NeighborConfig(address='127.0.0.12', remote_asn=64512), override_mask=FieldMask())), timeout=5)


def live(d):
    if d.name == 'mixed_existing_neighbor':
        rows = d.service('Neighbor').ListNeighbors(pb.ListNeighborsRequest(), timeout=3).neighbors
        policies = d.service('Policy').ListPolicies(pb.ListPoliciesRequest(), timeout=3).policies
        assert (len(rows), policies[0].definition.default_action) == ((2, 'permit') if d.ok else (1, 'deny')), (d.ok, rows)
    if d.ok and d.name in ('start', 'abort', 'confirm', 'expiry'):
        actual = status(d).status
        if d.mode == 'error' and actual == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_AUTO_REVERT_FAILED:
            return
        expected = {'start': 'PENDING', 'abort': 'ABORTED', 'confirm': 'CONFIRMED', 'expiry': 'AUTO_REVERTED'}
        assert actual == getattr(pb, 'CONFIG_TRANSACTION_CONFIRMATION_STATUS_' + expected[d.name]), actual
        assert d.locator.exists() == (d.name == 'start')
    if d.name in ('apply', 'mixed_new_neighbor', 'stream', 'api', 'rollback', 'reload'):
        rows = d.service('Neighbor').ListNeighbors(pb.ListNeighborsRequest(), timeout=3).neighbors
        assert bool(rows) == (d.ok != (d.name == 'rollback')), (d.ok, rows)


def check_existing(d, raw, peers):
    """One neighbor edited, one added and the policy of both changed, or nothing."""
    new = len(peers) == 2
    if d.mode in ('before', 'after') and d.events[-1] == ('rename', Path('config.toml')):
        assert new == (d.mode == 'after'), (d.mode, raw)
    assert d.ok in (None, new), (d.ok, raw)
    assert new or raw == d.old, raw
    assert [p.get('hold_time') for p in peers] == ([45, None] if new else [None]), peers
    policies = d.service('Policy').ListPolicies(pb.ListPoliciesRequest(), timeout=3).policies
    assert [(p.name, p.definition.default_action) for p in policies] == [('customer-in', 'permit' if new else 'deny')]
    rows = d.service('Neighbor').ListNeighbors(pb.ListNeighborsRequest(), timeout=3).neighbors
    assert len(rows) == len(peers), rows
    assert len(d.history['entries']) == (3 if new else 2), d.history
    assert d.history['entries'][0]['sha256'] == hashlib.sha256(raw).hexdigest(), d.history
    assert not d.locator.exists()
    assert status(d).status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_NONE


def check(d):
    raw = d.path.read_bytes()
    peers = tomllib.loads(raw.decode()).get('neighbors', [])
    if d.name == 'mixed_existing_neighbor':
        check_existing(d, raw, peers)
        return
    new = bool(peers)
    if d.name == 'mixed_new_neighbor':
        if d.mode in ('before', 'after') and d.events[-1] == ('rename', Path('config.toml')):
            assert new == (d.mode == 'after'), (d.mode, raw)
        assert len(d.history['entries']) == (2 if new else 1), d.history
        groups = d.service('PeerGroup').ListPeerGroups(pb.ListPeerGroupsRequest(), timeout=3).peer_groups
        policies = d.service('Policy').ListPolicies(pb.ListPoliciesRequest(), timeout=3).policies
        assert [g.name for g in groups] == (['customer'] if new else []), groups
        assert [p.name for p in policies] == (['customer-in'] if new else []), policies
        if new:
            assert peers[0]['peer_group'] == 'customer'
            assert groups[0].definition.import_policy_chain == ['customer-in']
            assert policies[0].definition.default_action == 'deny'
    if new:
        assert [(p['address'], p['remote_asn']) for p in peers] == [('127.0.0.12', 64512)]
        if d.name != 'api':
            assert peers[0]['admin_down']
            state = d.service('Neighbor').GetNeighborState(pb.GetNeighborStateRequest(address='127.0.0.12'), timeout=3)
            assert state.admin_state == pb.NEIGHBOR_ADMIN_STATE_CONFIG_ADMIN_DOWN, state
    else:
        assert raw in (d.old, d.prior)
    if d.name == 'reload':
        assert raw == d.before
    elif d.name in ('start', 'abort', 'expiry', 'revert'):
        assert not new
    elif d.ok is not None:
        assert new == (d.ok != (d.name == 'rollback')), (d.ok, new)
    if new and d.name in ('confirm', 'rollback'):
        assert raw == d.before
    if d.name != 'reload':
        digest = hashlib.sha256(raw if new else d.prior).hexdigest()
        assert d.history['entries'][0]['sha256'] == digest, d.history
    backups = list(d.root.glob('config.toml.unconfirmed-*'))
    assert len(backups) <= 1 and not d.locator.exists()
    if d.name == 'revert':
        assert raw == d.prior
        assert backups and backups[0].read_bytes() == d.before, backups
    if d.name == 'stream':
        for stub in (d.state / 'stream-plan-v1').glob('.candidate-*'):
            assert not stub.read_bytes() and stub.stat().st_mode & 0o777 == 0o600
    if (d.name == 'start' and d.ok) or (d.name == 'confirm' and not new):
        assert backups and tomllib.loads(backups[0].read_text())['neighbors'][0]['admin_down']
    assert status(d).status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_NONE
