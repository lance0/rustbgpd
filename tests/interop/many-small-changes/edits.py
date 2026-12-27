"""Configuration edits through file, API, gNMI and confirmed transactions."""

import signal
import time
import tomllib

import grpc
from refusals import _reason
from network import Peer, until
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from config_histories import gnmi_neighbor_path
from github.com.openconfig.gnmi.proto.gnmi import gnmi_pb2, gnmi_pb2_grpc

ROUTE, PEER, NO_ADVERTISE = '192.0.2.253/32', '127.0.0.91', 0xFFFFFF02
TARGETS = ('policy', 'group', 'set', 'limit')


def _ours(doc):
    n = {x['address']: x for x in doc.get('neighbors', [])}.get(PEER, {})
    group = doc.get('peer_groups', {}).get('edits', {})
    policy = doc.get('policy', {})
    if (n.get('peer_group'), n.get('remote_asn'), n.get('export_policy_chain')) != ('edits', 64512, ['silent']) \
            or 'ipv4_unicast' not in n.get('families', []):
        return None
    return (policy.get('definitions', {}).get('edits', {}).get('default_action'),
            group.get('max_prefix_warning_percent'),
            tuple(policy.get('neighbor_sets', {}).get('edits', {}).get('addresses', ())),
            group.get('max_prefixes_out_ipv4_unicast'), n.get('description'))


class Part:
    kinds = tuple(f'{t}_file' for t in TARGETS) + tuple(f'{t}_api' for t in TARGETS) + (
        'gnmi', 'confirm', 'abort', 'expire')

    def __init__(self):
        self.policy, self.warn, self.addrs, self.limit = 'permit', 80, ['127.0.0.91'], 5
        self.desc, self.seq, self.changes = 'edits-initial', 0, 0

    def config(self):
        addrs = ', '.join(f'"{a}"' for a in self.addrs)
        return f'''[policy.definitions.edits]
default_action = "{self.policy}"
statements = []
[policy.neighbor_sets.edits]
addresses = [{addrs}]
[peer_groups.edits]
families = ["ipv4_unicast"]
max_prefix_warning_percent = {self.warn}
max_prefixes_out_ipv4_unicast = {self.limit}
[[neighbors]]
address = "{PEER}"
remote_asn = 64512
families = ["ipv4_unicast"]
peer_group = "edits"
description = "{self.desc}"
import_policy_chain = ["edits"]
retain_pre_policy = true
export_policy_chain = ["silent"]
'''

    def _state(self):
        return self.policy, self.warn, tuple(self.addrs), self.limit, self.desc

    def _load(self, state):
        self.policy, self.warn, self.addrs, self.limit, self.desc = state

    def _edit(self, target, n):
        if target == 'policy':
            self.policy = 'deny' if self.policy == 'permit' else 'permit'
        elif target == 'group':
            self.warn = 60 if self.warn == 80 else 80
        elif target == 'set':
            self.addrs = ['127.0.0.90' if self.addrs[0] == PEER else PEER]
        else:
            options = [3, 5, 7, 9]
            self.limit = options[(options.index(self.limit) + 1 + n % 3) % len(options)]
    def _apply(self, lab, confirm_id='', timeout=0):
        # A concurrent session change invalidates the negotiated group snapshot.
        for attempt in range(4):
            try:
                return self._commit(lab, confirm_id, timeout)
            except grpc.RpcError as e:
                if attempt == 3 or _reason(e) != 'CONFIG_REPLAN_REQUIRED':
                    raise

    def _commit(self, lab, confirm_id, timeout):
        text = lab.text()
        plan = lab.cfg.PlanConfigTransaction(pb.PlanConfigTransactionRequest(candidate_toml=text), timeout=2)
        assert plan.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, plan.human_text
        req = pb.ApplyConfigTransactionRequest(candidate_toml=text,
                                               expected_runtime_snapshot_token=plan.runtime_snapshot_token)
        if confirm_id:
            req.confirm_id, req.confirm_timeout_seconds = confirm_id, timeout
        reply = lab.cfg.ApplyConfigTransaction(req, timeout=2)
        assert reply.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, reply.human_text
        if confirm_id:
            assert reply.confirmation.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_PENDING
            assert reply.confirmation.confirm_id == confirm_id
        return reply
    def _file(self, lab):
        start = time.monotonic_ns() // 1000
        lab.path.write_text(lab.text())
        lab.process.send_signal(signal.SIGHUP)
        deadline = time.monotonic() + 8
        while True:
            record = lab.cfg.GetLastSighupReload(pb.GetLastSighupReloadRequest(), timeout=2).record
            if record.started_monotonic_micros >= start and record.outcome:
                assert record.outcome == 'complete', record.failure_detail or record.outcome
                break
            assert time.monotonic() < deadline, 'SIGHUP reload did not settle'
            time.sleep(.01)
        self.changes += 1
    def act(self, lab, kind, n):
        if kind in ('confirm', 'abort', 'expire'):
            before, self.seq = self._state(), self.seq + 1
            self._edit(('policy', 'set')[n % 2], n)
            confirm_id = f'edits-{self.seq}'
            self._apply(lab, confirm_id, 1 if kind == 'expire' else 60)
            if kind == 'confirm':
                reply = lab.cfg.ConfirmConfigTransaction(
                    pb.ConfirmConfigTransactionRequest(confirm_id=confirm_id), timeout=2)
                assert reply.confirmation.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_CONFIRMED
                self.changes += 1
            elif kind == 'abort':
                reply = lab.cfg.AbortConfigTransaction(
                    pb.AbortConfigTransactionRequest(confirm_id=confirm_id), timeout=2)
                assert reply.confirmation.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_ABORTED
                self._load(before)
                self.changes += 2
            else:
                deadline = time.monotonic() + 8
                while True:
                    status = lab.cfg.GetConfigTransactionStatus(
                        pb.GetConfigTransactionStatusRequest(), timeout=2).confirmation.status
                    if status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_AUTO_REVERTED:
                        break
                    assert status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_PENDING, status
                    assert time.monotonic() < deadline, 'confirmed transaction did not expire'
                    time.sleep(.02)
                self._load(before)
                self.changes += 2
            return
        if kind == 'gnmi':
            self.seq += 1
            self.desc = f'edits-{n}-{self.seq}'
            update = gnmi_pb2.Update(
                path=gnmi_pb2.Path(elem=gnmi_neighbor_path(PEER, 'description')),
                val=gnmi_pb2.TypedValue(string_val=self.desc))
            reply = gnmi_pb2_grpc.gNMIStub(lab.ch).Set(gnmi_pb2.SetRequest(update=[update]), timeout=2)
            assert len(reply.response) == 1 and reply.response[0].op == gnmi_pb2.UpdateResult.UPDATE
            assert reply.response[0].path == update.path
            self.changes += 1
            return
        target, channel = kind.rsplit('_', 1)
        self._edit(target, n)
        if channel == 'file':
            self._file(lab)
        else:
            self._apply(lab)
            self.changes += 1
            if target in ('group', 'limit'):
                # Transactions reshape these sessions; SIGHUP applies the same fields live.
                peer = lab.peers[91]
                peer.stopped(False)
                lab.losses[PEER] += 1
                lab.peers[91] = Peer(lab, 91)
                until(lambda: any(r.config.address == PEER and r.state == 6 for r in lab.neighbors()))
                self.restore(lab)
    def restore(self, lab):
        lab.peers[91].put('v4', ROUTE, dict(
            origin=0, path=[65100], lp=100, nh='192.0.2.91', comm=[NO_ADVERTISE]))

    def check(self, lab):
        want = self._state()
        saved = _ours(tomllib.loads(lab.path.read_text()))
        assert saved == want, (saved, want)
        rows = rpc.RibServiceStub(lab.ch).ListReceivedRoutes(pb.ListRoutesRequest(neighbor_address=PEER), timeout=2)
        assert [r.prefix for r in rows.routes] == (['192.0.2.253'] if self.policy == 'permit' else []), rows
        effective = lab.cfg.GetEffectiveConfig(pb.GetEffectiveConfigRequest(), timeout=2).toml
        assert _ours(tomllib.loads(effective)) == want, (_ours(tomllib.loads(effective)), want)
        row = next((r for r in lab.neighbors() if r.config.address == PEER), None)
        assert row is not None and row.state == pb.SESSION_STATE_ESTABLISHED and not row.stale, row
        entries = lab.cfg.ListConfigHistory(pb.ListConfigHistoryRequest(), timeout=2).entries
        want_count = 1 if lab.fresh else min(20, 1 + self.changes)
        assert len(entries) == want_count, (len(entries), want_count)
        assert [e.index for e in entries] == list(range(len(entries)))
        for entry in entries:
            assert entry.provenance_status == pb.CONFIG_HISTORY_PROVENANCE_STATUS_RECORDED
            assert len(entry.sha256) == 64 and entry.normalized_toml_bytes > 0
            assert entry.summary.startswith('asn 64512'), entry.summary
    def watch(self, i, f, k, a):
        assert k != ROUTE, ('edit route exported', i, f, k, a)
