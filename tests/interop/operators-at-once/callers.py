"""Each caller uses its own connection and records an invocation interval."""

import time
from time import monotonic_ns as now

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from config_histories import gnmi_neighbor_path
from github.com.openconfig.gnmi.proto.gnmi import gnmi_pb2, gnmi_pb2_grpc
from oracle import Call, Config
from refusals import _reason

METHODS = {
    'apply': 'ApplyConfigTransaction', 'stream': 'StreamApplyConfigTransaction',
    'discard': 'StreamApplyConfigTransaction', 'confirm': 'ConfirmConfigTransaction',
    'abort': 'AbortConfigTransaction', 'gnmi': 'Set', 'delete': 'DeleteNeighbor',
    'disable': 'DisableNeighbor', 'drain': 'SetGracefulShutdown',
    'path': 'AddLeasedPath', 'flow': 'AddLeasedFlowSpec', 'token': 'PlanConfigTransaction',
    'renew': 'RenewLease',
}


def request(lab, ch, op, arg, mode):
    if op == 'apply':
        req = pb.ApplyConfigTransactionRequest(candidate_toml=lab.text(Config(desc=arg)),
                                               expected_runtime_snapshot_token=lab.token)
        if arg == 'pending':
            req.confirm_id, req.confirm_timeout_seconds = 'hold', 1 if mode == 'expire' else 120
        return rpc.ConfigServiceStub(ch), req
    if op in ('confirm', 'abort'):
        return rpc.ConfigServiceStub(ch), getattr(pb, METHODS[op] + 'Request')(confirm_id='hold')
    if op == 'gnmi':
        path = gnmi_pb2.Path(elem=gnmi_neighbor_path('127.0.0.11', 'description'))
        update = gnmi_pb2.Update(path=path, val=gnmi_pb2.TypedValue(string_val=arg))
        return gnmi_pb2_grpc.gNMIStub(ch), gnmi_pb2.SetRequest(update=[update])
    if op == 'delete':
        return rpc.NeighborServiceStub(ch), pb.DeleteNeighborRequest(address='127.0.0.14')
    if op == 'disable':
        return rpc.NeighborServiceStub(ch), pb.DisableNeighborRequest(address='127.0.0.13')
    if op == 'drain':
        return rpc.NeighborServiceStub(ch), pb.SetGracefulShutdownRequest(address='127.0.0.12', enabled=arg != 'clear')
    lease = pb.InjectionLease(owner=arg, lease_seconds=120)
    if op == 'path':
        path = pb.AddPathRequest(prefix='198.51.100.0', prefix_length=24, next_hop='192.0.2.1')
        return rpc.InjectionServiceStub(ch), pb.AddLeasedPathRequest(path=path, lease=lease)
    assert op == 'flow'
    rule = pb.AddFlowSpecRequest(afi_safi=3)
    rule.components.add(type=1, prefix='203.0.113.0/24')
    rule.actions.add().traffic_rate.rate = 0
    return rpc.InjectionServiceStub(ch), pb.AddLeasedFlowSpecRequest(rule=rule, lease=lease)


def invoke(lab, op, arg='', mode='normal'):
    ch = lab.channel()
    service, req = request(lab, ch, op, arg, mode)
    method = getattr(service, METHODS[op])
    if mode == 'cancel':
        service.GetConfigTransactionStatus(pb.GetConfigTransactionStatusRequest(), timeout=5)
        start = now()
        future = method.future(req, timeout=5)
        # The rename proves this was not a cancellation of an unsent request.
        while 'description = "txn"' not in lab.path.read_text():
            if now() - start > 5_000_000_000:
                raise TimeoutError('waiting for publication')
            time.sleep(.0002)
        cancelled = future.cancel()
        ch.close()
        return Call(op, arg, start, now(), 'UNKNOWN', 'cancelled' if cancelled else 'discarded')
    start = now()
    try:
        reply = method(req, timeout=.0001 if mode == 'short' else 5)
    except grpc.RpcError as exc:
        code = exc.code().name
        if code == 'FAILED_PRECONDITION' and op in ('path', 'flow'):
            assert _reason(exc) == 'OWNER_MISMATCH', exc
        if code == 'FAILED_PRECONDITION' and op == 'apply':
            assert _reason(exc) in ('CONFIG_REPLAN_REQUIRED', 'CONFIG_TRANSACTION_PENDING',
                                    'CONFIG_OPERATOR_REQUIRED'), exc
        # The client's timer and the server's per-request timer can race.
        # Neither timeout nor cancellation is a rollback acknowledgement.
        if ((mode == 'short' and code in ('DEADLINE_EXCEEDED', 'CANCELLED')) or
                (lab.stopping and code in ('UNAVAILABLE', 'CANCELLED'))):
            return Call(op, arg, start, now(), 'UNKNOWN', code)
        return Call(op, arg, start, now(), code, exc.details())
    end = now()
    if op == 'apply':
        assert reply.status == 2 and reply.committed_sections and reply.runtime_snapshot_token, reply
        assert reply.HasField('confirmation') == bool(req.confirm_id), reply
        if req.confirm_id:
            c = reply.confirmation
            assert c.status == 2 and c.confirm_id == 'hold' and c.timeout_seconds == req.confirm_timeout_seconds, c
            assert c.deadline_unix_seconds and c.runtime_snapshot_token == reply.runtime_snapshot_token, c
    elif op in ('confirm', 'abort'):
        c = reply.confirmation
        assert c.status == (3 if op == 'confirm' else 4) and c.confirm_id == 'hold', c
        assert c.committed_sections and c.deadline_unix_seconds, c
    elif op == 'gnmi':
        assert len(reply.response) == 1 and reply.response[0].op == gnmi_pb2.UpdateResult.UPDATE, reply
        assert reply.response[0].path == req.update[0].path, reply
    elif op in ('path', 'flow'):
        assert reply.HasField('generation') and reply.HasField('result'), reply
        generation = reply.generation.incarnation, reply.generation.sequence
        return Call(op, arg, start, end, value=generation, outcome=reply.result.outcome)
    return Call(op, arg, start, end)


def shorten(lab, calls, owner, generation):
    """Expire a shared lease and try to resurrect it with the old generation."""
    inj = rpc.InjectionServiceStub(lab.channel())
    req = pb.RenewLeaseRequest(owner=owner, lease_seconds=5,
                               generation=pb.LeaseGeneration(incarnation=generation[0], sequence=generation[1]))
    start = now()
    reply = inj.RenewLease(req, timeout=3)
    assert reply.generation == req.generation and 0 < reply.lease_remaining_ms <= 5000, reply
    calls.append(Call('renew', owner, start, now(), value=generation))
    while inj.ListInjectionLeases(pb.ListInjectionLeasesRequest(owner=owner), timeout=3).leases:
        if now() - start > 9_000_000_000:
            raise TimeoutError('lease expiry')
        time.sleep(.05)
    assert now() - start >= 5_000_000_000
    calls.append(Call('lease_expiry', owner, calls[-1].end, now()))
    start = now()
    try:
        inj.RenewLease(req, timeout=3)
    except grpc.RpcError as exc:
        assert _reason(exc) == 'GENERATION_NOT_LIVE', exc
        calls.append(Call('renew', owner, start, now(), exc.code().name, generation))
    else:
        raise AssertionError('renewal revived an expired lease')
