"""The UDS listener stages the complete generation before replacing it."""
import signal

import grpc
import rustbgpd_pb2 as pb

CASES = ('credentials',)


def record(d, value):
    return d.service('Config').GetLastSighupReload(pb.GetLastSighupReloadRequest(), timeout=3,
        metadata=(('authorization', 'Bearer ' + value),)).record


def setup(d):
    d.token = d.root / 'token'
    d.token.write_text('fixture-before')
    d.token.chmod(0o600)
    with d.path.open('a') as f:
        f.write(f'[global.telemetry.grpc_uds]\ntoken_file = "{d.token}"\n')
    d.start()
    assert not record(d, 'fixture-before').outcome
    d.token.write_text('fixture-after')


def act(d):
    d.process.send_signal(signal.SIGHUP)

    def settled():
        try:
            receipt = record(d, 'fixture-before')
        except grpc.RpcError as e:
            if e.code() != grpc.StatusCode.UNAUTHENTICATED:
                raise
            receipt = record(d, 'fixture-after')
        return receipt if receipt.outcome else None

    receipt = d.until(settled)
    if receipt.outcome == 'known_partial':
        assert d.hit and receipt.failure_bucket == 'grpc_credentials.reload', receipt
    elif receipt.outcome != 'complete':
        assert d.hit and receipt.outcome == 'rejected_no_effect', receipt
    new = receipt.outcome == 'complete'
    record(d, 'fixture-after' if new else 'fixture-before')
    try:
        record(d, 'fixture-before' if new else 'fixture-after')
    except grpc.RpcError as e:
        assert e.code() == grpc.StatusCode.UNAUTHENTICATED
    else:
        raise AssertionError('both credential generations accepted')


def check(d):
    assert d.token.read_text() == 'fixture-after'
    assert not record(d, 'fixture-after').outcome
