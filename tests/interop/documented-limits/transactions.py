"""API reference: byte limits are inclusive and count different units."""
import hashlib
from threading import Event

from configuration import PEER
from lab import Lab, config, pb, refused, until

MIB = 1 << 20
TEXT = config(PEER)


def padded(size):
    return TEXT + '#' + 'x' * (size - len(TEXT) - 1)


def case_file_size():
    with Lab(config()) as d:
        for n in (-1, 0, 1, -1):
            text = padded(64*MIB+n)
            before = d.effective()
            record = d.reload(text)
            if n == 1:
                assert record.outcome == 'rejected_no_effect' and '67108864' in record.failure_detail, record
                assert before == d.effective() and d.file.read_text() == text
            else:
                assert record.outcome == 'complete' and '192.0.2.2' in d.effective(), record


def frames(size=None, *, chunk=MIB, binding=None, gate=None):
    if size is None:
        size = len(TEXT)
    if binding:
        frame = pb.StreamApplyConfigTransactionRequest
        yield frame(metadata=pb.StreamApplyConfigMetadata(version=1, plan_token=binding.plan_token,
                    expected_runtime_snapshot_token=binding.plan.runtime_snapshot_token))
    else:
        frame = pb.StreamPlanConfigTransactionRequest
        yield frame(metadata=pb.StreamPlanConfigMetadata(version=1))
    if gate:
        gate.wait()
    digest = hashlib.sha256()
    for offset in range(0, size, chunk):
        length = min(chunk, size-offset)
        data = b'x'*length if offset else (TEXT if length == len(TEXT) else padded(length)).encode()
        digest.update(data)
        yield frame(candidate_chunk=data)
    yield frame(end=pb.StreamPlanConfigEnd(candidate_length=size, candidate_sha256=digest.digest()))


def case_transaction_sizes():
    with Lab(config()) as d, d.unchanged():
        stream = d.cfg.StreamPlanConfigTransaction
        for delta in (-1, 0, 1, -1):
            size = 4*MIB+delta
            # A one-byte tag and four-byte length precede the TOML string.
            req = pb.PlanConfigTransactionRequest(candidate_toml=padded(size-5))
            assert req.ByteSize() == size
            if delta == 1:
                with refused('OUT_OF_RANGE', '4194304'):
                    d.cfg.PlanConfigTransaction(req)
                with refused('RESOURCE_EXHAUSTED', 'chunk exceeds limit: .*1048576 bytes', 'CONFIG_INVALID_REQUEST'):
                    stream(frames(MIB+1, chunk=MIB+1))
                with refused('RESOURCE_EXHAUSTED', 'candidate exceeds limit: .*402653184 bytes', 'CONFIG_INVALID_REQUEST'):
                    stream(frames(384*MIB+1))
            else:
                assert d.cfg.PlanConfigTransaction(req).status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE
                assert stream(frames(MIB+delta)).plan_token
                assert stream(frames(384*MIB+delta)).plan_token


def case_admission():
    with Lab(config()) as d, d.unchanged():
        stream = d.cfg.StreamPlanConfigTransaction
        gate = Event()
        calls = [stream.future(frames(gate=gate), timeout=8) for _ in range(3)]
        try:
            rejected = until(lambda: next((c for c in calls if c.done()), None))
            with refused('RESOURCE_EXHAUSTED', 'another streamed config plan is active'):
                rejected.result()
        finally:
            gate.set()
        assert all(c.result().plan_token for c in calls if c != rejected)
        assert stream(frames()).plan_token


def case_bindings():
    with Lab(config()) as d:
        stream = d.cfg.StreamPlanConfigTransaction
        apply = d.cfg.StreamApplyConfigTransaction
        oldest = stream(frames())
        for _ in range(255):
            assert stream(frames()).plan_token
        # A mismatch locates the oldest binding without consuming it.
        with d.unchanged(), refused('FAILED_PRECONDITION', 'does not match', 'CONFIG_REPLAN_REQUIRED'):
            apply(frames(len(TEXT)+1, binding=oldest))
        newest = stream(frames())
        with d.unchanged(), refused('FAILED_PRECONDITION', 'evicted', 'CONFIG_REPLAN_REQUIRED'):
            apply(frames(binding=oldest))
        apply(frames(binding=newest))
        assert '192.0.2.2' in d.effective()
        with d.unchanged(), refused('FAILED_PRECONDITION', 'plan again', 'CONFIG_REPLAN_REQUIRED'):
            apply(frames(binding=newest))
