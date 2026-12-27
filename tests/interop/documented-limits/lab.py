"""One daemon per container. No published ports or external connectivity."""
from contextlib import contextmanager
from pathlib import Path
import re
import signal
import subprocess
import time
from types import SimpleNamespace
from urllib.request import urlopen

import grpc
from google.rpc import error_details_pb2, status_pb2
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc


def config(extra='', *, global_='', telemetry=''):
    return f'''[global]
asn = 65000
router_id = "192.0.2.1"
listen_port = 1179
runtime_state_dir = "/run/lab"
worker_threads = 2
{global_}
[global.telemetry]
log_format = "text"
prometheus_addr = "127.0.0.1:9179"
{telemetry}
{extra}
'''


def until(check, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if result := check():
            return result
        time.sleep(.02)
    raise TimeoutError(check)


@contextmanager
def refused(code, pattern, reason=None):
    result = SimpleNamespace()
    try:
        yield result
    except grpc.RpcError as e:
        message = e.details() or ''
        assert e.code().name == code and re.search(pattern, message), e
        result.error = e
        if reason:
            raw = dict(e.trailing_metadata())['grpc-status-details-bin']
            info = error_details_pb2.ErrorInfo()
            assert any(x.Unpack(info) for x in status_pb2.Status.FromString(raw).details)
            assert info.domain == 'rustbgpd' and info.reason == reason, info
        print(code, reason or '', message[:180])
    else:
        raise AssertionError(f'expected {code}: {pattern}')


class Lab:
    file = Path('/run/labcfg/router.toml')
    addr = 'unix:///run/lab/grpc.sock'
    log = Path('/tmp/daemon.log')

    def __init__(self, text):
        self.file.parent.mkdir(mode=0o700, exist_ok=True)
        self.file.write_text(text)

    def __enter__(self):
        with self.log.open('w') as out:
            self.proc = subprocess.Popen(['rustbgpd', self.file], stdout=out, stderr=out)
        self.channel = grpc.insecure_channel(self.addr, options=[('grpc.default_authority', 'localhost')])
        self.cfg = self.service('Config')
        try:
            until(lambda: Path('/run/lab/grpc.sock').exists() or self.proc.poll() is not None)
            assert self.proc.poll() is None
            grpc.channel_ready_future(self.channel).result(timeout=5)
            self.effective()
            return self
        except (TimeoutError, grpc.FutureTimeoutError, grpc.RpcError, AssertionError):
            self.__exit__(True, None, None)
            raise

    def __exit__(self, error, *_):
        self.channel.close()
        self.proc.terminate()
        status = self.proc.wait(timeout=8)
        if error or status:
            print(self.logs()[-2500:])
        if not error:
            assert status == 0, status

    def service(self, name):
        return getattr(rpc, name + 'ServiceStub')(self.channel)

    def plan(self, text):
        return self.cfg.PlanConfigTransaction(pb.PlanConfigTransactionRequest(candidate_toml=text))

    def apply(self, text, **kwargs):
        token = self.plan(text).runtime_snapshot_token
        return self.cfg.ApplyConfigTransaction(pb.ApplyConfigTransactionRequest(
            candidate_toml=text, expected_runtime_snapshot_token=token, **kwargs))

    def effective(self):
        return self.cfg.GetEffectiveConfig(pb.GetEffectiveConfigRequest(), timeout=5).toml

    @contextmanager
    def unchanged(self):
        before = self.effective(), self.file.read_bytes()
        yield
        assert before == (self.effective(), self.file.read_bytes())

    def reload(self, text):
        self.file.write_text(text)
        start = time.monotonic_ns() // 1000
        self.proc.send_signal(signal.SIGHUP)

        def settled():
            record = self.cfg.GetLastSighupReload(pb.GetLastSighupReloadRequest()).record
            return record.started_monotonic_micros >= start and record
        return until(settled, timeout=15)

    def cli(self, *args, ok=True):
        p = subprocess.run(['rbgp', '-s', self.addr, *args], text=True, timeout=10,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        assert (p.returncode == 0) == ok, p.stdout
        return p.stdout

    def doctor(self):
        return subprocess.run(['rbgp', '-s', self.addr, 'doctor'], text=True, timeout=10,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout

    def metrics(self):
        with urlopen('http://127.0.0.1:9179/metrics', timeout=5) as response:
            return response.read().decode()

    def logs(self):
        return self.log.read_text()
