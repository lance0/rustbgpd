"""Rotate credentials under live route watches on Linux.

Requires OpenSSL, grpcio and grpcio-tools. From the repository root:
    python3 tests/interop/renewing-certificates/run.py target/debug/rustbgpd --count 1000

Build with --features bench-internals for Tokio task counts. The default
two rotations cover failure, recovery and switching back to the first CA.
Pass --envoy /path/to/envoy to exercise the static mTLS proxy example too.
"""

import argparse
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import grpc

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'proto'))
pb, rpc = grpc.protos_and_services('rustbgpd.proto')


def auth(token):
    return (('authorization', 'Bearer ' + token),)


def until(check):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(.005)
    raise TimeoutError(check)


def endpoint(log):
    for line in log.read_bytes().splitlines(keepends=True):
        if line.endswith(b'\n') and b'starting gRPC TCP listener' in line:
            return json.loads(line)['fields']['bound_addr']


@contextmanager
def daemon(binary, root, extra):
    live = root / 'live'
    config = root / 'router.toml'
    config.write_text(f'''[global]
asn = 65001
worker_threads = 2
router_id = "127.0.0.1"
listen_addresses = ["127.0.0.1"]
listen_port = 0
runtime_state_dir = "{root}"
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:0"
[global.telemetry.grpc_tcp]
address = "127.0.0.1:0"
token_file = "{live}/tcp"
tls_cert_file = "{live}/server.pem"
tls_key_file = "{live}/server.key"
tls_client_ca_file = "{live}/ca.pem"
{extra}
[global.telemetry.grpc_uds]
token_file = "{live}/uds"
principal = "local"
[security.grpc.roles]
"rustbgpd://operator/ci" = "operator"
local = "operator"
[[neighbors]]
address = "127.0.0.2"
remote_asn = 65002
admin_down = true
''')
    log = root / 'daemon.log'
    with log.open('w') as out, subprocess.Popen([binary, config], stdout=out) as proc:
        try:
            address = until(lambda: endpoint(log) or proc.poll() is not None)
            if proc.poll() is not None:
                raise RuntimeError(log.read_text())
            options = [('grpc.default_authority', 'localhost')]
            with grpc.insecure_channel(f'unix://{root}/grpc.sock', options=options) as uds:
                grpc.channel_ready_future(uds).result(timeout=10)
                yield proc, uds, address
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            if proc.returncode:
                raise RuntimeError(f'daemon exited {proc.returncode}')


def connect(address, certs):
    credentials = grpc.ssl_channel_credentials(*[
        (certs / filename).read_bytes() for filename in ('ca.pem', 'operator.key', 'operator.pem')
    ])
    return grpc.secure_channel(address, credentials, options=(
        ('grpc.ssl_target_name_override', 'rustbgpd.local'), ('grpc.use_local_subchannel_pool', 1)))


def reload(proc, uds, before, after):
    call = rpc.ConfigServiceStub(uds).GetLastSighupReload
    start = time.monotonic_ns() // 1000
    proc.send_signal(signal.SIGHUP)

    def settled():
        try:
            record = call(pb.GetLastSighupReloadRequest(), metadata=auth(before), timeout=3).record
        except grpc.RpcError as error:
            if error.code() != grpc.StatusCode.UNAUTHENTICATED:
                raise
            record = call(pb.GetLastSighupReloadRequest(), metadata=auth(after), timeout=3).record
        if record.started_monotonic_micros >= start:
            return record

    return until(settled)


def check_token(channel, current, previous):
    call = rpc.ControlServiceStub(channel).CheckLiveness
    call(pb.CheckLivenessRequest(), metadata=auth(current), timeout=4)
    try:
        call(pb.CheckLivenessRequest(), metadata=auth(previous), timeout=4)
    except grpc.RpcError as error:
        if error.code() == grpc.StatusCode.UNAUTHENTICATED:
            return
        raise
    raise AssertionError('inactive token still accepted')


def switch(root, target):
    link = root / 'new'
    link.symlink_to(target)
    link.replace(root / 'live')


def sample(proc, control, metadata, rotations):
    # Allow the 10 ms runtime sampler to observe the closed fresh connection.
    time.sleep(.08)
    metrics = control.GetMetrics(pb.MetricsRequest(), metadata=metadata, timeout=3).prometheus_text
    gauges = dict(line.split() for line in metrics.splitlines()
                  if line.startswith(('lab_runtime_alive_tasks ', 'jemalloc_allocated_bytes ')))
    process = Path(f'/proc/{proc.pid}')
    rss = next(line for line in (process / 'smaps_rollup').read_text().splitlines() if line.startswith('Rss:'))
    print(json.dumps(dict(rotations=rotations, fds=len(list((process / 'fd').iterdir())),
                          threads=len(list((process / 'task').iterdir())), rss_kib=int(rss.split()[1]),
                          **gauges)), flush=True)


def check_proxy(binary, root):
    # Use the example's TLS and upstream settings, with private paths and ports.
    sample = (ROOT / 'examples/envoy-mtls/envoy.yaml').read_text()
    sample = sample.replace('0.0.0.0', '127.0.0.1').replace('port_value: 50052', 'port_value: 0')
    sample = sample.replace('port_value: 9901', 'port_value: 0').replace('/var/lib/rustbgpd', str(root))
    config = root / 'envoy.yaml'
    config.write_text(sample.replace('/etc/envoy/certs', str(root / 'live')).replace('.crt', '.pem'))
    admin = root / 'admin'

    def probe(port, generation):
        with connect(f'127.0.0.1:{port}', root / generation) as channel:
            check_token(channel, 'udsa', 'udsb')

    for generation in ('a', 'b'):
        admin.unlink(missing_ok=True)
        with subprocess.Popen([binary, '--disable-hot-restart', '--concurrency', '1',
                               '--admin-address-path', admin, '-c', config]) as proxy:
            try:
                until(lambda: admin.exists() and admin.stat().st_size)
                client = http.client.HTTPConnection(admin.read_text().strip(), timeout=5)
                client.request('GET', '/listeners?format=json')
                listeners = json.load(client.getresponse())['listener_statuses']
                client.close()
                port = listeners[0]['local_address']['socket_address']['port_value']

                probe(port, generation)
                if generation == 'a':
                    switch(root, 'b')
                    probe(port, generation)  # Fresh handshakes still use A until restart.
            finally:
                proxy.terminate()
    switch(root, 'a')


def run(binary, root, count, collector, envoy):
    for label in ('a', 'b'):
        directory = root / label
        subprocess.run(['bash', ROOT / 'tests/interop/scripts/gen-m44-certs.sh'], check=True,
                       env=dict(os.environ, RUSTBGPD_MTLS_CERT_DIR=str(directory)), stdout=subprocess.DEVNULL)
        (directory / 'server.key').chmod(0o600)
        for listener in ('tcp', 'uds'):
            token = directory / listener
            token.write_text(listener + label)
            token.chmod(0o600)
    switch(root, 'a')
    ca = root / 'collector.pem'
    ca.write_bytes((root / 'a/ca.pem').read_bytes())
    target = f'''[[gnmi_dialout.targets]]
name = "retiring"
address = "127.0.0.1:{collector}"
tls_ca_file = "{ca}"
paths = ["network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/global/state/as"]
'''
    with daemon(binary, root, target) as (proc, uds, address), connect(address, root / 'a') as tcp:
        if envoy:
            check_proxy(envoy, root)
        watches = [rpc.EventServiceStub(channel).WatchEvents(
            pb.WatchEventsRequest(categories=[pb.EVENT_CATEGORY_ROUTE]), metadata=auth(token),
            timeout=300) for channel, token in ((uds, 'udsa'), (tcp, 'tcpa'))]
        control = rpc.ControlServiceStub(uds)

        def metrics():
            return control.GetMetrics(pb.MetricsRequest(), metadata=auth('udsa'), timeout=3).prometheus_text

        until(lambda: 'bgp_event_stream_subscribers{service="watch_events",source="route"} 2' in metrics())
        # Only the candidate needs the CA. Removing the target must still work.
        series = 'gnmi_dialout_connected{target="retiring"}'
        until(lambda: series in metrics())
        ca.unlink()
        record = reload(proc, uds, 'udsa', 'udsa')
        assert record.outcome == 'rejected_no_effect' and series in metrics(), record
        config = root / 'router.toml'
        config.write_text(config.read_text().replace(target, ''))
        record = reload(proc, uds, 'udsa', 'udsa')
        assert record.outcome == 'complete' and series not in metrics(), record

        # A broken PEM fails config load, before the credential publication attempt.
        switch(root, 'b')
        key = root / 'b/server.key'
        key.rename(root / 'saved')
        material = (root / 'saved').read_bytes()
        key.write_bytes(material[:len(material) // 2])
        key.chmod(0o600)
        failure = 'bgp_grpc_credential_reloads_total{outcome="failure"}'
        record = reload(proc, uds, 'udsa', 'udsb')
        assert (record.outcome, record.failure_bucket) == ('rejected_no_effect', 'parse.preflight'), record
        assert not any(line.startswith(failure) for line in metrics().splitlines())
        check_token(uds, 'udsa', 'udsb')
        # A complete but mismatched pair fails later. Neither failure can rotate the UDS token.
        key.write_bytes((root / 'a/server.key').read_bytes())
        record = reload(proc, uds, 'udsa', 'udsb')
        assert (record.outcome, record.failure_bucket) == ('known_partial', 'grpc_credentials.reload'), record
        assert failure + ' 1' in metrics().splitlines()
        check_token(uds, 'udsa', 'udsb')
        with connect(address, root / 'a') as fresh:
            check_token(fresh, 'tcpa', 'tcpb')
        (root / 'saved').replace(key)
        injection = rpc.InjectionServiceStub(uds)
        route = dict(prefix='192.0.2.1', prefix_length=32)
        if count >= 100:
            sample(proc, control, auth('udsa'), 0)
        for i in range(count):
            old, new = ('a', 'b') if i % 2 == 0 else ('b', 'a')
            switch(root, new)
            record = reload(proc, uds, 'uds' + old, 'uds' + new)
            assert record.outcome == 'complete', record
            check_token(uds, 'uds' + new, 'uds' + old)
            check_token(tcp, 'tcp' + new, 'tcp' + old)
            with connect(address, root / new) as fresh:
                check_token(fresh, 'tcp' + new, 'tcp' + old)
            metadata = auth('uds' + new)
            injection.AddPath(pb.AddPathRequest(**route, next_hop='192.0.2.2'), metadata=metadata, timeout=3)
            injection.DeletePath(pb.DeletePathRequest(**route), metadata=metadata, timeout=3)
            for watch in watches:
                for kind in (pb.BGP_EVENT_TYPE_ROUTE_ADDED, pb.BGP_EVENT_TYPE_ROUTE_WITHDRAWN):
                    event = next(watch)
                    assert (event.event_type, event.prefix) == (kind, route['prefix']), event
            if (i + 1) % 100 == 0:
                sample(proc, control, metadata, i + 1)
        print(f'PASS: truncated key and split pair rejected, {count} rotations, two continuous watches')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('--count', type=int, default=2)
    parser.add_argument('--envoy', type=Path)
    args = parser.parse_args()
    if args.count < 1:
        parser.error('--count must be positive')
    # Reserve the collector port without connecting to an unrelated service.
    with tempfile.TemporaryDirectory() as directory, socket.socket() as collector:
        collector.bind(('127.0.0.1', 0))
        run(args.daemon.resolve(), Path(directory), args.count, collector.getsockname()[1], args.envoy)
