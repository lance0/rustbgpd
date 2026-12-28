"""Probe reloaded credentials, dataset generation and complete MRT publication."""

import json
import socket
import ssl
import struct
import subprocess
from pathlib import Path

import grpc
import wire
from peers import BASE, COUNT

ACTIONS = ('certificate-renewal', 'dataset-refresh', 'mrt-dump')


def openssl(x, args):
    subprocess.run(['openssl', *args.split()], cwd=x.root, check=True, capture_output=True, timeout=5)


def issue(x, days):
    openssl(x, f'x509 -req -in csr -CA ca -CAkey ca.key -days {days} -copy_extensions copy -out next')
    (x.root / 'next').replace(x.root / 'cert')


def config(x, name):
    if name == 'certificate-renewal':
        openssl(x, 'req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 '
                '-addext keyUsage=critical,keyCertSign,cRLSign -subj /CN=issuer -keyout ca.key -out ca')
        openssl(x, 'req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=lab '
                '-addext subjectAltName=IP:127.0.0.1 -keyout key -out csr')
        issue(x, 1)
        return f'''[global.telemetry.grpc_tcp]
address = "127.0.0.1:0"
tls_cert_file = "{x.root}/cert"
tls_key_file = "{x.root}/key"
tls_client_ca_file = "{x.root}/ca"
[security.grpc.roles]
"lab" = "operator"
'''
    if name == 'dataset-refresh':
        (x.root / 'customers.list').write_text('64511\n')
        (x.root / 'site.rpol').write_text('''dataset asn-set customers
policy origin-guard {
  term customers { if route.origin-as in customers { accept } }
  term rest { reject }
}
''')
        return '''[policy]
rpol_files = ["site.rpol"]
[policy.datasets.customers]
path = "customers.list"
'''
    if name == 'mrt-dump':
        (x.root / 'mrt').mkdir(mode=0o700)
        return f'''[mrt]
output_dir = "{x.root}/mrt"
dump_interval = 3600
file_prefix = "rib"
'''
    return ''


def certificate(x):
    fields = next(json.loads(line)['fields'] for line in x.log_lines()
                  if 'starting gRPC TCP listener' in line)
    port = int(fields['bound_addr'].split(':')[-1])
    ctx = ssl.create_default_context(cafile=x.root / 'ca')
    ctx.load_cert_chain(x.root / 'cert', x.root / 'key')
    ctx.set_alpn_protocols(['h2'])
    with socket.create_connection(('127.0.0.1', port), 5) as sock:
        with ctx.wrap_socket(sock, server_hostname='127.0.0.1') as tls:
            tls.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + b'\0\0\0\4\0\0\0\0\0')
            assert wire.exact(tls, 9)[3] == 4  # HTTP/2 SETTINGS after client authentication
            leaf = tls.getpeercert(binary_form=True)
            assert leaf == ssl.PEM_cert_to_DER_cert((x.root / 'cert').read_text())
            return leaf


def dataset(x):
    row, = x.call('GetPolicyStats').datasets
    assert row.name == 'customers' and not row.last_error, row
    return row


def prepare(x, name):
    if name == 'certificate-renewal':
        x.old_leaf = certificate(x)
    elif name == 'dataset-refresh':
        x.old_dataset = dataset(x)
        assert x.old_dataset.records == 1


def dump(x):
    directory = x.root / 'mrt'
    before = set(directory.iterdir())
    if x.disk_full:
        try:
            x.call('TriggerMrtDump')
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.INTERNAL and 'space' in exc.details().lower(), exc
            assert set(directory.iterdir()) == before
        else:
            raise AssertionError('reported a successful dump on a full disk')
        x.relieve()
    path = Path(x.call('TriggerMrtDump').file_path)
    assert path.parent == directory and path not in before and path.suffix == '.mrt'
    data = path.read_bytes()
    pos, fixed = 0, set()
    while pos < len(data):
        _, kind, subtype, length = struct.unpack_from('!IHHI', data, pos)
        assert kind == 13 and (pos != 0 or subtype == 1)
        pos += 12
        if subtype == 2:
            width, key = struct.unpack_from('!BI', data, pos + 4)
            assert width == 32
            if BASE <= key < BASE + COUNT:
                fixed.add(key)
        pos += length
    assert pos == len(data) and len(fixed) == COUNT, (pos, len(data), len(fixed))


def run(x, name, hit):
    if name == 'mrt-dump':
        dump(x)
        hit('middle')
        dump(x)
        hit('end')
        dump(x)
        return
    if name == 'certificate-renewal':
        issue(x, 2)
    else:
        (x.root / 'next').write_text('64511\n64513\n')
        (x.root / 'next').replace(x.root / 'customers.list')
    x.reload(hit)
    hit('end')
    if name == 'certificate-renewal':
        assert certificate(x) != x.old_leaf
    else:
        current = dataset(x)
        assert current.generation == x.old_dataset.generation + 1 and current.records == 2, current
