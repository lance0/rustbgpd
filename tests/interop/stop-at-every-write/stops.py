"""Real peer: distinguish the prefix latch from config, and Cease from GR."""
import hashlib
import json
from pathlib import Path
import shutil
import socket
import sys
import tomllib

import grpc
import rustbgpd_pb2 as pb
from transactions import add_peer

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'daemon-comparison'))
import wire

CASES = ('prefix', 'prepared', 'warm', 'ordinary', 'upgrade')
PEER = '127.0.0.2'
FIXTURE = Path(__file__).resolve().parents[2] / 'fixtures/state/v0.74.0'
EVENTS = ('events.db', 'events.db-wal', 'events.db-shm', 'events.last_id', 'events.db.stale')


def state(d):
    return d.service('Neighbor').GetNeighborState(pb.GetNeighborStateRequest(address=PEER), timeout=3)


def message(d):
    header = d.reader.read(19)
    if not header:
        return 0, b''
    return wire.parse_msg(header + d.reader.read(int.from_bytes(header[16:18], 'big') - 19))


def setup(d):
    if d.name == 'upgrade':
        d.boot = True
        shutil.copytree(FIXTURE / 'config-history', d.state / 'config-history')
        shutil.copyfile(FIXTURE / 'gr-restart.toml', d.state / 'gr-restart.toml')
        (d.state / 'fib-owned.json').write_bytes(b'{"version":0}')
        for name in EVENTS:
            (d.state / name).write_bytes(b'retired')
        for path in d.state.rglob('*'):
            path.chmod(0o700 if path.is_dir() else 0o600)
        return
    d.stopping = d.name != 'prefix'
    d.original = d.path.read_text().replace('[global]', f'''[global]
ebgp_requires_policy = false
warm_cache_checkpoint_on_shutdown = {str(d.name == 'warm').lower()}''') + f'''
[[neighbors]]
address = "{PEER}"
remote_asn = 65002
families = ["ipv4_unicast"]
graceful_restart = true
gr_restart_time = 120
max_prefixes = 2
'''
    d.path.write_text(d.original)
    d.start()
    d.peer = socket.create_connection(('127.0.0.1', d.port), 4, (PEER, 0))
    d.reader = d.peer.makefile('rb')
    d.peer.sendall(wire.open_msg(65002, PEER, ('v4',), False, restart=120 if d.stopping else 0))
    assert message(d)[0] == 1
    d.peer.sendall(wire.msg(4))
    assert message(d)[0] == 4
    routes = [('198.51.100.0/24', 0), ('203.0.113.0/24', 0)]
    attrs = {'origin': 0, 'path': [65002], 'nh': '192.0.2.2'}
    d.peer.sendall(wire.update('v4', routes, [], attrs) + wire.eor('v4'))
    d.until(lambda: state(d).prefixes_received_ipv4 == 2)


def act(d):
    if d.boot:
        d.start()
        return
    try:
        prepared = False
        if not d.stopping:
            d.peer.sendall(wire.update('v4', [('192.0.2.0/24', 0)], [],
                                       {'origin': 0, 'path': [65002], 'nh': '192.0.2.2'}))
        else:
            if d.name != 'ordinary':
                try:
                    r = d.service('Control').PrepareRestart(pb.PrepareRestartRequest(), timeout=3)
                except grpc.RpcError as error:
                    if d.mode in ('before', 'after'):
                        raise
                    # An injected write failure at the restart-marker check is
                    # a refused preparation, not a failure to test a stop.
                    assert d.hit and error.code() == grpc.StatusCode.FAILED_PRECONDITION, error
                    assert 'the restart marker' in error.details(), error
                else:
                    assert r.valid_seconds and r.neighbors[0].without_notification, r
                    prepared = True
            d.process.terminate()
        while True:
            kind, body = message(d)
            if kind in (0, 3):
                break
        if not kind and d.mode in ('before', 'after'):
            raise ChildProcessError('interrupted close')
        if not d.stopping:
            assert body[:2] == b'\x06\x01', body
            d.until(lambda: state(d).admin_state == pb.NEIGHBOR_ADMIN_STATE_MAX_PREFIX_LATCHED)
            # A breach itself writes nothing. Persist another peer while latched.
            add_peer(d)
            assert state(d).admin_state == pb.NEIGHBOR_ADMIN_STATE_MAX_PREFIX_LATCHED
        elif d.name == 'ordinary' or not prepared:
            assert body[:2] == b'\x06\x02', body
        else:
            downgraded = 'the restart marker was not written' in d.logs()
            assert bool(kind) == downgraded
            if downgraded:
                assert d.mode == 'error' and body[:2] == b'\x06\x02', body
            else:
                assert (d.state / 'gr-restart.toml').exists()
    finally:
        d.reader.close()
        d.peer.close()


def check(d):
    marker = d.state / 'gr-restart.toml'
    if d.boot:
        assert not (d.state / 'fib-owned.json').exists() and not marker.exists()
        assert (d.state / 'fib-owned.json.stale').read_bytes() == b'{"version":0}'
        for name in EVENTS:
            assert (d.state / name).read_bytes() == b'retired'
        for path in (FIXTURE / 'config-history').iterdir():
            assert (d.state / 'config-history' / path.name).read_bytes() == path.read_bytes()
        return
    if not d.stopping:
        peers = {p['address'] for p in tomllib.loads(d.path.read_text())['neighbors']}
        assert PEER in peers and (d.ok is None or ('127.0.0.12' in peers) == d.ok)
        assert state(d).config.max_prefixes == 2
        assert state(d).admin_state == pb.NEIGHBOR_ADMIN_STATE_ENABLED
        return
    assert d.path.read_text() == d.original
    assert marker.exists() == ('detected GR restart marker' in d.logs())
    if d.mode == 'trace':
        assert marker.exists()
    with socket.create_connection(('127.0.0.1', d.port), 4, (PEER, 0)) as peer, peer.makefile('rb') as d.reader:
        peer.sendall(wire.open_msg(65002, PEER, ('v4',), False, restart=120))
        kind, body = message(d)
        assert kind == 1 and wire.parse_open(body, details=True)[-1]['restarting'] == marker.exists()
    warm = d.state / 'warm-bundle-v1'
    manifest = warm / 'manifest.json'
    if manifest.exists():
        m = json.loads(manifest.read_bytes())
        snap = m['snapshot']
        blob = (warm / snap['path']).read_bytes()
        assert len(blob) == snap['size_bytes'] and hashlib.sha256(blob).hexdigest() == snap['sha256']
        assert m['format_version'] == 2 and not list(warm.glob('.*.tmp.*'))
        if marker.exists() and (gen := tomllib.loads(marker.read_text()).get('checkpoint_generation')):
            assert gen == m['identity']['checkpoint_generation']
    else:
        assert not warm.exists() or not list(warm.iterdir())
        assert d.name != 'warm' or d.mode != 'trace'
