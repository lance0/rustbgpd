"""Run a disposable daemon with two independently identified BGP connections."""

from dataclasses import dataclass
import json
import os
import re
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import time

try:
    import grpc
    import tomli_w
    import rustbgpd_pb2 as pb
    import rustbgpd_pb2_grpc as stubs
except ImportError:  # --inventory-only runs with the standard library alone
    if "--inventory-only" not in sys.argv:
        raise
    grpc = tomli_w = pb = stubs = None

HERE = Path(__file__).resolve().parent
BIN = Path(os.getenv('BIN', HERE.parents[2] / 'target' / os.getenv('PROFILE', 'debug')))
sys.path.insert(0, str(HERE.parent / 'daemon-comparison'))
import wire


@dataclass
class Case:
    name: str
    before: dict
    after: dict
    hup: str = 'live'
    tx: str = 'live'
    default: dict | None = None
    api: object = None
    probe: object = None
    transient: bool = False


def merge(a, b):
    return a | {k: merge(a.get(k, {}), v) if isinstance(v, dict) else v for k, v in b.items()}


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def until(fn):
    end = time.monotonic() + 4
    while not (answer := fn()):
        if time.monotonic() > end:
            raise TimeoutError(fn.__name__)
        time.sleep(.005)
    return answer


def exact(sock, size):
    # MSG_WAITALL can still return early on a socket with a timeout.
    data = b''
    while len(data) < size:
        part = sock.recv(size - len(data))
        assert part, ('connection closed', data)
        data += part
    return data


def frame(sock):
    head = exact(sock, 19)
    return wire.parse_msg(head + exact(sock, int.from_bytes(head[16:18]) - 19))


def bmp_message(sock):
    head = exact(sock, 6)
    version, kind = head[0], head[5]
    length = int.from_bytes(head[1:5], "big")
    assert length >= 6, head
    return version, kind, exact(sock, length - 6)


def bmp_tlvs(body):
    out, offset = [], 0
    while offset < len(body):
        assert offset + 4 <= len(body), body[offset:]
        kind = int.from_bytes(body[offset:offset + 2], "big")
        length = int.from_bytes(body[offset + 2:offset + 4], "big")
        value = body[offset + 4:offset + 4 + length]
        assert len(value) == length, body[offset:]
        out.append((kind, value))
        offset += 4 + length
    return out


def bmp_init_sys_name(body):
    for kind, value in bmp_tlvs(body):
        if kind == 2:
            return value.decode("utf-8", "replace")
    return None


def bmp_termination_reason(body):
    for kind, value in bmp_tlvs(body):
        if kind == 1:
            assert len(value) == 2, value
            return int.from_bytes(value, "big")
    return None


class Daemon:
    def __init__(self, path):
        self.path = path
        self.file = path / 'live.toml'
        self.port = port()
        principal = 'rustbgpd://operator/matrix'
        uds = dict(enabled=True, path=str(path / 'rpc'), mode=384, max_tier='operator_only', principal=principal)
        self.base = {'global': dict(asn=65000, router_id='192.0.2.1', listen_port=port(),
                     listen_addresses=['127.0.0.1'], runtime_state_dir=str(path / 'state'),
                     telemetry=dict(log_format='json', grpc_uds=uds, grpc_tcp=dict(enabled=False))),
                     'security': dict(grpc=dict(roles={principal: 'operator'})),
                     'peer_groups': {'edge': {}}, 'neighbors': [
                         dict(address='127.0.0.2', remote_asn=65001, peer_group='edge'),
                         dict(address='127.0.0.3', remote_asn=65002)]}
        self.sockets = {}
        self.proc = self.channel = self.collector = None
        self.bmp_listener = None
        self.bmp_address = None

    def expand(self, patch):
        return json.loads(json.dumps(patch).replace('@DIR@', str(self.path))
                          .replace('"@PORT@"', str(self.port)).replace('@PORT@', str(self.port)))

    def model(self, patch):
        rest = patch.copy()
        peer = rest.pop('peer', {})
        scoped = rest.pop('scoped', None)
        cfg = merge(self.base, rest)
        first, other = cfg['neighbors']
        cfg['neighbors'] = [merge(first, peer), other]
        if scoped:
            cfg['global'] = {k: v for k, v in cfg['global'].items() if k != 'listen_addresses'}
            cfg['neighbors'].append(scoped)
        return cfg

    def _bmp_address(self, bmp):
        collectors = (bmp or {}).get("collectors") or []
        return collectors[0]["address"] if collectors else None

    def _bind_bmp_listener(self, address):
        if self.bmp_listener is not None and self.bmp_address == address:
            return
        if self.bmp_listener is not None:
            self.bmp_listener.close()
            self.bmp_listener = None
            self.bmp_address = None
        if address is None:
            return
        host, port_number = address.rsplit(":", 1)
        listener = socket.create_server((host.strip("[]"), int(port_number)))
        listener.settimeout(3)
        self.bmp_listener = listener
        self.bmp_address = address

    def _accept_bmp(self, bmp):
        assert self.bmp_listener is not None, self.bmp_address
        stream, _ = self.bmp_listener.accept()
        stream.settimeout(3)
        version, kind, body = bmp_message(stream)
        assert version in (3, 4), version
        assert kind == 4, kind  # BMP Initiation
        assert bmp_init_sys_name(body) == ((bmp or {}).get("sys_name") or "rustbgpd"), body
        self.collector = stream

    def _reconcile_bmp(self, new_bmp):
        if self.collector is not None:
            while True:
                version, kind, body = bmp_message(self.collector)
                if kind == 5:
                    assert version in (3, 4), version
                    assert bmp_termination_reason(body) == 4, body
                    break
            try:
                tail = self.collector.recv(1)
            except (ConnectionResetError, BrokenPipeError):
                tail = b""
            assert tail == b"", ("collector stream stayed open after Termination", tail)
            self.collector.close()
            self.collector = None
        address = self._bmp_address(new_bmp)
        if address is not None:
            assert self.bmp_listener is not None and self.bmp_address == address, (self.bmp_address, address)
            self._accept_bmp(new_bmp)

    def start(self, patch):
        self.config = self.model(patch)
        self.file.write_text(tomli_w.dumps(self.config))
        telemetry = self.config['global']['telemetry']
        uds = telemetry['grpc_uds']
        path = Path(uds['path'])
        path.unlink(missing_ok=True)
        self._bind_bmp_listener(self._bmp_address(self.config.get("bmp")))
        with (self.path / 'log').open('w') as log:
            self.proc = subprocess.Popen([BIN / 'rustbgpd', self.file], stdout=log, stderr=log)
        def listening():
            assert self.proc.poll() is None, (self.path / 'log').read_text()[-1400:]
            return path.exists() if uds['enabled'] else True
        until(listening)
        self.metadata = ()
        self.options = []
        if uds['enabled'] and uds['max_tier'] == 'operator_only':
            addr = self.addr = 'unix://' + str(path)
        else:
            tcp = telemetry['grpc_tcp']
            addr = tcp['address']
            self.addr = 'http://' + addr
            self.options = ['--token-file', tcp['token_file']]
            self.metadata = (('authorization', 'Bearer ' + Path(tcp['token_file']).read_text().strip()),)
        self.channel = grpc.insecure_channel(addr, options=[('grpc.default_authority', 'localhost')])
        self.methods = {}
        for service in pb.DESCRIPTOR.services_by_name.values():
            stub = getattr(stubs, service.name + 'Stub')(self.channel)
            for m in service.methods:
                self.methods[m.name] = getattr(stub, m.name), getattr(pb, m.input_type.name)
        if not uds['enabled']:
            self.rpc('GetGlobal')
        for i in (0, 1):
            self.connect(i)
        if self.bmp_listener is not None:
            self._accept_bmp(self.config.get("bmp"))

    def stop(self):
        if self.collector:
            self.collector.close()
            self.collector = None
        if self.bmp_listener:
            self.bmp_listener.close()
            self.bmp_listener = None
            self.bmp_address = None
        if self.channel:
            self.channel.close()
        if self.proc:
            self.proc.kill()
            self.proc.wait()
        for sock in self.sockets.values():
            sock.close()
        self.sockets.clear()

    def rpc(self, name, /, **kwargs):
        method, request = self.methods[name]
        return method(request(**kwargs), metadata=self.metadata, timeout=4, wait_for_ready=True)

    def state(self, i=0):
        return self.rpc('GetNeighborState', address=self.config['neighbors'][i]['address'])

    def settings(self, i):
        n = self.config['neighbors'][i]
        return self.config['peer_groups'].get(n.get('peer_group'), {}) | n

    def connect(self, i):
        n, g = self.settings(i), self.config['global']
        if n.get('admin_down'):
            return
        s = self.sockets[i] = socket.socket()
        s.settimeout(3)
        s.bind((n['address'], 0))
        addr = g.get('listen_addresses', ['127.0.0.1'])[0]
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
        if key := n.get('md5_password'):
            md5 = struct.pack('H2x4s120x2xH4x80s', socket.AF_INET, socket.inet_aton(addr), len(key), key.encode())
            s.setsockopt(socket.IPPROTO_TCP, 14, md5)  # TCP_MD5SIG
        if ao := n.get('tcp_ao'):
            key = ao['key'].encode()
            # Linux tcp_ao_add, current and rnext, reversed key IDs on the other end.
            opt = struct.pack('H2x4s120x64s4xI2x6B80s', socket.AF_INET, socket.inet_aton(addr),
                              ao['algorithm'].encode(), 3, 32, ao['recv_id'], ao['send_id'], 0, 0, len(key), key)
            s.setsockopt(socket.IPPROTO_TCP, 38, opt)
        s.connect((addr, g['listen_port']))
        s.sendall(wire.open_msg(n['remote_asn'], f'192.0.2.{i+2}', wire.FAMILIES, False,
                                role=4 if n.get('strict_role') else None))
        kind, body = frame(s)
        assert kind == 1, (kind, body)
        asn, rid, families, _, _, caps = wire.parse_open(body, details=True)
        assert ('v6' in families) == ('ipv6_unicast' in n.get('families', [])), families
        assert ('v4' in families) != n.get('disable_ipv4_unicast', False), families
        assert caps['restart'] == (n.get('gr_restart_time', 120) if n.get('graceful_restart', True) else None), caps
        assert bool(caps['add_path']) == bool(n.get('add_path', {}).get('receive')), caps
        assert (asn, rid, caps['hold']) == (n.get('local_asn', g['asn']), g['router_id'], n.get('hold_time', 90)), caps
        s.sendall(wire.msg(4))
        assert frame(s) == (4, b'')
        until(lambda: self.state(i).state == pb.SESSION_STATE_ESTABLISHED)

    def session_id(self, i):
        n = self.config['neighbors'][i]
        peer = n['address'] + ('%' + n['interface'] if 'interface' in n else '')
        pattern = rf'peer[":=]+{re.escape(peer)}[" ,]+session_id[":=]+(\d+)'
        ids = re.findall(pattern, (self.path / 'log').read_text())
        return ids[-1] if ids else None

    def identity(self, i):
        sock = self.sockets.get(i)
        state = self.state(i)
        assert not state.stale and (state.state == pb.SESSION_STATE_ESTABLISHED) == bool(sock), state
        if sock:
            poll = select.poll()
            poll.register(sock, select.POLLRDHUP)
            assert not poll.poll(0), 'connection closed'
        task = until(lambda: self.session_id(i)) if sock else None
        return (sock.getsockopt(socket.SOL_SOCKET, 57, 8) if sock else None, state.flap_count, task)

    def plan(self, text, invalid=False):
        file = self.path / 'candidate.toml'
        file.write_text(text)
        result = subprocess.run([BIN / 'rbgp', '--addr', self.addr, *self.options, '--json', 'config', 'plan', file],
                                capture_output=True, timeout=8)
        if invalid:
            assert result.returncode == 1 and b'invalid argument' in result.stderr, result
            return
        assert result.stdout, result.stderr.decode()
        plan = json.loads(result.stdout)
        assert result.returncode == {'noop': 0, 'committable': 2, 'rejected': 3}[plan['status']], plan
        return plan

    def hup(self, text, impact):
        self.file.write_text(text)
        start = time.monotonic_ns() // 1000
        self.proc.send_signal(signal.SIGHUP)
        def receipt():
            r = self.rpc('GetLastSighupReload').record
            return r if r.started_monotonic_micros >= start else None
        r = until(receipt)
        expected = 'rejected_no_effect' if impact == 'reject' else 'complete'
        assert r.outcome == expected and bool(r.reason_code) == (impact == 'reject'), r
        assert bool(r.pending_restart_required_fields) == (impact == 'restart'), r
        return r

    def transition(self, case, mode, patch, impact, plan_status=None):
        old, unrelated = self.identity(0), self.identity(1)
        scoped = until(lambda: self.session_id(2)) if 'scoped' in patch else None
        candidate = self.model(patch)
        text = tomli_w.dumps(candidate)
        old_bmp = self.config.get("bmp")
        new_bmp = candidate.get("bmp")
        bmp_changed = old_bmp != new_bmp
        if mode != 'api':
            plan = self.plan(text)
            if plan_status:
                assert plan['status'] == plan_status, (plan['status'], plan['human_text'])
                assert plan['human_text'], plan
                if mode == 'tx' and plan_status == 'committable' and case.name != 'neighbors.address':
                    count = plan['diff']['diff_json']['summary']['sessions_will_reset']
                    assert count == int(impact in ('down', 'reset', 'scoped')), (count, plan['human_text'])
            elif mode == 'tx' and plan['status'] == 'rejected':
                impact = 'reject'
            elif mode == 'hup' and plan['restart_required_sections'] and case.hup == 'restart':
                # Some startup options distinguish None from Some(default).
                impact = 'restart'
        apply_bmp = bmp_changed and impact not in ("restart", "reject") and not (mode == "api" and case.transient)
        if apply_bmp:
            self._bind_bmp_listener(self._bmp_address(new_bmp))
        if mode == 'tx':
            result = self.rpc('ApplyConfigTransaction', candidate_toml=text,
                              expected_runtime_snapshot_token=plan['runtime_snapshot_token'])
            assert result.status == {'rejected': 3, 'committable': 2, 'noop': 1}[plan['status']] and result.human_text, result
        elif mode == 'api':
            if impact == 'reject':
                try:
                    self.rpc('SetPeerGroup', name='edge', definition=patch['peer_groups']['edge'])
                except grpc.RpcError as e:
                    assert e.code() == grpc.StatusCode.FAILED_PRECONDITION and 'SIGHUP' in e.details()
                else:
                    raise AssertionError('listener edit accepted')
            else:
                case.api(self, patch)
        else:
            self.hup(text, impact)
        if impact not in ('restart', 'reject') and not (mode == 'api' and case.transient):
            self.config = candidate
        if impact in ('reset', 'down'):
            if sock := self.sockets.pop(0, None):
                poll = select.poll()
                poll.register(sock, select.POLLRDHUP)
                assert poll.poll(2000), 'session did not reset'
                sock.close()
            if not (impact == 'down' and old[0]):
                self.connect(0)
        new = self.identity(0)
        assert self.identity(1) == unrelated, 'unrelated session changed'
        if scoped:
            if impact in ('scoped', 'rekey'):
                until(lambda: self.session_id(2) not in (None, scoped))
            else:
                assert self.session_id(2) == scoped
        if impact == 'reset':
            assert old[2] != new[2], (old, new)
        if impact in ('reset', 'down'):
            assert old[0] != new[0] and (case.name == 'neighbors.address' or new[1] == old[1] + int(bool(old[0]))), (old, new)
        else:
            assert old == new, (old, new)
        if apply_bmp:
            self._reconcile_bmp(new_bmp)
        self.check()
        if case.probe and impact not in ('restart', 'reject'):
            case.probe(self, patch)

    def check(self):
        diff = self.rpc('DiffRuntimeConfig', candidate_toml=tomli_w.dumps(self.config))
        assert not diff.has_actionable_changes, diff.human_text
        n, state = self.settings(0), self.state()
        bounds = {(row.family, row.stage): (row.limit, row.headroom + row.usage)
                  for row in state.inbound_prefix_limits}
        assert bool(bounds) == any(k.startswith('max_prefixes') and not k.startswith('max_prefixes_out_')
                                   for k in n), bounds
        for k, v in n.items():
            if not k.startswith('max_prefixes'):
                continue
            family = k.removeprefix('max_prefixes').lstrip('_') or 'aggregate'
            if family.startswith('out_'):
                assert any(r.family == family[4:] and r.limit == v for r in state.outbound_prefix_limits), state
            else:
                stage = 'received' if family.startswith('received_') else 'accepted'
                assert bounds.get((family.removeprefix('received_'), stage)) == (v, v), bounds
        g, live = self.config['global'], self.rpc('GetGlobal')
        assert set(live.bound_listeners) == {
            f'[{ip}]:{g["listen_port"]}' if ':' in ip else f'{ip}:{g["listen_port"]}'
            for ip in g.get('listen_addresses', ['0.0.0.0', '::'])}, live
        bmp_address = self._bmp_address(self.config.get("bmp"))
        if bmp_address is None:
            assert self.collector is None and self.bmp_listener is None
        else:
            assert self.bmp_listener is not None and self.bmp_address == bmp_address
            assert self.collector is not None
            assert self.collector.getsockname()[0] == bmp_address.split(":")[0]
        if 'bfd_profiles' in self.config:
            assert bool(self.rpc('GetBfdSessions').sessions) == bool(n.get('bfd'))
        if 'rpki' in self.config:
            assert [c.address for c in self.rpc('ListCaches').caches] == [
                c['address'] for c in self.config['rpki']['cache_servers']]
        if 'dynamic_neighbor_limit' in g:
            assert f"bgp_dynamic_neighbor_slots_limit {g['dynamic_neighbor_limit']}\n" in self.rpc('GetMetrics').prometheus_text
        uds = g['telemetry']['grpc_uds']
        if uds['enabled']:
            assert Path(uds['path']).stat().st_mode & 0o777 == uds['mode']
        else:
            assert not Path(uds['path']).exists()
