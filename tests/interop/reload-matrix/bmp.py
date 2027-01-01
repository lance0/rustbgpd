"""Live BMP histories using the matrix's actual BGP sessions and transaction API."""

from contextlib import ExitStack
from copy import deepcopy
import random
import select
import socket
import time

from core import bmp_message, bmp_termination_reason, pb, tomli_w, until, wire


def transaction(d, candidate, **options):
    text = tomli_w.dumps(candidate)
    plan = d.plan(text)
    assert plan['status'] == 'committable', plan['human_text']
    result = d.rpc('ApplyConfigTransaction', candidate_toml=text,
                   expected_runtime_snapshot_token=plan['runtime_snapshot_token'], **options)
    assert result.status == 2, result


def accept(listener):
    stream, _ = listener.accept()
    stream.settimeout(5)
    assert bmp_message(stream)[:2] == (3, 4)
    return stream


def terminate(stream):
    deadline = time.monotonic() + 5
    with stream:
        while time.monotonic() < deadline:
            _, kind, body = bmp_message(stream)
            if kind == 5:
                assert bmp_termination_reason(body) == 4
                assert not stream.recv(1)
                return
    raise AssertionError('missing administrative Termination')


class Table:
    def __init__(self, stream):
        self.stream = stream
        self.rows = {}
        self.peers = set()

    def consume(self):
        _, kind, body = bmp_message(self.stream)
        if kind not in (0, 2, 3):
            assert kind == 1, kind
            return
        peer = body[22:26]
        if kind in (2, 3):
            if kind == 3:
                assert peer not in self.peers, 'duplicate Peer Up'
                self.peers.add(peer)
            else:
                self.peers.remove(peer)
                self.rows = {k: v for k, v in self.rows.items() if k[0] != peer}
            return
        assert peer in self.peers, 'route before Peer Up'
        _, pdu = wire.parse_msg(body[42:])
        for family, prefix, path, attrs in wire.parse_update(pdu):
            if not prefix:
                continue
            key = peer, body[1] & 0x50, family, prefix, path
            if attrs is None:
                self.rows.pop(key, None)
            else:
                self.rows[key] = attrs

    def through(self, prefix, views):
        deadline = time.monotonic() + 5
        while {key[1] for key in self.rows if key[3] == prefix} != views:
            assert time.monotonic() < deadline, (prefix, self.rows)
            self.consume()
        while select.select([self.stream], [], [], .05)[0]:
            assert time.monotonic() < deadline
            self.consume()


def history(d, seed):
    rng = random.Random(seed)
    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.create_server(('127.0.0.1', 0))) for _ in range(3)]
        for listener in listeners:
            listener.settimeout(6)
        entries = [dict(address='127.0.0.1:%d' % s.getsockname()[1], monitor=['rib_in_pre'],
                        reconnect_interval=1) for s in listeners]
        d.start({'peer': {'retain_pre_policy': True, 'graceful_restart': False,
                          'import_policy': [dict(action='permit', prefix='0.0.0.0/0', le=32)]}})
        original = deepcopy(d.config)
        stable = d.identity(1)
        current = deepcopy(original)
        current['bmp'] = {'collectors': [entries[0]]}
        transaction(d, current)
        first = Table(stack.enter_context(accept(listeners[0])))
        first.consume()
        first.consume()
        assert len(first.peers) == 2
        # Retained input can include a family End-of-RIB after Peer Up.
        while select.select([first.stream], [], [], .1)[0]:
            first.consume()
        assert not first.rows
        # A failed mixed edit must neither close the first socket nor start the second.
        accepted = d.file.read_bytes()
        invalid = deepcopy(current)
        invalid['bmp']['collectors'].append(entries[1])
        invalid['neighbors'][0]['hold_time'] = 1
        d.hup(tomli_w.dumps(invalid), 'reject')
        d.file.write_bytes(accepted)
        assert not select.select([listeners[1], first.stream], [], [], .1)[0]
        for mode in ('abort', 'timer', 'rollback'):
            candidate = deepcopy(current)
            candidate['bmp']['collectors'].append(entries[1])
            opts = {} if mode == 'rollback' else dict(confirm_id=mode, confirm_timeout_seconds=2)
            transaction(d, candidate, **opts)
            second = stack.enter_context(accept(listeners[1]))
            if mode == 'abort':
                d.rpc('AbortConfigTransaction', confirm_id=mode)
            if mode == 'rollback':
                d.rpc('RollbackConfigTransaction', index=1)
            terminate(second)
            assert not select.select([first.stream, listeners[0]], [], [], .05)[0], mode
        assert d.identity(1) == stable
        transaction(d, original)
        terminate(first.stream)
        # Alternate monitor sets at the same address, policy edits, flaps and
        # neighbor changes. A final new collector is an independent table oracle.
        entries[0]["monitor"] = ["rib_in_pre", "rib_in_post"]
        current["bmp"]["collectors"] = [entries[0]]
        transaction(d, current)
        active = {0: Table(stack.enter_context(accept(listeners[0])))}
        attrs = dict(origin=0, path=[65001], nh='192.0.2.2')
        actions = ['add', 'replace', 'remove', 'policy', 'neighbor', 'flap', 'route'] * 3
        rng.shuffle(actions)
        for step, action in enumerate(['add', *actions]):
            if action == 'flap':
                d.sockets.pop(0).close()
                until(lambda: d.state().state != pb.SESSION_STATE_ESTABLISHED)
                d.connect(0)
            elif action == 'route':
                d.sockets[0].sendall(wire.update('v4', [(f'198.51.{step}.0/24', 0)], [], attrs))
            else:
                i = 1
                previous = None
                if action == 'policy':
                    current['neighbors'][0]['export_policy'] = [dict(action=rng.choice(['permit', 'deny']),
                                                                   prefix='203.0.113.0/24')]
                elif action == 'neighbor':
                    current['neighbors'][0]['description'] = f'neighbor-{step}'
                else:
                    previous = active.pop(i, None)
                    if action != 'remove':
                        entries[i]['reconnect_interval'] += 1
                        if action == 'replace':
                            entries[i]['monitor'] = (['rib_in_post'] if 'rib_in_pre' in entries[i]['monitor']
                                                     else ['rib_in_pre'])
                wanted = set(active)
                if action in ('add', 'replace'):
                    wanted.add(i)
                current['bmp']['collectors'] = [entries[j] for j in sorted(wanted)]
                d.hup(tomli_w.dumps(current), 'live')
                if previous:
                    terminate(previous.stream)
                if i in wanted and i not in active:
                    active[i] = Table(stack.enter_context(accept(listeners[i])))
            assert d.identity(1) == stable
        # End on a nonempty table, with a fresh peer-independent reader.
        marker = '198.18.250.0/24'
        d.sockets[0].sendall(wire.update('v4', [(marker, 0)], [], attrs) + wire.eor('v4'))
        current["bmp"]["collectors"] = entries[:2]
        d.hup(tomli_w.dumps(current), "live")
        if 1 not in active:
            active[1] = Table(stack.enter_context(accept(listeners[1])))
        views = {0: {0, 0x40}, 1: {0} if "rib_in_pre" in entries[1]["monitor"] else {0x40}}
        for i, table in active.items():
            table.through(marker, views[i])
        entries[2]["monitor"] = entries[0]["monitor"]
        current['bmp']['collectors'] = entries
        d.hup(tomli_w.dumps(current), 'live')
        fresh = Table(stack.enter_context(accept(listeners[2])))
        fresh.through(marker, {0, 0x40})
        for i, table in active.items():
            expected = {key: row for key, row in fresh.rows.items() if key[1] in views[i]}
            assert table.rows == expected, (seed, table.rows, expected)
        assert d.identity(1) == stable
