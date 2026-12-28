"""Operator workflows with two explicit progress boundaries after preflight."""

import grpc
import rustbgpd_pb2 as pb
import wire
from peers import COUNT, addr, batch

ACTIONS = ('drain', 'return', 'prepared-restart', 'enable', 'disable', 'clear-refresh', 'explain')


def prepare(x, name):
    if name == 'return':
        x.drain(True)
        x.settle()
    elif name == 'enable':
        x.call('DisableNeighbor', address=addr(14))
        x.until(lambda: x.state(14).admin_state == pb.NEIGHBOR_ADMIN_STATE_OPERATOR_DISABLED)


def run(x, name, hit):
    if name in ('drain', 'return'):
        enabled = name == 'drain'
        peer = x.peers[12]
        start = peer.announced
        x.drain(enabled)
        # Count real wire messages. The slow-reader case resumes after each
        # gate to let the next observation happen.
        for phase, target in [('middle', COUNT // 2), ('end', COUNT - 800)]:
            peer.paused = False
            x.until(lambda target=target: peer.announced - start >= target, limit=1)
            hit(phase)
        assert x.state(12).graceful_shutdown_advertise_intent == enabled
    elif name == 'prepared-restart':
        try:
            reply = x.call('PrepareRestart')
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.FAILED_PRECONDITION, exc
            assert 'has not been sent all routes yet' in exc.details(), exc
            assert addr(13) in exc.details() and 13 in x.peers, exc
            x.refused = True
            x.until(lambda: x.peers[13].eor)
            reply = x.call('PrepareRestart')
        assert reply.valid_seconds and any(n.address == addr(12) and n.without_notification
                                           for n in reply.neighbors), reply
        hit('middle')
        x.restart()
        hit('end')
        assert x.state(11).state == pb.SESSION_STATE_ESTABLISHED
    elif name in ('enable', 'disable'):
        enabling = name == 'enable'
        x.disabled = not enabling
        x.call('EnableNeighbor' if enabling else 'DisableNeighbor', address=addr(14))
        hit('middle')
        if enabling:
            x.connect(14)
        else:
            peer = x.peers.pop(14)
            while True:
                kind, body = peer.read()
                if kind == 3:
                    assert body[:2] == b'\x06\x02', body
                    break
                assert kind in (2, 4)
                if kind == 2:
                    peer.update(body)
            peer.close()
        hit('end')
        state = pb.NEIGHBOR_ADMIN_STATE_ENABLED if enabling else pb.NEIGHBOR_ADMIN_STATE_OPERATOR_DISABLED
        x.until(lambda: x.state(14).admin_state == state and (x.state(14).state == 6) == enabling)
    elif name == 'clear-refresh':
        source = x.peers[11]
        x.call('SoftResetIn', address=addr(11), families=['ipv4_unicast'])
        x.until(lambda: source.requests > 0)
        frames = batch(11)
        start = x.state(11).updates_received
        source.send(wire.refresh('v4', 1))
        for i, frame in enumerate(frames):
            source.send(frame)
            if i in (len(frames) // 2, len(frames) - 2):
                x.until(lambda i=i: x.state(11).updates_received >= start + i + 1)
                hit('middle' if i == len(frames) // 2 else 'end')
        source.send(wire.refresh('v4', 2))
    else:
        assert name == 'explain'
        for i in range(17):
            key = i * (COUNT - 1) // 16
            prefix = f'20.0.{key >> 8}.{key & 255}'
            reply = x.call('ExplainBestPath', prefix=prefix, prefix_length=32)
            route = reply.best_route
            assert (route.prefix, route.prefix_length, route.peer_address) == (prefix, 32, addr(11)), reply
            assert reply.best_reason == 'only_path' and not reply.candidates and list(route.as_path) == [64511], reply
            if i in (8, 15):
                hit('middle' if i == 8 else 'end')
