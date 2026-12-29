"""Inputs are independent of all observations. A trace can be replayed as a subsequence."""
import random
import signal
import time

import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc
from config_mix import config
from layout import asn, ip
from special import special


def source(x):
    return 1 + (x % 2 == 0)


def route(i, x):
    path = [asn(i)] + ([65200] if x == 40 else [65300] if x == 20 and i == 2 else [])
    return {('v4', f'10.{x}.0.0/24', 0): dict(origin=0, path=path, nh=f'192.0.2.{i}')}


def populate(s, size):
    s.cap_blocked = False
    for x in range(1, 9):
        i = source(x)
        s.sent[i].update(route(i, x))
    for i in (1, 2):
        s.sent[i].update(route(i, 20))
    s.sent[1].update(route(1, 40))
    # Same customer, unauthorized provider. This is outside the VRP.
    s.sent[2]['v4', '10.41.0.0/24', 0] = dict(origin=0, path=[65102, 65200], nh='192.0.2.2')
    s.sent[6]['v4', '10.31.0.0/24', 1] = dict(origin=0, path=[65400], lp=100, nh='192.0.2.6')
    for pid, hop, path in [(1, 5, [65400]), (2, 55, [65400, 65401])]:
        s.sent[5]['v4', '10.30.0.0/24', pid] = dict(origin=0, path=path, lp=100, nh=f'192.0.2.{hop}')
    v6 = dict(origin=0, path=[65400], lp=100, nh='2001:db8::11')
    for x in range(1, size + 1):
        s.sent[11]['v6', f'2001:db8:{x:x}::/64', 0] = v6
    if 7 in s.sent:
        special(s)
    s.probes = {f: (i, key, a) for i in (5, 7, 9, 11) if i in s.sent for key, a in s.sent[i].items()
                if (f := key[0]) != 'v4' or i == 5}


def history(seed):
    rng = random.Random(seed)
    blocks = [['leave', 'return'], ['gr'], ['policy'], ['blocked'], ['limit', 'cap', 'cap'], ['cache'],
              ['invalid'], ['drain', 'local', 'slow', 'local', 'drain'], ['apply', 'rollback'],
              ['restart'], ['slow']]
    blocks += [[f, f] for f in ('v4', 'v6', 'lu4', 'vpn', 'evpn', 'flow')]
    blocks += [[str(rng.randint(3, 16))] for _ in range(100 - sum(map(len, blocks)))]
    rng.shuffle(blocks)
    return [event for block in blocks for event in block]


def mutate(lab, event):
    s = lab.s
    if event in s.probes or event == 'cap':
        if event == 'cap':
            i, key = 6, ('v4', '10.32.0.0/24', 2)
            attrs = dict(origin=0, path=[65400], lp=100, nh='192.0.2.6')
        else:
            i, key, attrs = s.probes[event]
        gone = key in s.sent[i]
        if event == 'cap':
            s.cap_blocked = not gone and s.limit
        lab.peers[i].send({key: attrs}, withdraw=gone)
        if gone:
            del s.sent[i][key]
        else:
            s.sent[i][key] = attrs
    elif event.isdigit() or event == 'slow':
        x = 17 if event == 'slow' else int(event)
        i = source(x)
        entries = route(i, x)
        key = next(iter(entries))
        gone = key in s.sent[i]
        lab.peers[i].send(entries, withdraw=gone)
        if gone:
            del s.sent[i][key]
        else:
            s.sent[i].update(entries)
        if event == 'slow':
            lab.pause_until = time.monotonic() + .1
    elif event in ('leave', 'gr'):
        i = 1 if event == 'leave' else 2
        lab.peers.pop(i).close()
        lab.forget(i)
        lab.wait_down(i)
        if i == 1:
            s.down.add(i)
        else:
            lab.connect(i, restarting=True)
    elif event == 'return':
        s.down.remove(1)
        lab.connect(1)
    elif event == 'restart':
        plan = rpc.ControlServiceStub(s.channel).PrepareRestart(pb.PrepareRestartRequest(), timeout=10)
        if not any(p.address == ip(2) and p.without_notification for p in plan.neighbors):
            raise RuntimeError(plan)
        lab.stop()
        s.cap_blocked = s.limit and len(s.sent[6]) > 1
        s.local = s.drain = False
        lab.start()
    elif event == 'cache':
        lab.caches.restart()
    elif event == 'invalid':
        s.invalid = not s.invalid
        lab.caches.change()
    elif event == 'local':
        s.local = not s.local
        inj = rpc.InjectionServiceStub(s.channel)
        args = dict(prefix='10.50.0.0', prefix_length=24)
        if s.local:
            inj.AddPath(pb.AddPathRequest(next_hop='192.0.2.50', **args), timeout=10)
        else:
            inj.DeletePath(pb.DeletePathRequest(**args), timeout=10)
    elif event == 'drain':
        s.drain = not s.drain
        rpc.NeighborServiceStub(s.channel).SetGracefulShutdown(
            pb.SetGracefulShutdownRequest(address=ip(4), enabled=s.drain), timeout=10)
    elif event == 'apply':
        s.policy = not s.policy
        text = config(s)
        plan = lab.cfg.PlanConfigTransaction(pb.PlanConfigTransactionRequest(candidate_toml=text), timeout=10)
        if plan.status != pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE:
            raise ValueError(plan)
        result = lab.cfg.ApplyConfigTransaction(pb.ApplyConfigTransactionRequest(candidate_toml=text,
            expected_runtime_snapshot_token=plan.runtime_snapshot_token, confirm_id='trial'), timeout=10)
        if result.confirmation.status != pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_PENDING:
            raise ValueError(result)
    elif event == 'rollback':
        result = lab.cfg.AbortConfigTransaction(pb.AbortConfigTransactionRequest(confirm_id='trial'), timeout=10)
        if result.confirmation.status != pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_ABORTED:
            raise ValueError(result)
        s.policy = not s.policy
    elif event in ('policy', 'blocked', 'limit'):
        setattr(s, event, not getattr(s, event))
        if event == 'policy':
            s.mppolicy = s.policy
        if event == 'limit' and not s.limit:
            s.cap_blocked = False
        lab.path.write_text(config(s))
        lab.reload_at = time.monotonic_ns() // 1000
        lab.proc.send_signal(signal.SIGHUP)
    else:
        raise ValueError(event)
