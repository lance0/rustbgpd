"""Each route key has one writer. Two config clients compete for the same revision."""

import asyncio
from contextlib import AsyncExitStack
import random
import tomllib

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc


async def inject(s, idx, flow):
    prefix = '203.0.113' if flow else '198.18.0'
    owner = f'load-path-{idx}'
    rng = random.Random(f'{s.seed}:{prefix}:{idx}')
    async with s.channel() as channel:
        inj = rpc.InjectionServiceStub(channel)
        slot = 0  # Keep the first key so both families have final evidence.
        while not s.stop.is_set():
            ip = f'{prefix}.{4 * idx + slot + 1}'
            adding = ip not in s.accepted
            s.keys.add(ip)
            if flow:
                rule = dict(afi_safi=pb.ADDRESS_FAMILY_IPV4_FLOWSPEC,
                            components=[pb.FlowSpecComponent(type=1, prefix=f'{ip}/32')])
                if adding:
                    name = 'AddFlowSpec'
                    drop = pb.FlowSpecAction(traffic_rate=pb.FlowSpecTrafficRate(rate=0.0))
                    req = pb.AddFlowSpecRequest(**rule, actions=[drop])
                else:
                    name, req = 'DeleteFlowSpec', pb.DeleteFlowSpecRequest(**rule)
            elif adding:
                name = 'AddLeasedPath'
                req = pb.AddLeasedPathRequest(
                    path=pb.AddPathRequest(prefix=ip, prefix_length=32, next_hop='192.0.2.100'),
                    lease=pb.InjectionLease(owner=owner, lease_seconds=3600))
            else:
                name, req = 'DeletePath', pb.DeletePathRequest(prefix=ip, prefix_length=32, owner=owner)
            reply = await s.call(name, getattr(inj, name), req)
            assert reply is not None, (name, ip)
            outcome = reply.result.outcome if name == 'AddLeasedPath' else reply.outcome
            assert outcome == 1, (name, reply)
            (s.accepted.add if adding else s.accepted.discard)(ip)
            slot = rng.randrange(1, 4)
            await s.pause(rng.uniform(.2, .5))


def descriptions(text):
    return {row['address']: row['description'] for row in tomllib.loads(text)['neighbors']}


async def committed(s, jobs, replies, pair):
    winner = None
    uncertain = []
    for job, reply in zip(jobs, replies):
        if isinstance(reply, grpc.aio.AioRpcError):
            if reply.code() == grpc.StatusCode.DEADLINE_EXCEEDED:
                uncertain.append(job)
            else:
                assert reply.code() == grpc.StatusCode.FAILED_PRECONDITION, reply
            continue
        assert winner is None and reply.committed_sections, replies
        if pair:
            assert reply.confirmation.confirm_id == job[1].confirm_id
        winner = job
    if winner or not uncertain:
        return winner

    # Losing the RPC does not cancel an owned apply. Keep the writer lock
    # until the committed candidate is identifiable. Never resubmit it.
    cfg, req = uncertain[0]
    async with asyncio.timeout(45):
        while True:
            if pair:
                result = await s.call('status', cfg.GetConfigTransactionStatus,
                                      pb.GetConfigTransactionStatusRequest())
                if result and result.confirmation.committed_sections:
                    state = result.confirmation
                    for job in uncertain:
                        if state.confirm_id == job[1].confirm_id:
                            assert state.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_PENDING, state
                            return job
            elif descriptions(s.path.read_text()) == descriptions(req.candidate_toml):
                return cfg, req
            await asyncio.sleep(.1)


async def configure(s, idx, pair=False):
    async with AsyncExitStack() as stack:
        clients = [rpc.ConfigServiceStub(await stack.enter_async_context(s.channel()))
                   for _ in range(2 if pair else 1)]
        seq = 0
        while not s.stop.is_set():
            seq += 1
            async with s.config_lock:
                if s.stop.is_set():
                    return
                text = s.path.read_text()
                expected = descriptions(text)
                candidates = []
                for n in range(len(clients)):
                    old = expected[f'127.0.0.{12 + (idx + n) % 2}']
                    assert text.count(f'"{old}"') == 1
                    candidates.append(text.replace(f'"{old}"', f'"load-{idx}-{n}-{seq}"'))
                plans = await asyncio.gather(*(
                    s.call('plan', cfg.PlanConfigTransaction, pb.PlanConfigTransactionRequest(candidate_toml=c))
                    for cfg, c in zip(clients, candidates)))
                jobs = []
                for n, plan in enumerate(plans):
                    assert plan is not None
                    assert plan.status == pb.CONFIG_TRANSACTION_PLAN_STATUS_COMMITTABLE, plan
                    req = pb.ApplyConfigTransactionRequest(candidate_toml=candidates[n],
                                                           expected_runtime_snapshot_token=plan.runtime_snapshot_token)
                    if pair:
                        req.confirm_id, req.confirm_timeout_seconds = f'pair-{seq}-{n}', 30
                    jobs.append((clients[n], req))
                replies = await asyncio.gather(*(
                    s.call('apply-pair' if pair else 'neighbor', cfg.ApplyConfigTransaction, req, return_error=True)
                    for cfg, req in jobs))
                winner = await committed(s, jobs, replies, pair)
                if winner:
                    cfg, req = winner
                    if pair:
                        confirmed = await s.call('confirm', cfg.ConfirmConfigTransaction,
                                                 pb.ConfirmConfigTransactionRequest(confirm_id=req.confirm_id))
                        assert confirmed and confirmed.confirmation.status == pb.CONFIG_TRANSACTION_CONFIRMATION_STATUS_CONFIRMED
                    expected = descriptions(req.candidate_toml)
                actual = await s.call('effective', clients[0].GetEffectiveConfig, pb.GetEffectiveConfigRequest())
                assert actual and descriptions(actual.toml) == descriptions(s.path.read_text()) == expected
            await s.pause(1)


async def run(s):
    async with asyncio.TaskGroup() as group:
        for flow, count in ((False, 8), (True, 6)):
            for idx in range(count):
                group.create_task(inject(s, idx, flow))
        for idx in range(4):
            group.create_task(configure(s, idx))
        group.create_task(configure(s, 4, pair=True))
    assert s.samples['confirm:OK'] and s.samples['neighbor:OK']
    assert all(any(ip.startswith(net) for ip in s.accepted) for net in ('198.18.', '203.0.113.'))
