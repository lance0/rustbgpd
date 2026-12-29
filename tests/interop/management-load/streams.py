"""Check every live route event against the daemon's independent history RPC."""

import asyncio
import os
import random
import sys
from time import monotonic

import grpc
import rustbgpd_pb2 as pb
import rustbgpd_pb2_grpc as rpc


def subscribe(ch, timeout):
    return rpc.EventServiceStub(ch).WatchEvents(
        pb.WatchEventsRequest(categories=[pb.EVENT_CATEGORY_ROUTE]), timeout=timeout)


async def leave(addr):
    # Let the OS close six live connections without a gRPC shutdown.
    channels = [grpc.aio.insecure_channel(addr, options=[('grpc.use_local_subchannel_pool', 1)])
                for _ in range(6)]
    calls = [subscribe(ch, 30) for ch in channels]
    await asyncio.gather(*(c.initial_metadata() for c in calls))
    print('ready', flush=True)
    await asyncio.sleep(2)
    os._exit(0)


async def watches(s):
    async def watch(i):
        async with s.channel() as ch:
            start = monotonic()
            call = subscribe(ch, s.seconds + 60)
            await call.initial_metadata()
            assert not call.done(), await call.code()
            s.record('watch-open', 'OK', monotonic() - start)
            opened[i].set()
            try:
                if i >= 42:
                    await s.stop.wait()
                    return
                async for event in call:
                    if event.event_type == pb.BGP_EVENT_TYPE_STREAM_LAGGED:
                        lagged.add(i)
                    else:
                        seen[i].append((event.route.event_id, event.prefix, event.event_type))
                    if i >= 30:
                        await asyncio.sleep(.25)
            finally:
                call.cancel()
            raise AssertionError(('unexpected stream end', i))

    start_time = monotonic()
    opened = [asyncio.Event() for _ in range(54)]
    lagged, seen = set(), [[] for _ in opened]
    child = await asyncio.create_subprocess_exec(sys.executable, __file__, s.addr, stdout=asyncio.subprocess.PIPE)
    assert child.stdout is not None
    try:
        async with asyncio.TaskGroup() as group, s.channel() as ch:
            tasks = [group.create_task(watch(i)) for i in range(54)]
            async with asyncio.timeout(15):
                await asyncio.gather(*(e.wait() for e in opened))
                assert await child.stdout.readline() == b'ready\n'
            history = rpc.RibServiceStub(ch).ListRouteEvents
            first = (await history(pb.ListRouteEventsRequest(limit=1), timeout=5)).events[0].event_id
            cursor, expected = first, []

            async def drain():
                nonlocal cursor
                events = (await history(pb.ListRouteEventsRequest(limit=4096), timeout=5)).events
                newer = [e for e in events if e.event_id > cursor]
                if not newer:
                    return
                assert newer[0].event_id == cursor + 1, 'event history rolled over'
                expected.extend((e.event_id, e.prefix, e.event_type) for e in newer)
                cursor = newer[-1].event_id

            s.subscribed.set()
            assert await child.wait() == 0
            while not s.stop.is_set():
                await drain()
                try:
                    await asyncio.wait_for(s.stop.wait(), 2)
                except TimeoutError:
                    pass
            deadline = monotonic() + 30
            while True:
                await drain()
                if {p for _, p, _ in expected if p.startswith('11.')} == s.sent:
                    break
                assert monotonic() < deadline, 'timed updates not delivered'
                await asyncio.sleep(.1)
            assert expected and expected[0][0] == first + 1, 'event history rolled over'
            last = expected[-1][0]
            async with asyncio.timeout(5):
                while any(i not in lagged and (not rows or rows[-1][0] < last) for i, rows in enumerate(seen[:30])):
                    await asyncio.sleep(.01)
            for i, rows in enumerate(seen[:30]):
                if i not in lagged:
                    assert [r for r in rows if first < r[0] <= last] == expected, i
                s.record('watch-coverage', 'LAGGED' if i in lagged else 'OK', monotonic() - start_time)
            s.coverage = dict(events=len(expected), lagged=len(lagged), slow_reads=sum(map(len, seen[30:])))
            for task in tasks:
                task.cancel()
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()


async def preface(s):
    start = monotonic()
    reader, writer = await asyncio.open_connection('127.0.0.1', 50051)
    try:
        async with asyncio.timeout(15):
            await reader.read()
        s.record('preface', 'CLOSED', monotonic() - start)
    finally:
        writer.close()
        await writer.wait_closed()


async def boundaries(s):
    rng = random.Random(s.seed)
    async with grpc.aio.insecure_channel('127.0.0.1:50051') as tcp, s.channel() as local:
        get = rpc.GlobalServiceStub(tcp).GetGlobal
        plan = rpc.ConfigServiceStub(local).PlanConfigTransaction
        best = rpc.RibServiceStub(local).ListBestRoutes
        async with asyncio.TaskGroup() as group:
            for _ in range(2):
                group.create_task(preface(s))
            for method, request, status, metadata in (
                (get, pb.GetGlobalRequest(), 'UNAUTHENTICATED', [('authorization', 'Bearer invalid')]),
                (plan, pb.PlanConfigTransactionRequest(candidate_toml='#' * (4 << 20)), 'OUT_OF_RANGE', []),
            ):
                t = monotonic()
                call = method(request, metadata=metadata, timeout=5)
                code = (await call.code()).name
                s.record('token' if method is get else 'size', code, monotonic() - t)
                assert code == status, (code, await call.details())
            while not await s.pause(.2):
                t = monotonic()
                call = best(pb.ListRoutesRequest(page_size=1000), timeout=5)
                await asyncio.sleep(rng.uniform(0, .003))
                call.cancel()
                s.record('cancel-read', (await call.code()).name, monotonic() - t)


if __name__ == '__main__':
    asyncio.run(leave(sys.argv[1]))
