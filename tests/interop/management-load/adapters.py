"""Management clients outside the native gRPC API."""

import asyncio
import json
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.request import urlopen

from github.com.openconfig.gnmi.proto.gnmi import gnmi_pb2 as gnmi, gnmi_pb2_grpc
from readers import _leaf_value, _neighbor, _session_path, _STATES


async def subscription(s, mode):
    name = gnmi.SubscriptionMode.Name(mode)
    sub = gnmi.Subscription(path=_session_path(), mode=mode,
                            sample_interval=10**9 if name == 'SAMPLE' else 0)
    req = gnmi.SubscribeRequest(subscribe=gnmi.SubscriptionList(subscription=[sub]))
    async with s.channel() as ch:
        start = monotonic()
        call = gnmi_pb2_grpc.gNMIStub(ch).Subscribe(iter([req]), timeout=s.seconds + 20)
        states = {}
        async for reply in call:
            if reply.sync_response:
                assert set(states) == {f'127.0.0.{i}' for i in range(11, 53)}
                s.record(name, 'OK', monotonic() - start)
            else:
                assert reply.HasField('update'), reply
                for u in reply.update.update:
                    value = _leaf_value(u.val)
                    assert value in _STATES, u
                    states[_neighbor(u.path)] = value
                for path in reply.update.delete:
                    states.pop(_neighbor(path), None)
                s.record(name + '-updates', 'OK', monotonic() - start)
            start = monotonic()
        raise AssertionError(f'{name} ended before shutdown')


async def mcp(s):
    p = await asyncio.create_subprocess_exec(s.bin / 'rustbgpd-mcp', '--grpc-addr', s.addr,
                                             stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
    assert p.stdin and p.stdout

    async def exchange(i, method, **params):
        async with asyncio.timeout(35):
            request = dict(jsonrpc='2.0', id=i, method=method, params=params)
            p.stdin.write(json.dumps(request).encode() + b'\n')
            await p.stdin.drain()
            msg = json.loads(await p.stdout.readline())
            assert msg['id'] == i and 'result' in msg, msg
            return msg['result']

    try:
        await exchange(1, 'initialize', protocolVersion='2025-06-18', capabilities={},
                       clientInfo=dict(name='load', version='1'))
        p.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        i = 1
        while not s.stop.is_set():
            i += 1
            t = monotonic()
            reply = await exchange(i, 'tools/call', name='rbgp_list_peers', arguments={})
            data = reply['structuredContent']
            assert json.loads(reply['content'][0]['text']) == data and len(data['peers']) == 42
            s.record('mcp', 'OK', monotonic() - t)
            await s.pause(.5)
    finally:
        p.stdin.close()
        if p.returncode is None:
            p.terminate()
        await asyncio.wait_for(p.wait(), 5)


def fetch(port, path, slow=False):
    with urlopen(f'http://127.0.0.1:{port}{path}', timeout=5) as r:
        if not slow:
            return r.read()
        body = bytearray()
        while chunk := r.read(16384):
            body.extend(chunk)
            sleep(.01)
        return body


async def looking_glass(s):
    p = await asyncio.create_subprocess_exec(s.bin / 'birdwatcher-adapter', '--grpc-addr', s.addr,
                                             '--listen', '127.0.0.1:8080', stdout=asyncio.subprocess.DEVNULL)
    try:
        async with asyncio.timeout(10):
            while True:
                assert p.returncode is None
                try:
                    _, writer = await asyncio.open_connection('127.0.0.1', 8080)
                    writer.close()
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(.05)
        while not s.stop.is_set():
            for path in ('/protocols/bgp', '/routes/filtered/127.0.0.11', '/route/10.0.0.0%2F32/table/master'):
                start = monotonic()
                try:
                    data = json.loads(await asyncio.to_thread(fetch, 8080, path))
                    if 'protocols' in data:
                        assert len(data['protocols']) == 42
                    else:
                        assert len(data['routes']) == 1, data
                    code = 'OK'
                except HTTPError as exc:
                    assert exc.code in (409, 502, 503, 504), (path, exc.code, exc.read()[:300])
                    code = str(exc.code)
                s.record('lg' + path, code, monotonic() - start)
            await s.pause(.5)
    finally:
        if p.returncode is None:
            p.terminate()
        await asyncio.wait_for(p.wait(), 5)


async def periodic(s, idx, doctor):
    period = 10 if doctor else 1
    next_at = monotonic() + idx * period / 3
    while not await s.pause(max(.001, next_at - monotonic())):
        start = monotonic()
        next_at += period
        if doctor:
            out = s.root / f'doctor-{idx}.tar.gz'
            p = await asyncio.create_subprocess_exec(s.bin / 'rbgp', '-s', s.addr, '-j', 'doctor',
                                                     '--output', out, stdout=asyncio.subprocess.PIPE)
            try:
                raw, _ = await asyncio.wait_for(p.communicate(), 40)
                assert p.returncode in (0, 2) and json.loads(raw)['checks'] and out.stat().st_size
                s.record('doctor', 'OK' if p.returncode == 0 else 'RED', monotonic() - start)
            finally:
                if p.returncode is None:
                    p.kill()
                    await p.wait()
                out.unlink(missing_ok=True)
        else:
            body = await asyncio.to_thread(fetch, 9179, '/metrics', idx == 2)
            assert b'# HELP ' in body and b'bgp_' in body
            s.record('slow' if idx == 2 else 'metrics', 'OK', monotonic() - start)


async def run(s):
    async with asyncio.TaskGroup() as group:
        group.create_task(mcp(s))
        group.create_task(looking_glass(s))
        streams = [group.create_task(subscription(s, mode)) for mode in (gnmi.SAMPLE, gnmi.ON_CHANGE)]
        await s.stop.wait()
        for task in streams:
            task.cancel()
    assert s.samples['SAMPLE:OK'] and s.samples['ON_CHANGE:OK']


async def monitoring(s):
    async with asyncio.TaskGroup() as group:
        for idx in range(3):
            group.create_task(periodic(s, idx, True))
            group.create_task(periodic(s, idx, False))
