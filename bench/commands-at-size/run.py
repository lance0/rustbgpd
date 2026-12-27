"""Linux loopback benchmark; requires grpcio-tools, GNU time, timeout and script.

Build with `cargo build --release --bin rustbgpd --bin rbgp`. Run this script
with no arguments for six peers, or --role rs|rr --size tenth|large. Add
--changes for destructive commands against the disposable daemon only.
Use --only REGEX to filter reads (writes run together). Keep 4096 descriptors
available and run one fixture at a time, with a memory limit.

Each JSON line after the fixture describes a case. idle is one call without
churn; active is the loop (total ms, calls and last response bytes) or one
write, walk or snapshot. RSS is in KiB. worst is max BGP send-to-receive ms;
slices are RIB maxima in microseconds since the last metrics render, including
any background work. turns gives count and upper seconds bucket by kind.
"""
import argparse
import asyncio as a
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import tempfile
from time import monotonic
from urllib.request import urlopen

from config import cache, config
from peers import HOST, Peers, address
from cases import FS, FS4, PFX, PLEN, requests
from cli import commands, prepare
from writes import changes

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BIN = Path(os.getenv('CARGO_TARGET_DIR', ROOT / 'target')).resolve() / 'release'
PIPE = a.subprocess.PIPE


def emit(**data):
    print(json.dumps(data), flush=True)


def port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def rss(pid, field='VmHWM'):
    return int(Path(f'/proc/{pid}/status').read_text().split(field + ':')[1].split()[0])


def metrics(port):
    with urlopen(f'http://{HOST}:{port}/metrics', timeout=10) as r:
        text = r.read()
    def series(pattern):
        return {k.decode(): float(v) for k, v in re.findall(pattern, text)}
    slices = series(rb'bgp_rib_actor_slice_max_microseconds\{stage="(.*?)"\} (\d+)')
    busy = series(rb'bgp_grpc_requests_in_flight\{method="(.*?)"\} (\d+)')
    busy.update(series(rb'bgp_event_stream_subscribers\{([^}]+)\} (\d+)'))
    turns = series(rb'bgp_rib_actor_turn_duration_seconds_bucket\{kind="([^"]+",le="[^"]+)"\} (\d+)')
    vrps = series(rb'bgp_rpki_vrps\{afi="(.*?)"\} (\d+)')
    return slices, {k: v for k, v in busy.items() if v}, turns, vrps.get('ipv4', 0)


async def cli(cmd, loop=False):
    args = shlex.split(cmd)
    top = 'top' in args
    live = 'watch' in args or top
    start = monotonic()
    n = peak = 0
    while n < 1 or (loop and (n < 2 or monotonic() - start < .08)):
        if 'doctor' in args:
            Path(args[-1]).unlink(missing_ok=True)
        if 'import' in args:
            Path('imported.toml').unlink(missing_ok=True)
        program = [BIN / 'rbgp', *args]
        if top:
            program = ['script', '-qefc', 'stty rows 40 cols 130; exec ' + shlex.join(map(str, program)), '/dev/null']
        limit = '5' if top else '0.4' if live else '660'
        with open('last.json', 'wb') as out:
            proc = await a.create_subprocess_exec('/usr/bin/time', '-q', '-o', 'rss', '-f', '%M',
                'timeout', '-k', '2', limit, *program, stdin=PIPE, stdout=PIPE if top else out, stderr=PIPE)
            if top:
                # Answer the PTY's cursor-position query; quit after a refresh.
                header = await proc.stdout.readuntil(b'\x1b[6n')
                proc.stdin.write(b'\x1b[1;1R')
                await a.sleep(1.25)
            screen, err = await proc.communicate(b'q' if top else b'')
            size = len(header) + len(screen) if top else out.tell()
            if top:
                print(re.sub(rb'\x1b\[[0-9;?]*[a-zA-Z]', b'', screen)[:240], file=sys.stderr)
            if '--output' in args and Path(args[-1]).exists():
                size += Path(args[-1]).stat().st_size
        peak = max(peak, int(Path('rss').read_text()))
        n += 1
        if live or (proc.returncode and n >= 2):
            break
    status = 'ok' if not proc.returncode else f'{proc.returncode}: {err.decode(errors="replace")[:200]}'
    return dict(ms=round(1000 * (monotonic() - start), 3), calls=n, size=size, client=peak, status=status)


async def main(args):
    import grpc
    from rpc import call, connect
    peers, rows = (1000, 100000) if args.role == 'rs' else (200, 1000000)
    div = {'large': 1, 'tenth': 10}.get(args.size)
    peers, rows, vrps = (peers // div, rows // div, 100000 // div) if div else (6, 500, 1000)
    prepare(args.role)
    for name in ('state', 'mrt'):
        Path(name).mkdir(exist_ok=True)
    bgp, http, rtr = port(), port(), port()
    toml = config(args.role, peers, vrps, bgp, http, rtr)
    cfg = Path('config.toml').resolve()
    # Prime session history before the table loads; these neighbors never carry routes.
    warmup = ''.join(f'[[neighbors]]\naddress = "{address(i)}"\nremote_asn = 65003\n'
                     for i in range(2001, 4049)) if div else ''
    cfg.write_text(toml + warmup)
    server = await a.start_server(lambda r, w: cache(r, w, vrps), HOST, rtr)
    daemon = await a.create_subprocess_exec(BIN / 'rustbgpd', cfg, stdout=sys.stderr,
                                           env=dict(os.environ, RUST_LOG='warn', TOKIO_WORKER_THREADS='8'))
    farm = Peers(args.role, bgp, rows)
    channel = connect()
    tasks = {}

    async def join(indices):
        for i in indices:
            tasks[i] = a.create_task(farm.session(i))
            if i % 32 == 0:
                await a.sleep(.02)
        async with a.timeout(90):
            while len(farm.up) != peers:
                for task in tasks.values():
                    if task.done():
                        task.result()
                await a.sleep(.05)

    async def churn(done):
        while not done.is_set():
            await farm.tick()
            await a.sleep(.02)

    async def case(label, cmd=None, rpc=None, action='', count=0, once=False):
        nonlocal previous
        if not label.startswith('write ') and not re.search(args.only, label):
            return
        print(label, file=sys.stderr, flush=True)
        client = None
        if rpc:
            client = await a.create_subprocess_exec(sys.executable, HERE / 'rpc.py', stdin=PIPE, stdout=PIPE)
            client.stdin.write((json.dumps([*rpc, action, count]) + '\n').encode())

        async def invoke(loop):
            if rpc:
                client.stdin.write(b'loop\n' if loop else b'once\n')
                result = json.loads(await client.stdout.readline())
                return dict(result, client=rss(client.pid))
            if cmd:
                return await cli(cmd, loop)
            await a.sleep(1)
            return dict(status='ok')

        farm.waits.clear()
        before = rss(daemon.pid, 'VmRSS')
        if label.startswith('write '):
            _, _, previous, _ = await a.to_thread(metrics, http)
        Path(f'/proc/{daemon.pid}/clear_refs').write_text('5')
        live = 'watch' in label.lower() or action.startswith('snapshot')
        idle = {} if once or live or not (cmd or rpc) else await invoke(False)
        done = a.Event()
        probe = None if label.endswith('ALL ResetNeighbor') else a.create_task(churn(done))
        try:
            if 'drain-' in label:
                sinks = [4] if label.endswith('-one') else range(2, peers + 1)
                targets = {i: farm.received[i] + rows for i in sinks}
            active = await invoke(not once)
            if 'drain-' in label and active['status'] == 'ok':
                start = monotonic()
                async with a.timeout(600):
                    while any(farm.received[i] < end for i, end in targets.items()):
                        await a.sleep(.02)
                active['replay_ms'] = round((monotonic() - start) * 1000, 3)
        finally:
            done.set()
            if client:
                client.stdin.close()
                await client.wait()
        if probe:
            await probe
        peak = rss(daemon.pid)
        slices, busy, turns, _ = await a.to_thread(metrics, http)
        # Cumulative buckets in ascending order: total and first bound covering it.
        bins = {}
        for key, value in turns.items():
            kind, le = key.split('",le="')
            delta = value - previous.get(key, 0)
            if delta > bins.get(kind, [0])[0]:
                bins[kind] = [delta, le]
        previous = turns
        emit(case=label, idle=idle, active=active, daemon=peak, start=before, in_flight=busy,
             waits=len(farm.waits), worst=max(farm.waits, default=None), slices=slices, turns=bins)

    try:
        async with a.timeout(60):
            while not Path('api.sock').exists():
                if daemon.returncode is not None:
                    raise RuntimeError('daemon exited during startup')
                await a.sleep(.05)
            await a.to_thread(grpc.channel_ready_future(channel).result, 15)
        if div:
            extra = ''.join(f'\n[policy.definitions.pad{i}]\ndefault_action="permit"\n' for i in range(2048))
            for text in (toml, toml + extra, toml):
                cfg.write_text(text)
                reload = await cli('reload')
                if reload['status'] != 'ok':
                    raise RuntimeError(reload, Path('last.json').read_text()[:1500])
        await join(range(1, peers + 1))
        farm.ready.set()
        async with a.timeout(900):
            while min(farm.received[i] for i in range(2, peers + 1)) < rows:
                for task in tasks.values():
                    if task.done():
                        task.result()
                await a.sleep(.5)
        await farm.tick()
        health = call(channel, 'GetHealth', {})
        counts = {k: len(call(channel, 'List' + k + 'Events', {}).events) for k in ('Route', 'Policy', 'Session')}
        page = call(channel, 'ListEvpnEvents', {})
        counts['Evpn'] = len(page.events)
        while page.next_page_token:
            page = call(channel, 'ListEvpnEvents', dict(page_token=page.next_page_token))
            counts['Evpn'] += len(page.events)
        _, _, previous, actual = await a.to_thread(metrics, http)
        emit(role=args.role, scale=args.size, load=os.getloadavg(), peers=health.active_peers,
             rows=rows, received=farm.received[2], routes=health.total_routes, history=counts, vrps=actual)
        if (health.active_peers != peers or actual != vrps or health.total_routes != rows + 2 * (rows//10) + 1
                or (div and min(counts.values()) < 4096)):
            raise RuntimeError('incomplete fixture')
        await case('idle')
        matrix = list(requests(toml))
        inventory = json.loads((ROOT / 'docs/reference/grpc-method-inventory.json').read_text())
        missing = {m['method'] for m in inventory['methods'] if m['tier'].endswith('read')} - {m[0] for m in matrix}
        if missing:
            raise RuntimeError(f'unmeasured reads: {missing}')
        for name, variant, body in matrix:
            await case('rpc ' + name + ' ' + variant, rpc=(name, body))
        await case('rpc GetMetrics 64MiB', rpc=('GetMetrics', {}), action='wide')
        for name, body, count in [('ListNeighbors', {}, peers),
                ('ListBestRoutes', dict(live_paging=True), rows+1),
                ('ListReceivedRoutes', dict(live_paging=True), rows+1),
                ('ListReceivedRoutes', dict(neighbor_address=address(1)), rows),
                ('ListAdvertisedRoutes', dict(neighbor_address=address(2), live_paging=True), rows+1),
                ('ListBestEvpnRoutes', {}, rows//10), ('ListVpnRibRoutes', dict(view=1), rows//10)]:
            label = 'walk ' + name + (' one' if 'neighbor_address' in body else '')
            page_size = 73 if name == 'ListNeighbors' else 1000
            await case(label, rpc=(name, dict(body, page_size=page_size)), action='walk', count=count, once=True)
        for n, suffix in [(1, ''), (64, ''), (64, ' reopen')]:
            await case(f'snapshot {n}{suffix}', rpc=('Subscribe', {}), action=f'snapshot:{n}', count=peers, once=True)
        await case('deadline ListBestRoutes', rpc=('ListBestRoutes', dict(community_filter=[1])), action='deadline', once=True)
        await case('deadline ListAdvertisedRoutes', rpc=('ListAdvertisedRoutes',
                   dict(community_filter=[1], neighbor_address=address(2))), action='deadline', once=True)
        # Local keys for injection read-back, kept out of the exact walk oracle.
        lease = dict(owner='bench', lease_seconds=3600)
        path = dict(prefix=PFX, prefix_length=PLEN)
        rule = dict(afi_safi=FS4, components=FS)
        call(channel, 'AddLeasedPath', dict(path=dict(**path, next_hop='192.0.2.2'), lease=lease))
        call(channel, 'AddLeasedFlowSpec', dict(rule=dict(**rule, actions=[dict(traffic_rate=dict(rate=0))]), lease=lease))
        for name, variant, body in matrix:
            if 'ExportDispositions' in name or 'Lease' in name:
                await case('rpc ' + name + ' ' + variant + ' populated', rpc=(name, body))
        call(channel, 'DeleteFlowSpec', dict(**rule, owner='bench'))
        call(channel, 'DeletePath', dict(**path, owner='bench'))
        for cmd in commands():
            for mode in ('', '-j '):
                await case('cli ' + mode + cmd, cmd=mode + cmd)
        if args.changes:
            for label, cmd in changes():
                if cmd.startswith('ALL '):
                    await case('write ' + cmd, rpc=(cmd.split()[1], {}), action='all', count=peers, once=True)
                else:
                    await case('write ' + label, cmd='-j ' + cmd, once=True)
                    if label in ('disable-one', 'hard-clear-one'):
                        await a.wait_for(a.gather(tasks[4], return_exceptions=True), 30)
                    if label in ('enable-one', 'hard-clear-one'):
                        await join([4])
                        async with a.timeout(120):
                            while farm.received[4] < rows:
                                await a.sleep(.05)
                    if label.startswith('dataset-'):
                        req = dict(neighbor_address=address(4), prefix_filter='10.0.0.1', prefix_filter_length=32)
                        if call(channel, 'ListAdvertisedRoutes', req).total_count != (label != 'dataset-update'):
                            raise RuntimeError('dataset export did not change as expected')
    finally:
        for task in tasks.values():
            task.cancel()
        await a.gather(*tasks.values(), return_exceptions=True)
        channel.close()
        server.close()
        if daemon.returncode is None:
            daemon.kill()
            await daemon.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=['rs', 'rr'], default='rs')
    parser.add_argument('--size', choices=['smoke', 'tenth', 'large'], default='smoke')
    parser.add_argument('--only', default='')
    parser.add_argument('--changes', action='store_true')
    args = parser.parse_args()
    re.compile(args.only)
    if any(line.split()[1].endswith(':00B3') and line.split()[3] == '0A'
           for family in ('tcp', 'tcp6') for line in Path('/proc/net', family).read_text().splitlines()[1:]):
        raise SystemExit('run in an isolated network namespace: port 179 already listening')
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        os.chdir(directory)
        os.environ.update(RUSTBGPD_ADDR=f'unix://{directory}/api.sock', PYTHONPATH=directory,
                          TOKIO_WORKER_THREADS='4', NO_PROXY=HOST)
        sys.path.insert(0, directory)
        gnmi = 'github.com/openconfig/gnmi/proto/'
        subprocess.run([sys.executable, '-m', 'grpc_tools.protoc', '-I' + str(ROOT / 'proto'),
                        '--python_out=.', 'rustbgpd.proto', gnmi + 'gnmi/gnmi.proto',
                        gnmi + 'gnmi_ext/gnmi_ext.proto'], check=True)
        a.run(main(args))
