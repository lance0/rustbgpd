"""Runs inside the router container. The supervisor survives each service restart."""
import asyncio
import json
import random
import signal
import subprocess
import sys
from pathlib import Path
from time import monotonic

from oracle import LOCAL, NAMES, SOURCE, VENDORS, View
from peers import Feed, address, asn, observe, wire
from saved import Saved

STATE = Path('/state')
CONFIG = STATE / 'router.toml'
LOG = Path('/results/daemon.log')
KINDS = ['planned', 'timeout', 'double', 'returning', 'reload', 'changed', 'invalid', 'rollback']


def config(role, base, filtered):
    text = '''config_epoch = 2
[global]
asn = 65000
router_id = "192.0.2.2"
listen_port = 1179
runtime_state_dir = "/state"
fast_external_failover = false
'''
    if role == 'rr':
        text += 'cluster_id = "192.0.2.2"\n'
    text += '''[global.telemetry]
log_format = "text"
[global.telemetry.grpc_uds]
path = "/state/grpc.sock"
[policy.definitions.allow]
default_action = "permit"
[policy.definitions.none]
default_action = "deny"
'''
    for name in ('full', 'slice'):
        text += f'[policy.definitions.{name}]\ndefault_action = "permit"\n'
        if filtered:
            text += f'''[[policy.definitions.{name}.statements]]
prefix = "20.0.0.0/32"
action = "deny"
'''
        if name == 'slice':
            text += '''[[policy.definitions.slice.statements]]
prefix = "20.0.0.0/25"
le = 32
action = "permit"
[[policy.definitions.slice.statements]]
prefix = "20.0.0.0/8"
le = 32
action = "deny"
'''
    for key in NAMES:
        policy = 'none' if key == SOURCE else 'slice' if key in VENDORS else 'full'
        text += f'''[[neighbors]]
address = "{address(key, base)}"
remote_asn = {asn(key, role)}
description = "sink{key}"
hold_time = 90
families = ["ipv4_unicast"]
import_policy_chain = ["allow"]
export_policy_chain = ["{policy}"]
graceful_restart = {str(key != 6).lower()}
gr_restart_time = 30
llgr_stale_time = {60 if key == 5 or key in VENDORS else 0}
gr_eor_grace_time = {1 if key == 5 else 0}
'''
        text += ('route_reflector_client = true\n' if role == 'rr' else
                 'route_server_client = true\nrole = "route_server"\n')
    return text


def cli(*args):
    return subprocess.check_output(['rbgp', '--addr', 'unix:///state/grpc.sock', '-j', *args],
                                   stderr=subprocess.PIPE, text=True, timeout=15)


def host(request):
    print(json.dumps(request), flush=True)
    if input() != 'ok':
        raise RuntimeError('host rejected observation')


class Service:
    def __init__(self, role, base, seed):
        self.role, self.base = role, base
        self.feed = Feed(role, base, seed)
        self.views = {}
        self.epoch = -1
        self.filtered = False
        self.saved = Saved(cli, STATE, CONFIG)
        self.tap = asyncio.create_task(observe(self.views))

    def spawn(self):
        with LOG.open('ab') as out:
            return subprocess.Popen(['rustbgpd', CONFIG], stdout=out, stderr=subprocess.STDOUT)

    async def until(self, check, seconds=45):
        deadline = monotonic() + seconds
        while not check():
            if self.tap.done():
                self.tap.result()
            for task in self.tasks:
                if task.done():
                    task.result()
                    raise RuntimeError(f'local session closed: {task.get_name()}')
            if self.daemon.poll() is not None:
                raise RuntimeError(f'daemon exited: {self.daemon.returncode}')
            if monotonic() > deadline:
                raise TimeoutError({k: (len(v.routes), list(v.events), v.med) for k, v in self.views.items()})
            await asyncio.sleep(.005)

    async def start(self, row, interrupt=False):
        self.epoch += 1
        row.update(epoch=self.epoch, filtered=self.filtered, marker=(STATE / 'gr-restart.toml').exists())
        self.views.update({key: View(key, self.epoch, self.filtered) for key in NAMES})
        row['start'] = monotonic()
        self.daemon = self.spawn()
        self.tasks = [asyncio.create_task(self.feed.connect(self.views[k], self.epoch), name=NAMES[k])
                      for k in LOCAL]
        if interrupt:
            await self.until(lambda: all('session' in self.views[k].events for k in LOCAL))
            # Leave the source disconnected. The next stop interrupts this hold.
            row['interrupted'] = {k: view.events for k, view in self.views.items()}
            return
        self.tasks.append(asyncio.create_task(self.feed.connect(self.views[SOURCE], self.epoch), name='source'))

        def complete():
            for view in self.views.values():
                if not {'session', 'right'} <= view.events.keys():
                    return False
                remote = wire.parse_open(bytes.fromhex(view.events['remote']), details=True)[-1]
                if remote['restart'] is not None and 'eor' not in view.events:
                    return False
            return True

        # Keep the 45-second miss visible, then measure the recovery too.
        # Passive neighbors can stay Idle after Administrative Shutdown.
        if row['kind'] == 'ordinary':
            try:
                await self.until(complete)
            except TimeoutError:
                row['late'] = [NAMES[k] for k, v in self.views.items() if 'right' not in v.events]
                await self.until(complete, 90)
        else:
            await self.until(complete)
        # Require a fresh update, not just the MED sent with the initial dump.
        barrier = self.feed.tick() + 1
        await self.until(lambda: all((self.views[k].med or 0) >= barrier for k in (*LOCAL, *VENDORS)))
        row['tick'] = barrier
        row['peers'] = {k: v.result() for k, v in self.views.items()}
        for key, peer in row['peers'].items():
            if peer['missing'] or peer['extra']:
                raise AssertionError((key, peer['missing'][:5], peer['extra'][:5]))
        await asyncio.to_thread(host, dict(check=row))

    async def stop(self, kind, row):
        if kind in ('planned', 'returning', 'changed', 'invalid', 'double', 'second', 'reload'):
            row['prepare'] = json.loads(await asyncio.to_thread(cli, 'prepare-restart'))
        if kind == 'reload':
            self.filtered = not self.filtered
            CONFIG.write_text(config(self.role, self.base, self.filtered))
            with LOG.open('rb') as log:
                log.seek(0, 2)
                self.daemon.send_signal(signal.SIGHUP)
                await self.until(lambda: b'SIGHUP received, reloading configuration' in log.read(), 5)
        if kind == 'timeout':
            # Force an unresponsive service, so expiry cannot race a clean exit.
            self.daemon.send_signal(signal.SIGSTOP)
        row['stop'] = monotonic()
        if kind in ('crash', 'rollback'):
            self.daemon.kill()
        else:
            self.daemon.terminate()
        try:
            rc = await asyncio.to_thread(self.daemon.wait, timeout=.1 if kind == 'timeout' else 30)
        except subprocess.TimeoutExpired:
            if kind != 'timeout':
                raise
            self.daemon.kill()
            rc = await asyncio.to_thread(self.daemon.wait, timeout=5)
        if rc != (-9 if kind in ('crash', 'timeout', 'rollback') else 0):
            raise RuntimeError((kind, rc))
        row['exit'] = rc
        await asyncio.wait_for(asyncio.gather(*self.tasks), 5)
        row['close'] = {k: {f: v.events[f] for f in ('cease', 'notification', 'closed') if f in v.events}
                        for k, v in self.views.items()}
        for key, view in self.views.items():
            if view.withdrawn:
                row['close'][key]['withdrawn'] = view.result()['withdrawn']
        if kind == 'changed':
            self.filtered = not self.filtered
            CONFIG.write_text(config(self.role, self.base, self.filtered))
        if kind == 'invalid':
            good = CONFIG.read_bytes()
            CONFIG.write_bytes(good + b'\ninvalid = [\n')
            row['invalid_exit'] = await asyncio.to_thread(self.spawn().wait, timeout=10)
            if row['invalid_exit'] <= 0:
                raise AssertionError('bad configuration did not fail startup cleanly')
            CONFIG.write_bytes(good)

    async def run(self, turn, seed):
        CONFIG.write_text(config(self.role, self.base, False))
        await asyncio.sleep(0)  # arm capture before the first OPEN
        await self.start(dict(kind='initial', stop=monotonic()))
        # Get a cold crash before any marker exists. Only one unprepared
        # Cease per fleet: repeated Ceases can put a passive neighbor in Idle
        # longer than the restart window.
        order = KINDS.copy()
        random.Random(seed).shuffle(order)
        for kind in ['crash', *order, 'ordinary']:
            row = dict(kind=kind, turn=turn, seed=seed, role=self.role)
            row['before'] = await asyncio.to_thread(self.saved.before, kind == 'rollback')
            await asyncio.to_thread(host, dict(begin=kind))
            await self.stop(kind, row)
            if kind == 'returning':
                first = row
                await self.start(first, interrupt=True)
                row = dict(kind=kind, turn=turn, seed=seed, role=self.role, first=first)
                await self.stop('crash', row)
            await self.start(row)
            row['after'] = await asyncio.to_thread(self.saved.after, kind == 'rollback')
            await asyncio.to_thread(host, dict(done=row))
            if kind == 'double':
                second = dict(kind='second', turn=turn, seed=seed, role=self.role)
                await asyncio.to_thread(host, dict(begin='second'))
                await self.stop('second', second)
                await self.start(second)
                second['after'] = await asyncio.to_thread(self.saved.after, False)
                await asyncio.to_thread(host, dict(done=second))
        await self.stop('ordinary', {})
        self.tap.cancel()


async def main(role, base, turn, seed):
    STATE.mkdir(mode=0o700)
    service = Service(role, base, int(seed))
    try:
        await service.run(int(turn), int(seed))
    except subprocess.CalledProcessError as error:
        print(error.stdout, error.stderr, file=sys.stderr)
        raise


if __name__ == '__main__':
    asyncio.run(main(*sys.argv[1:]))
