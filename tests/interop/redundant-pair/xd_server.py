"""Render whole trees; wait for published outcomes, not just command exits."""

import json
import subprocess
import time
from collections import Counter

from cases import server
from inputs import context
from neighbors import wait_for
from xd_inputs import exchange, prefix
import xd_bird

CLI = 'rbgp -s unix:///var/lib/rustbgpd/grpc.sock -j '


class Server:
    def __init__(self, node, slot, args):
        self.n, self.slot, self.bird = node, slot, args.bird
        self.size, self.out = args.size, args.out
        self.base = exchange(self.size)
        self.generation = 0
        self.serial = None
        self.planned = Counter()

    def account(self, events):
        if self.slot == 3 and 'upgrade' in events:
            self.planned.clear()  # doctor's counters live for one process
            return
        for event, peer in (('gr', 14), ('cold', 15), ('leave', 18), ('limit', 19), ('expire', 28)):
            if event in events and (event != 'expire' or self.slot == 2):
                for v in ((4,) if peer in (19, 28) else (4, 6)):
                    self.planned[server(v, peer)] += 1

    def cli(self, command):
        return json.loads(self.n.exec(CLI + command))

    def render(self, case):
        data = context(case, None)
        data['list_ip_vers'] = [4, 6]
        cfg = data['cfg']
        cfg['router_id'] = self.n.local
        cfg['graceful_shutdown']['enabled'] = True
        cfg['blackhole_filtering']['policy_ipv6'] = 'propagate-unchanged'
        for m, client in zip(case.members, data['clients'], strict=True):
            if ':' in m.ip:
                limits = client['cfg']['filtering']['max_prefix']
                limits.update(limit_ipv4=0, limit_ipv6=m.limit)
        name = f'input{self.slot}.json'
        (self.out / name).write_text(json.dumps(data))
        self.generation += 1
        dest = f'/lab/g{self.generation}'
        self.n.exec(f'rs-config-render --context /work/{name} --out-dir {dest} '
                    f'--rtr-cache 127.0.0.1:{self.port}; rustbgpd --check --strict {dest}/config.toml; '
                    f'ln -s {dest} /lab/next; mv -Tf /lab/next /lab/live')

    def ready(self):
        if self.bird:
            status = self.n.exec(xd_bird.CTL + 'show protocols all cache_lab')
            assert 'Serial number:' in status, status
            return ('Established' in status and
                    status.split('Serial number:')[1].split()[0] == str(self.serial))
        cache = self.cli('rpki caches')['caches'][0]
        return cache['connected'] and cache['accepted']['serial'] == self.serial

    def launch(self, binary):
        self.n.launch(f'exec {binary} /lab/live/config.toml')
        wait_for(self.ready, label=self.n.name + ' RTR')

    def start(self):
        self.port, self.serial = self.cache(sorted(self.base.roas))
        if self.bird:
            self.n.port = self.port
            xd_bird.start(self.n, self.base, self.slot)
            wait_for(self.ready, label='BIRD RTR')
        else:
            self.n.exec('chmod 700 /lab; mkdir -m700 -p /var/lib/rustbgpd')
            self.render(self.base)
            self.launch('rustbgpd')

    def reload(self, change):
        c = exchange(self.size, change) if change else self.base
        if self.bird:
            xd_bird.reload(self.n, c, self.slot)
        else:
            self.render(c)
            self.n.exec(CLI + 'reload --timeout 15')

    def roa(self, active):
        c = exchange(self.size, 'roa') if active else self.base
        _, self.serial = self.cache(sorted(c.roas))
        wait_for(self.ready, label='ROA serial')

    def offline(self, active):
        self.cache(active)
        wait_for(lambda: not self.ready() if active else self.ready(), label='RTR connection')

    def upgrade(self):
        for binary in ('previous', 'rustbgpd'):
            self.n.stop()
            if self.bird:
                xd_bird.start(self.n, self.base, self.slot)
                wait_for(lambda: len(xd_bird.snapshot(self.n)) == self.count, seconds=60,
                         label='BIRD reconnect')
            else:
                self.launch(binary)
                wait_for(self.established, seconds=60, interval=.2, label=binary + ' reconnect')

    def expire(self, active):
        ip = server(4, 28)
        if self.bird:
            action = 'disable' if active else 'enable'
            self.n.exec(f'birdc -s /lab/bird.ctl {action} m4_28')
        elif active:
            self.handle = f'xd-{time.time_ns()}'
            self.n.exec(f'''cd /lab/live; umask 077
sed '/^address = "{ip}"$/a admin_down = true' config.toml >change.toml''')
            plan = self.cli('config plan /lab/live/change.toml || test $? = 2')
            receipt = self.cli('config apply /lab/live/change.toml --confirm-timeout 2 '
                               f'--confirm-id {self.handle} --plan-token {plan["plan_token"]} '
                               f'--expected-runtime-snapshot-token {plan["runtime_snapshot_token"]}')
            assert receipt['confirmation']['status'] == 'pending', receipt
        else:
            def reverted():
                status = self.cli('config status')['confirmation']
                return status['confirm_id'] == self.handle and status['status'] == 'auto_reverted'
            wait_for(reverted, label='matching automatic revert')

    def clear(self):
        if self.bird:
            self.n.exec('birdc -s /lab/bird.ctl enable m4_19')
        else:
            self.n.exec(CLI + f'neighbor {server(4, 19)} enable')

    @property
    def count(self):
        return 2 * (3 + 2 * self.size + 25 * 2)

    def established(self):
        peers = self.cli('neighbor')
        return len(peers) == 60 and all(p['state'] == 'Established' for p in peers)

    def rejected(self):
        reasons = {}
        for v in (4, 6):
            rows = self.cli(f'rib received {server(v, 27)} --rejected')
            assert rows['evictions_since_reset'] == 0, rows
            for r in rows['rejected_routes']:
                detail = r['reason_detail']
                assert r['reason'] == 'policy_reject', r
                if r['prefix'] == prefix(v, 27, 2):
                    assert detail.startswith('client-') and detail.endswith(':rest'), r
                else:
                    assert r['prefix'] == prefix(v, 27, 3) and r['rpki_validation'] == 'invalid', r
                    assert detail.endswith(':reject-ordinary-rpki-invalid'), r
                reasons[r['prefix']] = detail
        assert len(reasons) == 4, reasons
        return reasons

    def snapshot(self):
        if self.bird:
            assert self.ready(), 'BIRD cache not restored'
            return xd_bird.snapshot(self.n)
        assert self.established() and self.ready(), 'inventory or validation not restored'
        # Five deliberate disconnects in one daemon lifetime can make doctor
        # exit 2. Preserve the full report and reconcile each loss by address.
        checks = self.cli('doctor || test $? = 2')['checks']
        reasons = self.rejected()
        with (self.out / f'checks{self.slot}.jsonl').open('a') as f:
            print(json.dumps(dict(checks=checks, reasons=reasons)), file=f)
        for check in checks:
            if check['status'] == 'ok':
                continue
            if check['name'].endswith('.flaps'):
                ip = check['name'].removeprefix('peer.').removesuffix('.flaps')
                assert check['detail'].startswith(f'peer {ip} flapped {self.planned[ip]} times '), check
                continue
            if check['status'] == 'warn':
                # No ASPA data. Authorized blackholes deliberately precede
                # the ordinary Invalid deny, tested above in both families.
                if check['name'] in ('aspa.invalid_route_policy', 'rpki.invalid_route_policy'):
                    continue
                if (check['name'] == 'config.transaction' and 'xd-' in check['detail']
                        and 'automatically rolled back after its deadline' in check['detail']):
                    continue
            raise AssertionError(check)
        name = f'rib{self.slot}.json'
        try:
            self.n.exec(CLI + f'rib >/work/{name}')
        except subprocess.CalledProcessError as error:
            if 'aborted: the route table changed during the walk' not in error.output:
                raise
            raise AssertionError('invalidated walk; discard all pages') from error
        rows = json.loads((self.out / name).read_bytes())
        for row in rows:
            row.pop('received_at_epoch_seconds', None)
        return sorted(json.dumps(row, separators=(',', ':')) for row in rows)
