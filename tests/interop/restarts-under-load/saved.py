"""Compare runtime-only state with durable configuration and confirmed rollback."""
import json
import subprocess

PEER = '127.82.0.6'
PREFIX = '198.51.100.99/32'


class Saved:
    def __init__(self, cli, directory, config):
        self.cli = cli
        self.candidate = directory / 'candidate.toml'
        self.config = config
        self.serial = 0

    def snapshot(self, active):
        peer = json.loads(self.cli('neighbor', PEER))
        routes = json.loads(self.cli('rib', '--prefix', PREFIX))
        events = self.cli('events', '--prefix', PREFIX)
        sessions = self.cli('events', 'sessions', '--neighbor', PEER)
        established = sum(json.loads(line)['event_type'] == 'session_established'
                          for line in sessions.splitlines())
        history = json.loads(self.cli('config', 'history'))['entries']
        state = dict(drain=peer['graceful_shutdown_advertise_intent'],
                     api=any(r['prefix'] == PREFIX for r in routes), event=PREFIX in events,
                     established=established, history=[r['sha256'] for r in history])
        # grace.py checks route history separately without competing events.
        if (state['drain'] != active or state['api'] != active or established != 1
                or not state['history'] or (not active and state['event'])):
            raise AssertionError((active, state, events[:250]))
        return state

    def before(self, rollback=False):
        self.cli('gshut', '--neighbor', PEER)
        cursor = json.loads(self.cli('events', '--limit', '1'))['event_id']
        self.cli('rib', 'add', PREFIX, '--next-hop', '192.0.2.33', '--as-path', '64496')
        if rollback:
            self.serial += 1
            self.candidate.write_text(self.config.read_text().replace('"sink6"', '"pending6"'))
            try:
                self.cli('config', 'plan', self.candidate)
            except subprocess.CalledProcessError as error:
                if error.returncode != 2:
                    raise
                plan = json.loads(error.output)
            else:
                raise AssertionError('candidate did not produce a change')
            receipt = json.loads(self.cli('config', 'apply', self.candidate,
                                          '--expected-runtime-snapshot-token', plan['runtime_snapshot_token'],
                                          '--plan-token', plan['plan_token'], '--confirm-id', f'restart-{self.serial}',
                                          '--confirm-timeout', '120'))
            if receipt['confirmation']['status'] != 'pending' or 'pending6' not in self.config.read_text():
                raise AssertionError(receipt)
            # The accepted snapshot is normalized TOML, not the operator's input.
            self.prior = (self.config.parent / 'commit-confirm-v3-prior.toml').read_bytes()
            self.pending = self.config.read_bytes()
            self.backups = set(self.config.parent.glob('*.unconfirmed-*'))
        self.state = self.snapshot(True)
        if not self.state['event']:
            # Eviction is possible only after the add and 4096 later events.
            latest = json.loads(self.cli('events', '--limit', '1'))['event_id']
            self.state['events_since_cursor'] = latest - cursor
            if latest - cursor <= 4096:
                raise AssertionError(('missing add inside route history capacity', self.state))
        return self.state

    def after(self, rollback=False):
        state = self.snapshot(False)
        if self.state['history'][0] not in state['history']:
            raise AssertionError(('lost config history', self.state, state))
        if rollback:
            backup, = set(self.config.parent.glob('*.unconfirmed-*')) - self.backups
            if backup.read_bytes() != self.pending or self.config.read_bytes() != self.prior:
                raise AssertionError('boot did not restore prior config and retain pending candidate')
            if json.loads(self.cli('neighbor', PEER))['description'] != 'sink6':
                raise AssertionError('live configuration did not revert')
            state['rollback'] = True
        return state
