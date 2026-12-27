"""Read OpenConfig state and maintain two independent gnmic subscriptions."""
import json
import os
import re
import subprocess as sp

OC = 'network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp'
GLOBAL = OC + '/global/state'
NEIGHBORS = OC + '/neighbors/neighbor[neighbor-address=*]/state'
PEER = re.compile(r'neighbor\[neighbor-address=([^\]]+)\]')


def updates(message):
    for update in message.get('updates', []):
        value, = update['values'].values()
        yield update['Path'], value


class Stream:
    def __init__(self, command):
        self.proc = sp.Popen(command, stdout=sp.PIPE)
        assert self.proc.stdout is not None
        self.pipe = self.proc.stdout
        self.sample = 'sample' in command
        os.set_blocking(self.proc.stdout.fileno(), False)
        self.pending, self.states, self.sync = '', {}, False

    def check(self, expected):
        assert self.proc.poll() is None, self.proc.returncode
        self.pending += (self.pipe.read() or b'').decode()
        while self.pending.strip():
            self.pending = self.pending.lstrip()
            try:
                msg, end = json.JSONDecoder().raw_decode(self.pending)
            except json.JSONDecodeError:
                break  # The next read completes this notification.
            self.pending = self.pending[end:]
            self.sync |= msg.get('sync-response', False)
            # Both unsuppressed paths are co-due. SAMPLE deletes are optional;
            # ON_CHANGE, by contrast, must clear removed peers explicitly.
            if self.sample and 'updates' in msg:
                self.states.clear()
            self.states.update(updates(msg))
            for path in msg.get('deletes', []):
                self.states.pop(path, None)
        assert self.sync and self.states == expected, (self.sync, self.states, expected)

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)
        self.pipe.close()


class Reader:
    def __init__(self, lab):
        self.lab, self.streams = lab, {}
        self.base = ['gnmic', '--address', f'unix://{lab.root}/grpc.sock', '--insecure',
                     '--format', 'json', '--no-prefix']

    def config(self):
        return ''

    def subscribe(self, mode):
        if mode in self.streams:
            self.streams[mode].close()
        args = ['--sample-interval', '1s', '--path', GLOBAL + '/router-id'] if mode == 'sample' else []
        self.streams[mode] = Stream(self.base + ['subscribe', '--encoding', 'json_ietf', '--mode', 'stream',
                                                 '--stream-mode', mode, '--path', NEIGHBORS + '/session-state', *args])

    def start(self):
        caps = json.loads(sp.check_output(self.base + ['capabilities'], timeout=10))
        assert 'openconfig-bgp' in {m['name'] for m in caps['supported-models']}, caps
        for mode in ('on-change', 'sample'):
            self.subscribe(mode)

    def get(self, state):
        args = ['get', '--encoding', 'json_ietf', '--type', 'STATE', '--path', GLOBAL, '--path', NEIGHBORS]
        data = json.loads(sp.check_output(self.base + args, timeout=10))
        leaves = dict(pair for msg in data for pair in updates(msg))
        assert leaves[GLOBAL + '/as'] == 65000 and leaves[GLOBAL + '/router-id'] == '10.254.0.1'
        cli = {row['address']: row for row in self.lab.cli('neighbor')}
        assert {m[1] for path in leaves if (m := PEER.search(path))} == set(cli)
        states = {}
        for name in state.configured:
            ip = self.lab.peers[name]
            prefix = NEIGHBORS.replace('*', ip) + '/'
            row = {k[len(prefix):]: v for k, v in leaves.items() if k.startswith(prefix)}
            assert row['neighbor-address'] == ip and row['local-as'] == 65000
            assert row['peer-as'] == cli[ip]['remote_asn'] == self.lab.asn(name)
            assert row['enabled'] == (cli[ip]['admin_state'] == 'enabled'), (row, cli[ip])
            session = row['session-state']
            assert session == cli[ip]['state'].upper() and (session == 'ESTABLISHED') == (name in state.up), row
            assert int(row['established-transitions']) >= int(name in state.up), row
            for direction in ('sent', 'received'):
                for kind in ('UPDATE', 'NOTIFICATION'):
                    assert int(row[f'messages/{direction}/{kind}']) >= 0
            states[prefix + 'session-state'] = session
        return states

    def check(self, state):
        if state.event == 'change':
            self.subscribe('on-change')
        states = self.lab.until(lambda: self.get(state))
        self.lab.until(lambda: self.streams['on-change'].check(states))
        self.lab.until(lambda: self.streams['sample'].check(states | {GLOBAL + '/router-id': '10.254.0.1'}))

    def reverse(self, wrong):
        states = self.get(self.lab.state)
        wrong.up = wrong.up - {'a'}
        self.lab.reject('get', self.get, wrong)
        wrong.up = self.lab.state.up
        states[NEIGHBORS.replace('*', self.lab.peers['a']) + '/session-state'] = 'IDLE'
        for name, stream in self.streams.items():
            if stream.sample:
                states[GLOBAL + '/router-id'] = '10.254.0.1'
            self.lab.reject(name, stream.check, states)

    def close(self):
        for stream in self.streams.values():
            stream.close()
