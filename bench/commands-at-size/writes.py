"""Run in order. Each plan's output in last.json binds the next apply."""
import json
from pathlib import Path
import re
import shlex
import tomllib
from peers import address


def changes():
    peer = address(4)
    yield 'soft-clear-one', f'neighbor {address(3)} refresh-in'
    yield 'hard-clear-one', f'neighbor {peer} reset --reason maintenance'
    yield 'disable-one', f'neighbor {peer} disable --reason maintenance'
    yield 'enable-one', f'neighbor {peer} enable'
    for label, arg in [('one', f'--neighbor {peer}'), ('all', '--all --yes')]:
        yield 'drain-' + label, 'gshut ' + arg
        yield 'undrain-' + label, 'gshut --clear ' + arg
    cfg = Path('config.toml')
    policies = tomllib.loads(cfg.read_text())['policy']['definitions']
    for scope, name in [('few', 'p1'), ('all', 'p0')]:
        edit = dict(default_action='permit', statements=[dict(action='permit', match_local_pref_ge=0,
                                                              set_community_add=['64512:9001'])])
        for suffix, value in [('', edit), ('-restore', policies[name])]:
            Path('edit.json').write_text(json.dumps(value))
            yield f'policy-edit-{scope}{suffix}', f'policy set {name} --from-file edit.json'
    yield 'reload-noop', 'reload'
    text = cfg.read_text()
    Path('txn.toml').write_text(text + '\n[policy.definitions.extra]\ndefault_action = "permit"\n')
    yield 'transaction-plan', 'config plan txn.toml'
    plan = json.loads(Path('last.json').read_text())
    yield 'transaction-apply', shlex.join(['config', 'apply', 'txn.toml', '--expected-runtime-snapshot-token',
                                         plan['runtime_snapshot_token'], '--plan-token', plan['plan_token']])
    cfg.write_text(text)
    yield 'transaction-restore', 'reload'
    yield 'dump', 'mrt-dump'
    # Bind the first dataset policy to the expendable sink, then change a live key.
    name = Path('policy0.rpol').read_text().split('policy ')[1].split()[0]
    cfg.write_text(re.sub(r'export_policy_chain\s*=\s*\[\s*"p1"\s*\]', f'export_policy_chain = ["{name}"]', text))
    yield 'dataset-bind', 'reload'
    dataset = Path('d0.list')
    original = dataset.read_text()
    dataset.write_text(original + '10.0.0.1/32\n')
    yield 'dataset-update', 'reload'
    dataset.write_text(original)
    yield 'dataset-restore', 'reload'
    yield 'soft-clear-all', 'ALL SoftResetIn'
    yield 'hard-clear-all', 'ALL ResetNeighbor'
