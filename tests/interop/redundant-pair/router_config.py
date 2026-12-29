"""Inputs for the two top-of-rack routers. Apply one reload class at a time."""

import json
from dataclasses import dataclass, field
from typing import Any

ROUTERS = (10, 11)
CLUSTER = (21, 22, 23)
UPSTREAM = 12
DEFAULTS = ('0.0.0.0/0', '::/0')
FAMILIES = ['ipv4_unicast', 'ipv6_unicast']


def table(number=1000, metric=100, **options):
    return dict(table_id=number, metric=metric, maximum_paths=4,
                allowed_peer_groups=['k8s-nodes'], families=FAMILIES, **options)


def policy(deny):
    rules: list[dict] = [dict(prefix=p, action='deny') for p in sorted(deny)]
    for prefix in ('198.51.100.0/24', '2001:db8:100::/64', '10.244.0.0/15'):
        rules.append(dict(prefix=prefix, le=128 if ':' in prefix else 32, action='permit'))
    return dict(default_action='deny', statements=rules)


def fields(values):
    return ''.join(f'{key} = {json.dumps(value)}\n' for key, value in values.items())


@dataclass
class Router:
    node: Any
    nodes: dict
    tables: dict = field(default_factory=lambda: {'k8s': table()})
    disabled: set = field(default_factory=set)
    deny: set = field(default_factory=set)
    dataset: bool = False
    bfd: bool = False
    gr: bool = True
    admin_down: bool = False

    def render(self):
        text = f'''config_epoch = 2
[global]
asn = 65000
router_id = "{self.node.local}"
listen_port = 179
runtime_state_dir = "/state"
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "text"
[[bfd_profiles]]
name = "fast"
min_tx_interval = 300
min_rx_interval = 300
multiplier = 3
[policy]
'''
        if self.dataset:
            text += '''rpol_files = ["/lab/filter.rpol"]
[policy.datasets.blocked]
path = "/lab/blocked.list"
'''
        text += '[policy.definitions.defaults]\ndefault_action = "deny"\n'
        for p in DEFAULTS:
            text += '[[policy.definitions.defaults.statements]]\n' + fields(dict(prefix=p, action='permit'))
        for name, denied in [('services', set()), ('accept-nodes', set() if self.dataset else self.deny)]:
            text += f'[policy.definitions.{name}]\ndefault_action = "deny"\n'
            for rule in policy(denied)['statements']:
                text += f'[[policy.definitions.{name}.statements]]\n' + fields(rule)
        chain = ['filter', 'accept-nodes'] if self.dataset else ['accept-nodes']
        text += '[peer_groups.k8s-nodes]\n' + fields(dict(
            import_policy_chain=chain, export_policy_chain=['defaults']))
        for peer in (UPSTREAM, *CLUSTER):
            text += '[[neighbors]]\n' + fields(dict(
                address=self.nodes[peer].local, remote_asn=65100 if peer == UPSTREAM else 65010,
                hold_time=18, families=FAMILIES, local_ipv6_nexthop=self.node.local6,
                max_prefixes=120000 if peer == 21 else 1000,
                graceful_restart=self.gr))
            if self.gr:
                text += 'gr_restart_time = 10\n'
            if peer == UPSTREAM:
                text += fields(dict(import_policy_chain=['defaults'], export_policy_chain=['services'],
                                    admin_down=self.admin_down))
            else:
                text += 'peer_group = "k8s-nodes"\n'
                if self.bfd and peer == 21:
                    text += 'bfd = { profile = "fast" }\n'
        for name, options in self.tables.items():
            text += '[[fib_tables]]\n' + fields(dict(name=name, **options))
        self.node.write(text)

    def reload(self):
        self.render()
        self.node.cli('reload --timeout 15')

    def change_policy(self, deny, method):
        self.deny = deny
        if method == 'api':
            self.node.exec('cat >/lab/policy.json', json.dumps(policy(deny)))
            self.node.cli('policy set accept-nodes --from-file /lab/policy.json')
        elif method == 'dataset':
            self.node.exec('cat >/lab/blocked.list', ''.join(p + '\n' for p in sorted(deny)) or '# empty\n')
            self.node.cli('reload --timeout 15')
        else:
            self.reload()

    def change_table(self, name, options, method):
        if options is None:
            del self.tables[name]
        else:
            self.tables[name] = options
        if method == 'reload':
            self.reload()
        elif options is None:
            self.node.cli(f'fib-table delete {name}')
        else:
            flags = {'allowed_peer_groups': 'allowed-peer-group'}
            command = f'fib-table set {name}'
            for key, value in options.items():
                arg = flags.get(key, key.replace('_', '-'))
                command += f' --{arg} {",".join(value) if isinstance(value, list) else value}'
            self.node.cli(command)
