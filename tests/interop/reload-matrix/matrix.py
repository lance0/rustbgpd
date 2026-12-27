"""Read the field tables, expanding grouped settings and deduplicating FIB cross-references."""

import itertools
import random
import re

from core import Case, HERE, merge


def inventory():
    section = ''
    doc = HERE.parents[2] / 'docs/reference/reload-matrix.md'
    for line in doc.read_text().splitlines():
        if line.startswith(('## ', '### `[global.telemetry')):
            section = line.split('`')[1].strip('[]').split('.<')[0] if '`' in line else ''
        cells = line.split('|')
        if len(cells) < 4 or not cells[2].strip().startswith(('live', 'restart-required', 'reload-applied', 'coordinator-gated')):
            continue
        field = cells[1].strip()
        keys = re.findall('`([^`]+)`', field)
        if section == 'global.telemetry.grpc_tcp':
            if not keys:
                if field.startswith('credential bytes'):
                    yield section + '.credentials'
                elif field.startswith('token/TLS paths'):
                    for key in ('token_file', 'tls_cert_file', 'tls_key_file', 'tls_client_ca_file'):
                        yield section + '.' + key
                else:
                    raise ValueError(field)
            elif keys[0] == 'enabled':
                for listener, key in itertools.product(('tcp', 'uds'), keys):
                    yield f'global.telemetry.grpc_{listener}.{key}'
            else:
                yield 'global.telemetry.' + (keys[1] if len(keys) > 1 else 'grpc_tcp') + '.' + keys[0]
        elif keys[0] == '[global.unnumbered]':
            for key in keys[1:]:
                yield 'global.unnumbered.' + key
        elif keys[0].startswith('['):
            yield keys[0].replace('[', '').replace(']', '').replace(' ', '.')
        elif field.startswith('root '):
            yield keys[0]
        else:
            yield section + '.' + keys[0]


def mixes(rows, seed):
    # Independent edits on one member: hot plus OPEN-time must rebuild exactly once.
    fields = ('description hold_time min_hold_time send_hold_time slow_peer_duration '
              'max_prefixes max_prefixes_ipv4_unicast max_prefixes_received_ipv4_unicast '
              'max_prefixes_ipv6_unicast gr_peer_restart_time_max gr_stale_routes_time '
              'gr_restart_time fast_external_failover prefix_orf_receive log_level').split()
    choices = [rows['neighbors.' + key] for key in fields]
    rng = random.Random(seed)
    for size in (2, 3):
        for group in rng.sample(list(itertools.combinations(choices, size)), 50):
            before, after = {}, {}
            for c in group:
                before, after = merge(before, c.before), merge(after, c.after)
            impact = 'reset' if any(c.hup == 'reset' for c in group) else 'live'
            yield Case('+'.join(c.name for c in group), before, after, impact)
