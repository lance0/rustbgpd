"""Combine the two single-family exchange-filters BIRD controls on port 179."""

from dataclasses import replace
import re

import bird_config
from cases import server

CTL = 'birdc -s /lab/bird.ctl '


def config(c, slot, port):
    text = f'router id {server(4, slot)}; protocol device {{ }}\n'
    for v in (4, 6):
        part = replace(c, v=v, members=[m for m in c.members if (':' in m.ip) == (v == 6)],
                       roas=set())  # only the live cache may supply VRPs
        family = bird_config.render(part)
        family = family[:family.index('protocol static')] + family[family.index('function marked'):]
        family = family.replace('import keep filtered', 'import table on; rpki reload on; import keep filtered')
        family = re.sub(r'(?m)^(router id .*|protocol device .*|log stderr all;)$', '', family)
        # The original control runs once per family. Namespace every shared symbol.
        family = re.sub(r'\b(RPKI|marked|copies|requested|hygiene)\b', rf'\g<1>{v}', family)
        family = re.sub(r'\b(m|import|export)(\d+)\b', rf'\g<1>{v}_\2', family)
        family = family.replace(f'local {server(v)} port 1179', f'local {server(v, slot)} port 179')
        text += family.replace('rs client;', 'rs client; graceful restart on;')
    return text + f'''protocol rpki cache_lab {{
    roa4 {{ table RPKI4; }}; roa6 {{ table RPKI6; }};
    remote 127.0.0.1 port {port}; retry keep 1; transport tcp;
}}
'''


def start(n, c, slot):
    n.write(config(c, slot, n.port))
    n.launch('exec bird -d -c /lab/peer.conf -s /lab/bird.ctl')
    n.exec('until test -S /lab/bird.ctl; do kill -0 $(cat /pid); sleep .05; done')


def reload(n, c, slot):
    n.write(config(c, slot, n.port))
    result = n.exec(CTL + 'configure')
    assert 'Reconfigured' in result or 'Reconfiguration in progress' in result, result


def snapshot(n):
    rows = []
    for v in (4, 6):
        text = n.exec(CTL + f'show route table master{v} primary all')
        for line in text.splitlines():
            if not line or line.startswith(('BIRD ', 'Table ')):
                continue
            if line.startswith('\t'):
                rows[-1] += '\n' + line.strip()
            else:
                # Keep protocol, preference and all path fields, not the clock.
                assert f'[m{v}_' in line, line
                rows.append(re.sub(r'(\[m[46]_\d+) [^]]+\]', r'\1]', line))
    return sorted(rows)
