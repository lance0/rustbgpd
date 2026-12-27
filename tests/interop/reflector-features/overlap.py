"""First-match policy changes must also reach paths learned before reload."""

import json

from lab import Router, attrs, ip, reflect


def run(rng):
    tag = rng.randrange(1, 224)
    deny = f'''[[policy.definitions.edge.statements]]
prefix = "10.{tag}.0.0/16"
ge = 24
le = 24
action = "deny"
'''
    policy = f'''[policy.definitions.edge]
default_action = "deny"
{deny}[[policy.definitions.edge.statements]]
prefix = "10.{tag}.0.0/20"
ge = 23
le = 24
match_community = ["0:0", "4:5"]
set_community_add = ["65000:42"]
action = "permit"
'''
    r = Router(1, {11: 'v4', 12: 'v4', 13: 'v4'}, {12: 'export_policy_chain = ["edge"]'}, policy)
    source, filtered, control = (r.peer(n) for n in (11, 12, 13))
    sent = []
    for suffix, values in [('0.0/23', [0]), ('2.0/24', [4 << 16 | 5]),
                           ('3.0/24', [0, 4 << 16 | 5]), ('4.0/24', []),
                           ('5.0/25', [0]), ('16.0/24', [0]), ('8.0/22', [0])]:
        prefix = f'10.{tag}.{suffix}'
        a = attrs(**({'comm': values} if values else {}))
        source.put('v4', prefix, a)
        sent.append(('v4', prefix, reflect(a, 11, r)))

    def permitted(n):
        return [(f, p, a | dict(comm=a['comm'] + [(65000 << 16) | 42])) for f, p, a in sent[:n]]

    control.expect(sent)
    filtered.expect(permitted(1), rule='overlap.first-match', mutant=permitted(3))
    original = r.path.read_text()
    r.path.write_text(original.replace(deny, ''))
    r.reload()
    filtered.expect(permitted(3), rule='overlap.unmask', mutant=permitted(1))
    advertised = json.loads(r.cli('-j', 'rib', 'advertised', ip(12)))
    assert sorted(row['prefix'] for row in advertised) == sorted(p for _, p, _ in permitted(3))
    assert all('65000:42' in row['communities'] for row in advertised), advertised
    r.path.write_text(original)
    r.reload()
    filtered.expect(permitted(1), rule='overlap.restore', mutant=permitted(3))
    control.expect(sent)
