"""Zero-valued policy scalars and extended-community removal on reflection."""

from lab import Router, attrs, reflect

RT_REMOVE = 'RT:65001:100'
RT_REMOVE_HEX = '0002fde900000064'
RT_KEEP_HEX = '0002fde9000000c8'
NON_TRANSITIVE_HEX = '4300000000000002'  # OV_INVALID (RFC 8097)


def run(rng):
    tag = rng.randrange(1, 220)
    def prefix(n):
        return f'10.{tag}.{n}.0/24'
    zero_routes = {
        'med-zero': (prefix(0), attrs(med=0)),
        'med-nonzero': (prefix(1), attrs(med=8)),
        'med-absent': (prefix(2), attrs()),
        'lp-zero': (prefix(4), attrs(lp=0, med=8)),
        'lp-nonzero': (prefix(5), attrs(lp=200, med=8)),
    }
    ext_routes = {
        'three': (prefix(32), attrs(ext=sorted([RT_REMOVE_HEX, RT_KEEP_HEX,
                                                NON_TRANSITIVE_HEX]))),
        'ov': (prefix(33), attrs(ext=sorted([RT_REMOVE_HEX, NON_TRANSITIVE_HEX]))),
        'rt': (prefix(34), attrs(ext=[RT_REMOVE_HEX])),
    }
    policies = f'''[policy.definitions.zero-med]
default_action = "deny"
[[policy.definitions.zero-med.statements]]
match_med_ge = 0
match_med_le = 0
action = "permit"

[policy.definitions.zero-lp]
default_action = "deny"
[[policy.definitions.zero-lp.statements]]
match_local_pref_ge = 0
match_local_pref_le = 0
action = "permit"

[policy.definitions.write-zero]
default_action = "deny"
[[policy.definitions.write-zero.statements]]
prefix = "10.{tag}.0.0/20"
le = 32
action = "permit"
set_local_pref = 0
set_med = 0

[policy.definitions.remove-rt]
default_action = "deny"
[[policy.definitions.remove-rt.statements]]
prefix = "10.{tag}.32.0/20"
le = 32
match_community = ["{RT_REMOVE}"]
action = "permit"
set_community_remove = ["{RT_REMOVE}"]
'''
    peers = {n: 'v4' for n in (11, 12, 13, 14, 15, 16)}
    options = {12: 'export_policy_chain = ["zero-med"]',
               13: 'export_policy_chain = ["zero-lp"]',
               14: 'export_policy_chain = ["write-zero"]',
               16: 'export_policy_chain = ["remove-rt"]'}
    r = Router(1, peers, options, policies)
    source = r.peer(11)
    med_match, lp_match, zero_write, control, remove = (r.peer(n) for n in (12, 13, 14, 15, 16))

    def on_wire(a):
        return reflect(a, 11, r)

    for p, a in zero_routes.values():
        source.put('v4', p, a)
    all_zero = [('v4', p, on_wire(a)) for p, a in zero_routes.values()]
    zero_med = [('v4', p, on_wire(a)) for k, (p, a) in zero_routes.items()
                if k in ('med-zero', 'med-absent')]
    zero_lp = [('v4', p, on_wire(a)) for k, (p, a) in zero_routes.items() if k == 'lp-zero']
    rewritten = [('v4', p, reflect(a, 11, r) | dict(lp=0, med=0))
                 for p, a in zero_routes.values()]
    med_match.expect(zero_med, rule='scalars.zero-med-match', mutant=all_zero)
    lp_match.expect(zero_lp, rule='scalars.zero-lp-match', mutant=all_zero)
    zero_write.expect(rewritten, rule='scalars.zero-write', mutant=all_zero)
    control.expect(all_zero)

    for p, _ in zero_routes.values():
        source.put('v4', p, None)
    control.expect([])
    for p, a in ext_routes.values():
        source.put('v4', p, a)
    original = [('v4', p, on_wire(a)) for p, a in ext_routes.values()]

    def after_remove(name, keep):
        p, a = ext_routes[name]
        base = {k: v for k, v in a.items() if k != 'ext'}
        remaining = keep(a['ext'])
        if remaining:
            base['ext'] = remaining
        return ('v4', p, on_wire(base))

    expected_ext = [after_remove(n, lambda ext: [c for c in ext if c != RT_REMOVE_HEX])
                    for n in ext_routes]
    dropped_nontransitive = [after_remove(n, lambda ext: [c for c in ext if c == RT_KEEP_HEX])
                             for n in ext_routes]
    control.expect(original)
    remove.expect(expected_ext, rule='scalars.ext-remove-keeps-nontransitive',
                  mutant=dropped_nontransitive)
    remove.expect(expected_ext, rule='scalars.ext-remove-target', mutant=original)
