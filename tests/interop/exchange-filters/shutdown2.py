"""RFC 8326 graceful shutdown: from members and for server maintenance."""

import subprocess as sp

from features import add, net

GSHUT = 65535 << 16


def configure(c, data):
    """Honor RFC 8326 in the rendered config while the feature is on."""
    if 'cfg' in data:
        data['cfg']['graceful_shutdown'] = {
            'enabled': bool(getattr(c, 'honor', False)),
            'local_pref': 0,
        }


def rank(c, m, route, state):
    """LOCAL_PREF 0 on tagged routes, before AS path length."""
    tagged = getattr(c, 'honor', False) and GSHUT in route.get('comm', ())
    pref = 0 if tagged else 100
    return state, -pref, len(route['path']), route.get('med', 0), c.members.index(m)


def export(c, target, route, out, prefix):
    """Maintenance drain tags outbound paths toward the selected peers."""
    if out is not None and target.ip in getattr(c, 'drain', ()):
        out['comm'] = set(out.get('comm', ())) | {GSHUT}
    return out


def bird(c, m):
    """BIRD import honor and per-target maintenance drain export code."""
    imp = ''
    if getattr(c, 'honor', False):
        imp = ('    preference = (preference - 100) * 201 + 100;\n'
               '    if (65535, 0) ~ bgp_community then preference = preference - 100;')
    exp = ('    bgp_community.add((65535, 0));'
           if m.ip in getattr(c, 'drain', ()) else '')
    return imp, exp


def action(lab, c, step):
    """Run the maintenance command represented by the current case state."""
    sp.check_output(['rbgp', '-s', lab.addr, 'gshut', *c.gshut_run],
                    text=True, timeout=20, stderr=sp.PIPE)


def history(c, rng):
    """One shared prefix, a member drain, and server-maintenance drains."""
    c.honor, c.drain = True, set()
    a, b, d, e = c.members
    p = net(c, rng.randint(10, 200))
    add(c, a, p, med=10)
    add(c, b, p, path=[b.asn, d.asn], med=10)
    yield 'initial', ()

    c.routes[a.ip][p]['comm'] = [GSHUT]
    yield 'update', (a.ip,)

    c.drain.add(e.ip)
    c.gshut_run = ['--neighbor', e.ip, '--yes']
    yield 'action-drain-one', ()

    c.routes[a.ip][p].pop('comm')
    yield 'update', (a.ip,)

    c.drain = {m.ip for m in c.members}
    c.gshut_run = ['--all', '--yes']
    yield 'action-drain-all', ()

    c.drain.clear()
    c.gshut_run = ['--all', '--clear', '--yes']
    yield 'action-clear-all', ()
