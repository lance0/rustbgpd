"""RFC 4456 §§6–8: propagate client routes through a chain of reflectors."""

import json

from lab import Peer, Router, attrs, eventually, ip, reflect

NONCLIENT = 'route_reflector_client = false'


def run(rng, seed):
    same, hierarchy = seed % 3 == 0, seed % 3 == 2
    src, dst, edge = rng.sample(range(11, 39), 3)
    family = 'v4 v6'
    left = Router(1, {src: family, edge: family, 2: family}, {2: NONCLIENT})
    middle = Router(2, {1: family, dst: family, 3: family},
                    {3: NONCLIENT} if hierarchy else {1: NONCLIENT, 3: NONCLIENT},
                    cluster=left.cluster if same else ip(2))
    right = Router(3, {2: family, dst: family}, {2: NONCLIENT})
    source, local = left.peer(src), left.peer(edge)
    near, far = middle.peer(dst), right.peer(dst)
    def linked():
        peers = json.loads(middle.cli('-j', 'neighbor'))
        return {ip(1), ip(3)} <= {p['address'] for p in peers if p['state'] == 'Established'}
    eventually(linked, 12)
    tag = rng.randrange(1, 220)
    routes = [('v4', f'10.{tag}.0.0/16', attrs(med=tag)),
              ('v6', f'2001:db8:{tag:x}::/48', attrs(nh='2001:db8::1', oid=ip(40), cluster=[ip(39)])),
              ('v4', '192.0.2.0/24', attrs(oid=left.address)),
              ('v4', '198.51.100.0/24', attrs(cluster=[ip(39), left.cluster])),
              ('v4', '203.0.113.0/24', attrs(oid=middle.address))]
    rng.shuffle(routes)
    for row in routes:
        source.put(*row)

    def model(*path, omit=None):
        result = []
        for f, key, a in routes:
            for r in path:
                if omit != 'originator' and a.get('oid') == r.address:
                    break
                if omit != 'cluster' and r.cluster in a.get('cluster', []):
                    break
                a = reflect(a, src, r)
            else:
                result.append((f, key, a))
        return result

    for rule in ('originator', 'cluster'):
        local.expect(model(left), rule=rule, mutant=model(left, omit=rule))
    source.expect([])
    one, two = model(left, middle), model(left, middle, right)
    near.expect(one, rule='shared cluster' if same else 'cross cluster',
                mutant=model(left, middle, omit='cluster') if same else [])
    far.expect(two if hierarchy else [], rule='two levels' if hierarchy else None,
               mutant=[])
    if not same and not hierarchy:
        far.expect([], rule='non-client split horizon', mutant=two)
    left.proc.kill()
    left.proc.wait(5)
    near.expect([])
    far.expect([])
    left.start()
    source = left.peer(src)
    for row in routes:
        source.put(*row)
    eventually(linked, 12)
    near.expect(one, timeout=12)
    far.expect(two if hierarchy else [], timeout=12)


def reference(seeds):
    # Reuse the sessions as in daemon-comparison; withdraw between histories.
    from random import Random
    src, dst = (Peer(ip(250), i, ['v4', 'v6']) for i in (11, 12))
    rid = '10.254.0.1'
    for seed in seeds:
        print('reference', seed)
        a = attrs(nh=ip(11), med=Random(seed).randrange(100))
        key = '203.0.113.0/24'
        src.put('v4', '10.0.0.0/8', a | dict(oid=rid))
        src.put('v4', '172.16.0.0/12', a | dict(cluster=[rid]))
        src.put('v4', key, a)
        dst.expect([('v4', key, a | dict(oid=ip(11), cluster=[rid]))])
        src.put('v4', key, None)
        dst.expect([])
