"""Short feature exchanges. Compare receivers on the wire, not generated policy."""

import asyncio as aio
from collections import Counter, defaultdict
from types import SimpleNamespace
import importlib
import random
import time

import oracle
from cases import Case, Member, PUBLIC_ASNS, host, server
from lab import Lab, run
from peer import Peer

SCENARIOS = 'paths lists aspa ui blackhole shutdown extended dual cache timer combined'.split()


def net(c, n):
    return f'45.10.{n}.0/24' if c.v == 4 else f'2600:1400:{n:x}::/48'


def add(c, m, prefix, path=None, **attrs):
    path = path or [m.asn]
    m.prefixes.add(prefix)
    m.origins.add(path[-1])
    c.routes[m.ip][prefix] = {'origin': 0, 'path': path, 'nh': m.ip, 'med': 10, **attrs}


def tables(c, rules, port, held):
    candidates = defaultdict(list)
    best, allowed, mixed = set(), set(), set()
    exports = {m.ip: Counter() for m in c.members if not m.down}
    for i, m in enumerate(c.members):
        if m.down and rules:
            continue
        admitted = {}
        for p, route in c.routes[m.ip].items():
            state = oracle.accept(c, m, p, route)
            if not rules and c.event == 'cache':
                state = oracle.NOT_FOUND
            if hasattr(rules, 'accept'):
                state = rules.accept(c, m, p, route, state)
            if state is not None:
                rank = state, len(route['path']), route['med'], i
                if hasattr(rules, 'rank'):
                    rank = rules.rank(c, m, route, state)
                admitted[p] = rank, i, route
        if rules and port == 1179 and c.step == 'free' and m is c.members[0]:
            # BIRD's blocked import limit resets at explicit reload, not withdrawal.
            continue
        keep = held.get(m.ip, set()) & admitted.keys()
        if c.block and rules:
            keep.update([p for p in admitted if p not in keep][:max(0, m.limit - len(keep))])
        else:
            keep.update(admitted)
        held[m.ip] = keep
        for p in keep:
            candidates[p].append(admitted[p])
    for p, rows in candidates.items():
        rows.sort()
        best.add((c.members[rows[0][1]].ip, p))
        for target in c.members:
            if target.down:
                continue
            limit = 1
            if rules and hasattr(target, 'cap'):
                limit = min(8, target.cap) if port == 179 else len(rows)
            for _, i, route in rows:
                if c.members[i].ip == target.ip:
                    continue
                out = oracle.export(c, target, route)
                if hasattr(rules, 'passing') and c.old:
                    for interim in rules.passing(c, c.old, target, route, out, p):
                        if interim:
                            mixed.add((target.ip, p, oracle.signature(interim)))
                if hasattr(rules, 'export'):
                    out = rules.export(c, target, route, out, p)
                if out:
                    key = p, oracle.signature(out)
                    allowed.add((target.ip, *key))
                    if limit:
                        exports[target.ip][key] += 1
                        limit -= 1
    return best, exports, allowed, mixed


def difference(peers, port, actual, expected):
    best, tables, *_ = expected
    if best != actual:
        return 'best', best - actual, actual - best
    for ip, want in tables.items():
        peer = peers[port, ip]
        got = Counter((k[0] if peer.add_path else k, oracle.signature(row))
                      for k, row in peer.table.items())
        if got != want:
            return ip, want - got, got - want


async def check(lab, c, peers, expected, previous, ids, disabled):
    deadline = time.monotonic() + 8
    while True:
        await aio.sleep(.06)
        actual = await aio.to_thread(lab.best, c)
        for key, peer in peers.items():
            if peer.task.done():
                raise AssertionError('closed', key, peer.task.result())
        errors = [(port, diff) for port, got in zip(expected, actual)
                  if (diff := difference(peers, port, got, expected[port]))]
        quiet = time.monotonic() - max(p.changed for p in peers.values()) >= .05
        if not errors and quiet and not any(p.wait_eor for p in peers.values()):
            break
        assert time.monotonic() < deadline, errors
    for (port, ip), peer in peers.items():
        allowed = previous.get(port, set()) | expected[port][2] | expected[port][3]
        for p, row in peer.seen:
            assert (ip, p, oracle.signature(row)) in allowed, ('passing announcement', port, ip, p, row)
        peer.seen.clear()
        if port == 179 and peer.add_path:
            now = {(p, row['nh']): pid for (p, pid), row in peer.table.items()}
            for key in now.keys() & ids.get(ip, {}).keys():
                assert now[key] == ids[ip][key], ('renumbered', ip, key, ids[ip][key], now[key])
            ids[ip] = now
    return difference(peers, 179, actual[0], disabled) is not None


async def replay(root, seed, cache):
    cycle, index = divmod(seed, len(SCENARIOS))
    name = SCENARIOS[index]
    rules = importlib.import_module((name if index < 8 else 'events') + '2')
    rng = random.Random(seed)
    c = Case(6 if cycle % 2 else 4, False, False, False, True)
    c.event = name
    for i, asn in enumerate(rng.sample(PUBLIC_ASNS[:-1], 4), 1):
        m = Member(server(c.v, 10 + i), asn, set(), set(), False)
        c.members.append(m)
        c.routes[m.ip] = {}
        add(c, m, net(c, i))
    for hook in ('configure', 'bird', 'bird_header', 'action'):
        if hasattr(rules, hook):
            setattr(c, hook, getattr(rules, hook))
    lab = stopped = c.old = None
    peers, previous, ids = {}, {}, {}
    held = {179: {}, 1179: {}}
    changes, caught = [name], False
    try:
        for step, moved in rules.history(c, rng):
            changes.append(step)
            c.step = step
            if step == 'initial':
                lab = Lab(root, c, cache)
                if hasattr(rules, 'refusal'):
                    rules.refusal(lab, c)
            assert lab is not None
            if step == 'offline':
                rules.offline(cache)
            elif step in ('cold', 'planned'):
                if step == 'planned':
                    run('rbgp', '-s', lab.addr, 'prepare-restart')
                    retained = {ip: peer.table.copy() for (port, ip), peer in peers.items() if port == 179}
                proc = lab.processes[-1] if step == 'planned' else lab.processes[0]
                proc.terminate()
                status = await aio.to_thread(proc.wait, 10)
                assert status == 0, ('daemon exit', status)
                for key in [key for key in peers if key[0] == 179]:
                    peer = peers[key]
                    if step == 'planned':
                        try:
                            notification = await peer.task
                        except aio.IncompleteReadError as eof:
                            assert not eof.partial and peer.table == retained[peer.ip]
                        else:
                            raise AssertionError('prepared stop sent NOTIFICATION', notification)
                    else:
                        body = await peer.task
                        assert body[:2] == bytes([6, 2]), ('ordinary stop', key, body)
                        peers.pop(key)
                    await peer.close()
                lab.start('rustbgpd', lab.live / 'config.toml')
                async with aio.timeout(10):
                    while await aio.to_thread(lab.serial) != len(cache.tables) - 1:
                        await aio.sleep(.03)
            elif step == 'resume':
                run(*lab.control, 'enable', 'm' + host(moved[0]))
            elif step == 'reload-bird':
                run(*lab.control, 'reload in', 'm' + host(moved[0]))
            elif step == 'free':
                refreshes = peers[179, moved[0]].refreshes
            elif step != 'update':
                await aio.to_thread(lab.configure, c, step)
            new = {}
            for port in held:
                for m in c.members:
                    key = port, m.ip
                    if step == 'planned' and port == 179:
                        new[key] = peers[key]
                    elif key not in peers and not m.down:
                        new[key] = Peer(c, m, port)
                    elif m.ip in moved and step != 'reload-bird':
                        peer = peers[key]
                        peer.tx.write(peer.announce(c, withdraw_only=step == 'free'))
            peers.update(new)
            await aio.gather(*(peer.connect(retaining=step == 'planned') for peer in new.values()))
            if step == 'resume':
                recovered = peers[179, moved[0]]
                assert stopped is not None
                due = stopped + c.restart_seconds
                assert recovered.first_refusal and recovered.first_refusal < due, 'hold-down not observed'
                assert recovered.established >= due - .1, 'early restart'
            for m in c.members:
                if m.down:
                    for port in held:
                        peer = peers.pop((port, m.ip))
                        try:
                            body = await aio.wait_for(peer.task, 5)
                            assert body[:2] == b'\x06\x01', body
                            if port == 179:
                                stopped = time.monotonic()
                        finally:
                            await peer.close()
            expected = {port: tables(c, rules, port, state) for port, state in held.items()}
            caught |= await check(lab, c, peers, expected, previous, ids, tables(c, None, 179, {}))
            if step == 'free':
                assert peers[179, moved[0]].refreshes > refreshes, 'no replay after unblock'
            previous = {port: value[2] for port, value in expected.items()}
            if hasattr(rules, 'passing'):
                c.old = SimpleNamespace(filters=c.filters.copy())
        assert caught, ('disabled rule escaped comparison', name)
        return changes + ['negative-control']
    except Exception:
        lines = [s for s in (root / 'log').read_text().splitlines() if 'grpc_authz' not in s]
        print('FAIL', seed, *changes, *lines[-6:], sep='\n  ')
        raise
    finally:
        await aio.gather(*(peer.close() for peer in peers.values()))
        if lab:
            lab.close()
