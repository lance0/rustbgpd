"""Compare the same epoch at the CLI, remote router, kernel and metrics endpoint."""

import json
import re
import subprocess
import time
from typing import NamedTuple

from lab import CLI, shell


class Snapshot(NamedTuple):
    control: str
    control_flaps: int
    sent: int
    received: int
    session: str | None
    flaps: int | None


def negotiated(m, n, op):
    l = m.l
    assert n.get('negotiated_session'), n
    assert n['is_dynamic'] == (l.kind == 'dynamic'), n
    assert n['hold_time'] == m.hold and n['send_hold_time'] == 25, n
    assert n['graceful_shutdown_advertise_intent'] == m.drained, n
    expected = 'tcp_ao' if l.kind == 'ao' else 'md5' if m.key else 'plaintext'
    assert n['authentication'] == expected, n
    s = n['negotiated_session']
    assert s['remote_asn'] == l.remote and s['four_octet_as'], s
    assert s['local_address'].split('%')[0] == l.local and s['keepalive_interval_seconds'] == 2, s
    assert s['remote_router_id'] == '192.0.2.2' and s['hold_time_seconds'] == 6, s
    assert s['families'] == ['ipv6_unicast' if l.kind == 'global' else 'ipv4_unicast'], s
    assert s['peer_extended_message'] == l.ext, s
    assert s['outbound_max_message_bytes'] == (65535 if l.ext else 4096), s
    gr = s['graceful_restart']
    assert gr['peer_restart_time_seconds'] == 23 and gr['effective_retention_time_seconds'] == 13, gr
    if l.kind == 'ao':
        ao = n['tcp_ao']
        gen = m.generation
        assert n['tcp_ao_desired_generation'] == gen, n
        assert n['tcp_ao_applied_generation'] == gen - int(op == 'select'), n
        assert n['tcp_ao_rotation_phase'] == ('awaiting_peer' if op == 'select' else 'idle'), n
        ids = {1: [1, 2], 2: [1, 2, 3], 3: [1, 2, 3], 4: [3]}[gen]
        assert sorted((k['send_id'], k['recv_id']) for k in ao['keys']) == [(i, i+10) for i in ids], ao
        assert ao['rnext_key_id'] == (12 if gen < 3 else 13), ao
        assert ao['current_key_id'] == (2 if gen < 3 or op == 'select' else 3), ao
        assert ao['packets_good'] > 0 and not (ao['packets_bad'] or ao['packets_key_not_found']), ao


def reason(m, n):
    error = n.get('last_error', '').lower()
    if not m.enabled:
        assert n['admin_state'] == 'operator_disabled', n
    elif m.remote != m.l.remote:
        assert 'as' in error and ('open' in error or 'peer' in error), n
    elif m.cut or m.frozen or m.bgp_down:
        assert 'hold' in error, n
    elif m.bfd_down:
        if m.cold:
            assert n['state'] == 'Idle' and not n['flap_count'], n
        else:
            assert 'bfd down' in error, n
    elif m.iface != 'eth0':
        assert not n.get('learned_peer_address') and n['discovery_state'] == 'awaiting_discovery', n
    elif m.address != m.l.peer:
        assert n['address'] == m.address and n['admin_state'] == 'enabled', n
    elif not m.listening:
        assert 'connection refused' in error, n
    elif m.key != m.l.password or m.gtsm != m.l.ttl:
        # Kernel filtering doesn't generate a BGP NOTIFICATION.
        assert not n.get('negotiated_session') and (
            'without notification' in error or 'notification' not in error
        ), n


def socket_id(rows, address):
    selected = [row for row in rows.splitlines() if re.search(
        rf'(?<![\d.]){re.escape(address)}(?:%eth0)?\]?:\d+\s', row)]
    assert len(selected) <= 1, selected
    if selected:
        cookie = re.search(r'sk:(\w+)', selected[0])
        assert cookie, selected
        return cookie[1]
    return None


def sample(m, op):
    l = m.l
    present = m.present and not (l.kind == 'dynamic' and not m.up)
    target = l.target if m.iface == 'eth0' and m.address == l.peer else (
        m.iface if l.kind == 'interface' else m.address)
    cmds = [CLI + 'neighbor ' + l.guard, CLI + ('neighbor ' + target if present else 'neighbor'),
            CLI + 'bfd', CLI + 'rib --prefix ' + l.received,
            'ss -Hnte state established', 'curl -fsS http://127.0.0.1:9179/metrics']
    if l.kind == 'md5':
        # Keep only listener key owners. Never send the keys to the runner.
        cmds.append(r"""listeners=$(ss -Hntli); echo "$listeners" | sed -n 's/.*md5keys:\([^=]*\)=.*/\1/p'""")
    if not m.present:
        cmds.extend(['ip tcp_metrics show', 'ss -Hnt state syn-sent'])
    parts = shell(l.r, '; echo ===; '.join(cmds)).split('===\n')
    guard, n, bfd, rib = map(json.loads, parts[:4])
    sockets, metrics = parts[4:6]
    if op in ('abort', 'expire', 'apply', 'window'):
        confirm = json.loads(l.cli('config status'))['confirmation']
        status = {'abort': 'aborted', 'expire': 'auto_reverted'}.get(op, 'pending')
        assert confirm['status'] == status and confirm['confirm_id'] == 'probe', confirm
    assert guard['state'] == 'Established' and not guard.get('stale'), guard
    control = socket_id(sockets, l.guard)
    assert control, sockets
    # GTSM can leave TCP sockets waiting for filtered ACKs before OPEN.
    if m.gtsm == l.ttl:
        current = socket_id(sockets, l.peer)
        assert bool(current) == m.up, sockets
    else:
        current = None
    if present:
        assert (n['state'] == 'Established') == m.up and not n.get('stale'), n
        if m.up:
            negotiated(m, n, op)
        else:
            reason(m, n)
    else:
        assert [p['address'] for p in n] == [l.guard], n
    if l.kind == 'md5':
        assert parts[6].split() == ([l.peer + '/32'] if m.present and m.key else []), parts[6]
    label = 'interface:eth0' if l.kind == 'interface' else l.target
    rows = [row for row in metrics.splitlines() if f'peer="{label}"' in row]
    if not m.present or m.address != l.peer or m.iface != 'eth0':
        assert not rows, rows
        if not m.present:
            # TCP path history can outlive a session. It isn't a key inventory.
            cached = [row for row in parts[-2].splitlines() if row.split()[0] == l.peer]
            assert all(' age ' in row for row in cached), cached
            assert l.peer not in parts[-1], parts[-1]
    else:
        assert sum(row.startswith('bgp_peer_info{') for row in rows) == 1, rows
    if l.bfd and m.present:
        expected = int(m.enabled and not m.bfd_down)
        assert f'bfd_session_up{{peer="{l.peer}"}} {expected}\n' in metrics, 'wrong BFD gauge'
    if l.bfd and m.present and m.enabled:
        assert len(bfd) == 1 and bfd[0]['peer_address'] == l.peer, bfd
        b = bfd[0]
        assert b['strict'] == (l.kind == 'strict'), b
        assert (b['state'] == 'up') != m.bfd_down, b
        if m.bfd_down and not m.cold:
            assert b['diagnostic'] == 'control_detection_time_expired' and not b['remote_administrative_down'], b
    else:
        assert not bfd, bfd
    if m.up:
        assert len(rib) == 1, rib
        route = rib[0]
        assert route['prefix'] == l.received and route['next_hop'].split('%')[0] == l.peer, route
        assert route['peer_address'] == l.peer + ('%eth0' if l.scoped else ''), route
        assert route['best'] and not route.get('stale') and route['as_path'][0] == l.remote, route
    elif m.bfd_down or not m.present or not m.enabled:
        assert not rib, rib
    if not m.frozen and m.listening:
        l.vendor.check(l, m.up)
    if not m.up:
        current = None
    return Snapshot(control, guard['flap_count'], guard['messages_sent'], guard['messages_received'],
                    current, n['flap_count'] if present else None)


def settle(m, op, before, started):
    # The peer offers six seconds; include a poll and the missed Keepalive interval.
    limit = {'cut': 8, 'freeze': 8, 'bgp-off': 8, 'bfd-off': 3, 'listen': 5,
             'switch': 16}.get(op, 24 if m.up else 9)
    previous = None
    while True:
        try:
            now = sample(m, op)
            identity = (now.control, now.control_flaps, now.session, now.flaps)
            if previous and previous[0] == identity:
                elapsed = previous[1]
                break
            previous = (identity, time.monotonic() - started)
        except (AssertionError, subprocess.CalledProcessError, json.JSONDecodeError):
            previous = None
            if time.monotonic() - started >= limit:
                raise
            if op == 'switch':
                # Successor use is observation-gated; retry the identical generation.
                shell(m.l.r, 'kill -HUP $(cat /pid)')
        if time.monotonic() - started >= limit:
            raise TimeoutError((op, limit))
        time.sleep(.15)
    if before:
        if op in ('restart', 'identifier', 'race'):
            assert before.control != now.control, (before, now)
        else:
            assert before.control == now.control and before.control_flaps == now.control_flaps, (before, now)
            assert before.sent <= now.sent and before.received <= now.received, (before, now)
        if before.session and now.session:
            reset = op in ('reset', 'restart-peer', 'restart', 'identifier', 'race', 'ordinary',
                           'apply', 'abort', 'window', 'expire')
            assert (before.session != now.session) == reset, (op, before, now)
            if not reset:
                assert before.flaps == now.flaps, (op, before, now)
    return now, elapsed
