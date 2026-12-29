"""Observe both TCP directions on the daemon's private Ethernet link."""
import json
import socket
import sys
from pathlib import Path


def tap():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind(('eth0', 0))
    print('ready', flush=True)
    while True:
        p = s.recv(131072)[14:]
        if p[0] >> 4 == 4 and p[9] == 6:
            src, dst, ttl = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20]), p[8]
            t = p[(p[0] & 15) * 4:]
        elif p[0] >> 4 == 6 and p[6] == 6:
            src, dst = (socket.inet_ntop(socket.AF_INET6, p[i:i+16]) for i in (8, 24))
            ttl, t = p[7], p[40:]
        else:
            continue
        if 179 not in (int.from_bytes(t[:2], 'big'), int.from_bytes(t[2:4], 'big')):
            continue
        data = t[(t[12] >> 4) * 4:]
        if data:
            print(src, dst, t[:4].hex(), int.from_bytes(t[4:8], 'big'), ttl, data.hex(), flush=True)


if __name__ == '__main__':
    tap()

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from m105_capture_oracle import MARKER, capabilities, reassemble


def messages(data):
    """Decode BGP messages, allowing the RFC 8654 extended length bound."""
    import struct
    decoded = []
    cursor = 0
    while cursor < len(data):
        assert len(data) - cursor >= 19, 'trailing partial BGP header'
        assert data[cursor:cursor + 16] == MARKER, 'BGP marker mismatch'
        length, message_type = struct.unpack('!HB', data[cursor + 16:cursor + 19])
        assert 19 <= length <= 65535, f'invalid BGP length {length}'
        assert cursor + length <= len(data), 'trailing partial BGP message'
        decoded.append((message_type, data[cursor + 19:cursor + length]))
        cursor += length
    return decoded


def complete(stream):
    """Leave out an unfinished last message. messages() still rejects a malformed one."""
    at = 0
    while at < len(stream):
        header = stream[at:at+18]
        length = int.from_bytes(header[16:], 'big') if len(header) == 18 else None
        if not MARKER.startswith(header[:16]) or (length is not None and not 19 <= length <= 65535):
            return stream
        if length is None or at + length > len(stream):
            return stream[:at]
        at += length
    return stream


def events(text, kinds=(1, 3, 5)):
    """BGP messages of a capture that may still run: its last line and message can be unfinished."""
    flows = {}
    for line in text[:text.rfind('\n') + 1].splitlines()[1:]:
        src, dst, ports, seq, ttl, data = line.split()
        flows.setdefault((src, dst, ports, int(ttl)), []).append((int(seq), bytes.fromhex(data)))
    for (src, dst, _, ttl), chunks in flows.items():
        for kind, body in messages(complete(reassemble(chunks))):
            if kind in kinds:
                yield src, dst, ttl, kind, body


def tuples(caps, code, width, offset=0):
    return {item[i:i+3]: item[i+3:i+width] for item in caps.get(code, [])
            for i in range(offset, len(item), width)}


FAMILY_NAMES = {
    '000101': 'ipv4_unicast', '000201': 'ipv6_unicast',
    '000104': 'ipv4_labeled_unicast', '000204': 'ipv6_labeled_unicast',
    '000180': 'l3vpn_ipv4_unicast', '000280': 'l3vpn_ipv6_unicast',
    '001946': 'l2vpn_evpn', '000185': 'ipv4_flowspec', '000285': 'ipv6_flowspec',
    '000182': 'ipv4_flowspec', '000282': 'ipv6_flowspec',
    '010347': 'linkstate', '010348': 'linkstate_vpn',
    '010201': 'route_target_constraint',
}


def names(families):
    out = []
    for raw in families:
        key = raw.hex()
        name = FAMILY_NAMES.get(key, 'unknown:' + key)
        if name not in out:
            out.append(name)
    return out


def opens(text, x):
    """Return the two OPEN bodies on the session with x, plus TTL violations."""
    opens = {}
    ttl_bad = []
    for src, dst, ttl, _, body in events(text, (1,)):
        if x.ip in (src, dst):
            if x.gtsm and ttl != 255:
                ttl_bad.append((src, ttl))
            opens[src] = body
    assert x.server in opens and x.ip in opens, (x.ip, sorted(opens))
    return opens[x.server], opens[x.ip], ttl_bad


def verify(text, x, state):
    local, peer, ttl_bad = opens(text, x)
    assert not ttl_bad, ttl_bad
    ours, theirs = map(capabilities, (local, peer))
    for body, caps, asn in [(local, ours, x.other), (peer, theirs, x.asn)]:
        assert int.from_bytes(body[1:3], 'big') == (23456 if asn > 65535 else asn)
        if 65 in caps:
            assert int.from_bytes(caps[65][0], 'big') == asn
    families = {v[:2] + v[3:] for v in ours.get(1, []) if v in theirs.get(1, [])}
    if 1 not in theirs and 1 not in ours:
        families = {b'\0\1\1'}
    elif 1 not in theirs:
        families = {b'\0\1\1'}
    expected = dict(
        hold_time_seconds=min(int.from_bytes(b[3:5], 'big') for b in (local, peer)),
        remote_asn=x.asn,
        four_octet_as=65 in ours and 65 in theirs,
        peer_extended_message=6 in theirs,
        outbound_max_message_bytes=65535 if 6 in theirs else 4096,
        peer_route_refresh=2 in theirs,
        peer_enhanced_route_refresh=70 in theirs,
        notification_graceful_restart=all(c.get(64, [b'\0'])[0][0] & 64 for c in (ours, theirs)),
    )
    for key, value in expected.items():
        if key in state:
            assert state[key] == value, (key, state[key], value)
    assert set(state['families']) == {FAMILY_NAMES.get(f.hex(), 'unknown:' + f.hex()) for f in families}, (
        state['families'], names(families))
    gr = families & tuples(theirs, 64, 4, 2).keys()
    if state.get('graceful_restart') is not None:
        assert set((state.get('graceful_restart') or {}).get('peer_families', [])) == {
            FAMILY_NAMES.get(f.hex(), 'unknown:' + f.hex()) for f in gr}, state
    if gr and state.get('graceful_restart'):
        restart = int.from_bytes(theirs[64][0][:2], 'big') & 0xfff
        assert state['graceful_restart']['peer_restart_time_seconds'] == restart
    if 9 in theirs or 9 in ours:
        # RFC 9234 role values: 0 provider, 1 route server, 2 route server client,
        # 3 customer, 4 peer. Record what each side offered.
        pass

    def send(a, b):
        return [FAMILY_NAMES.get(f.hex(), 'unknown:' + f.hex()) for f in families
                if tuples(a, 69, 4).get(f, b'\0')[0] & 2
                and tuples(b, 69, 4).get(f, b'\0')[0] & 1]

    report = dict(
        peer=x.ip, local_open=local.hex(), remote_open=peer.hex(),
        local_caps={str(k): [v.hex() for v in vals] for k, vals in sorted(ours.items())},
        remote_caps={str(k): [v.hex() for v in vals] for k, vals in sorted(theirs.items())},
        families=names(families), negotiated=state,
        add_send=send(ours, theirs), add_receive=send(theirs, ours),
        llgr=names(gr & tuples(theirs, 71, 7).keys() & tuples(ours, 71, 7).keys()),
        extended_next_hop=[v.hex() for v in theirs.get(5, [])],
        local_roles=[v.hex() for v in ours.get(9, [])],
        remote_roles=[v.hex() for v in theirs.get(9, [])],
        remote_restart_flags=theirs.get(64, [b''])[0][0] if 64 in theirs else None,
    )
    print('OPEN', json.dumps(report), flush=True)
    return report, send(ours, theirs)
