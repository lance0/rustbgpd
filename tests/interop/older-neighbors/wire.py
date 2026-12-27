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
from m105_capture_oracle import MARKER, capabilities, messages, reassemble


def complete(stream):
    """Leave out an unfinished last message. messages() still rejects a malformed one."""
    at = 0
    while at < len(stream):
        header = stream[at:at+18]
        length = int.from_bytes(header[16:], 'big') if len(header) == 18 else None
        if not MARKER.startswith(header[:16]) or (length is not None and not 19 <= length <= 4096):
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


def verify(text, x, state):
    opens = {}
    for src, dst, ttl, kind, body in events(text):
        if x.ip in (src, dst) and kind == 1:
            if x.gtsm:
                assert ttl == 255, (src, ttl)
            opens[src] = body
    local, peer = (opens[ip] for ip in (x.server, x.ip))
    ours, theirs = map(capabilities, (local, peer))
    for body, caps, asn in [(local, ours, x.other), (peer, theirs, x.asn)]:
        assert int.from_bytes(body[1:3], 'big') == (23456 if asn > 65535 else asn)
        if 65 in caps:
            assert int.from_bytes(caps[65][0], 'big') == asn
    families = {v[:2] + v[3:] for v in ours[1] if v in theirs.get(1, [])}
    if 1 not in theirs:
        families = {b'\0\1\1'}
    names = {bytes.fromhex(k): v for k, v in zip(('000101','000201','000180','000280','001946','000185','000285'),
             ('ipv4_unicast','ipv6_unicast','l3vpn_ipv4_unicast','l3vpn_ipv6_unicast','l2vpn_evpn','ipv4_flowspec','ipv6_flowspec'))}
    expected = dict(hold_time_seconds=min(int.from_bytes(b[3:5], 'big') for b in (local, peer)),
                    remote_asn=x.asn, four_octet_as=65 in ours and 65 in theirs,
                    peer_extended_message=6 in theirs, outbound_max_message_bytes=65535 if 6 in theirs else 4096,
                    peer_route_refresh=2 in theirs, peer_enhanced_route_refresh=70 in theirs,
                    notification_graceful_restart=all(c.get(64, [b'\0'])[0][0] & 64 for c in (ours, theirs)))
    assert expected.items() <= state.items(), (expected, state)
    assert set(state['families']) == {names[f] for f in families}, state
    gr = families & tuples(theirs, 64, 4, 2).keys()
    assert set((state.get('graceful_restart') or {}).get('peer_families', [])) == {names[f] for f in gr}, state
    if gr:
        restart = int.from_bytes(theirs[64][0][:2], 'big') & 0xfff
        assert state['graceful_restart']['peer_restart_time_seconds'] == restart
    if 9 in theirs:
        assert ours[9] == [b'\1'] and theirs[9] == [b'\2']
    def send(a, b):
        return [names[f] for f in families if tuples(a, 69, 4).get(f, b'\0')[0] & 2
                and tuples(b, 69, 4).get(f, b'\0')[0] & 1]
    print(json.dumps(dict(peer=x.ip, local_open=local.hex(), remote_open=peer.hex(), negotiated=state,
                          add_send=send(ours, theirs), add_receive=send(theirs, ours),
                          llgr=[names[f] for f in gr & tuples(theirs, 71, 7).keys() & tuples(ours, 71, 7).keys()],
                          extended_next_hop=[v.hex() for v in theirs.get(5, [])])))
    return send(ours, theirs)
