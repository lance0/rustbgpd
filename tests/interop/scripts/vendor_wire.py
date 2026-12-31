"""Decode control messages independently of tshark's Add-Path heuristics."""

from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterator
import json
import subprocess

from m105_capture_oracle import capabilities, messages, need, reassemble, update


def controls(pcap, junos, disconnect) -> Iterator[dict]:
    fields = ('tcp.stream', 'ip.src', 'ip.dst', 'ipv6.src', 'ipv6.dst', 'tcp.seq',
              'frame.time_epoch', 'tcp.options.md5.digest', 'tcp.options.ao.keyid', 'tcp.payload')
    command = ['tshark', '-n', '-r', str(pcap), '-Y', 'tcp.len > 0', '-T', 'fields']
    command.extend(arg for field in fields for arg in ('-e', field))
    streams = defaultdict(dict)
    for row in subprocess.check_output(command, text=True, timeout=30).splitlines():
        stream, src, dst, src6, dst6, seq, stamp, md5, ao, payload = row.split('\t')
        direction = streams[stream, src or src6, dst or dst6]
        # The tap is on the daemon side of the deliberate link cut. After
        # ss -K, late packets on that dead Junos socket cannot be delivered
        # and may follow a gap. New TCP streams still get full validation.
        if src == junos and direction and next(iter(direction.values()))[0] < disconnect <= float(stamp):
            continue
        data = bytes.fromhex(payload.replace(':', ''))
        *first, held = direction.get(int(seq), (float(stamp), bool(md5), ao, b''))
        need(data.startswith(held) or held.startswith(data), 'conflicting TCP retransmission')
        # A longer copy can complete a message; its time stays that of the first.
        direction[int(seq)] = (*first, max(held, data, key=len))
    for (stream, src, dst), parts in streams.items():
        offsets = sorted(parts)
        pos = offsets[0]
        data = reassemble([(seq, part[3]) for seq, part in parts.items()])
        for kind, body in messages(data):
            stamp, md5, ao, _ = parts[offsets[bisect_right(offsets, pos) - 1]]
            pos += 19 + len(body)
            event = dict(stream=stream, src=src, dst=dst, time=stamp)
            if kind == 1:
                caps = capabilities(body)
                yield dict(event, hold=int.from_bytes(body[3:5], 'big'), md5=md5, ao=ao,
                           caps={k: [v.hex() for v in values] for k, values in caps.items()})
            elif kind == 3:
                reason = body[2:] if body[:2] == b'\x06\x09' else body
                yield dict(event, notification=reason[:2].hex(), wire=body.hex())
            elif kind == 5:
                yield dict(event, refresh=body[2], afi=int.from_bytes(body[:2], 'big'), safi=body[3])
            elif kind == 2 and dst.endswith('.2'):
                # This image does not advertise Add-Path. Decode its ordinary
                # UPDATEs only; never interpret Junos path IDs as prefix lengths.
                _, attrs, announced = update(body)
                if '203.0.113.15/32' in announced:
                    yield dict(event, attrs={k: [flags, value.hex()] for k, (flags, value) in attrs.items()})
                if 14 in attrs:
                    mp = attrs[14][1]
                    yield dict(event, family=mp[:3].hex(), next_hop=mp[4:4 + mp[3]].hex(),
                               nlri=mp[5 + mp[3]:].hex())


def verify(out, lan):
    times = {label: float(t) for t, label in (line.split(' ', 1) for line in (out / 'events').read_text().splitlines())}
    events = sorted(controls(out / 'bgp.pcap', lan + '3', times['Junos transport loss']), key=lambda e: e['time'])
    (out / 'controls.json').write_text(json.dumps(events, indent=2) + '\n')
    server = lan + '1'
    for host in ('2', '3', '4'):
        peer = lan + host
        for src, dst in ((server, peer), (peer, server)):
            opens = [e for e in events if e['src'] == src and e['dst'] == dst and 'caps' in e]
            need(any(65 in e['caps'] and e['hold'] == (30 if src == server else 45) for e in opens),
                 f'{src} to {dst}: four-octet AS/hold time')
            if host == '3':
                need(any(e['ao'] == ('8' if src == server else '3') for e in opens), f'{src}: TCP-AO')
            else:
                need(any(e['md5'] for e in opens), f'{src}: MD5')
        need(any(e['src'] == server and e['dst'] == peer and e.get('refresh') == 0
                 and e['afi'] == 1 and e['safi'] == 1
                 and times['route refresh'] <= e['time'] < times['deny'] for e in events),
             f'no refresh request toward {peer}')
    for src, dst in ((server, lan + '4'), (lan + '4', server)):
        refresh = [e['refresh'] for e in events if e['src'] == src and e['dst'] == dst
                   and e.get('afi') == 1 and e.get('safi') == 1 and e['refresh'] != 0]
        need(refresh[:2] == [1, 2], f'{src}: missing BoRR/EoRR: {refresh}')
    for start, end, host, expected in [
        ('planned', 'planned rejoined', '3', ('0602',)),
        ('BFD interruption', 'BFD rejoined', '4', ('060a',)),
        ('reset', 'reset recovered', '3', ('0604',)),
        ('disable', 'disable recovered', '3', ('0602',)),
        ('limit', 'unlimit', '4', ('0601',)),
        ('remove', 'wrong-as', '3', ('0603',)),
        ('wrong-as', 'correct-as', '3', ('0202',)),
    ]:
        reasons = [e for e in events if times[start] <= e['time'] < times[end]
                   and e['src'] == server and e['dst'] == lan + host and 'notification' in e]
        need(any(e['notification'] in expected for e in reasons), f'{start}: {reasons}, expected {expected}')
        print(start, [e['wire'] for e in reasons])
        if start == 'planned':
            need(reasons[0]['wire'].startswith('0602'), f'expected plain planned shutdown: {reasons}')
        elif start == 'remove':
            need(reasons[0]['wire'] == '06090603', f'expected Hard Reset carrying Peer De-configured: {reasons}')
    tagged = [e['attrs'] for e in events if e['src'] == server and 'attrs' in e]
    need(any(a.get(250) == [0xe0, b'vendor-stimulus'.hex()] for a in tagged), 'unknown transitive attribute')
    if lan.endswith('71.'):
        need(any(a.get(35) == [0xc0, 'fa56ea01'] and a[2][1] == '0201fa56ea05' for a in tagged),
             'route server AS path or OTC')
    else:
        need(any(9 in a and 10 in a for a in tagged), 'missing originator or cluster')
