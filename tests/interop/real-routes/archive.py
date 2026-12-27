"""Prepare two historical feeds. Keep archive bytes outside the checkout."""
import bz2
import gzip
import hashlib
from ipaddress import ip_address
from pathlib import Path
import struct
import urllib.request

HERE = Path(__file__).resolve().parent
RIS = 'https://data.ris.ripe.net/rrc23/2021.10/'
RV = 'https://archive.routeviews.org/route-views.sfmix/bgpdata/2021.10/'
HEADER = struct.Struct('!BBH')  # checkpoint, source, BGP message length


def files(data, ext, full):
    for line in (HERE / 'SHA256SUMS').read_text().splitlines():
        expected, name = line.split()
        if not name.endswith('.' + ext) or not full and '.1600.' not in name:
            continue
        path = data / name
        if not path.exists():
            base = RIS if ext == 'gz' else RV + ('RIBS/' if name.startswith('rib.') else 'UPDATES/')
            request = urllib.request.Request(base + name, headers={'User-Agent': 'route-study'})
            with urllib.request.urlopen(request, timeout=90) as response:
                payload = response.read()
            if hashlib.sha256(payload).hexdigest() != expected:
                raise ValueError(name)
            path.write_bytes(payload)
        with path.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
                raise ValueError(name)
        yield path


def records(path):
    with (gzip if path.suffix == '.gz' else bz2).open(path) as stream:
        while header := stream.read(12):
            timestamp, kind, subtype, size = struct.unpack('!IHHI', header)
            body = stream.read(size)
            if len(body) != size:
                raise EOFError(path)
            yield timestamp, kind, subtype, body


def attributes(block):
    pos = 0
    while pos < len(block):
        flags, code = block[pos:pos + 2]
        start = pos + (4 if flags & 16 else 3)
        end = start + int.from_bytes(block[pos + 2:start])
        if end > len(block):
            raise ValueError('short attribute')
        yield code, block[start:end], block[pos:end]
        pos = end


def address(n, v6):
    return f'fd42:213:44::{n:x}' if v6 else f'10.213.44.{n}'


DAEMON_AS = 65000
RECEIVERS = {
    family: (address(3, family == '6'), address(4, family == '6'))
    for family in ('4', '6')
}


def peers(body):
    pos = 6 + int.from_bytes(body[4:6])
    count = int.from_bytes(body[pos:pos + 2])
    pos += 2
    for i in range(count):
        flags = body[pos]
        end = pos + 5 + (16 if flags & 1 else 4)
        ip = body[pos + 5:end]
        pos = end + (4 if flags & 2 else 2)
        asn = int.from_bytes(body[end:pos])
        if asn:  # RouteViews includes the collector itself as 0.0.0.0 AS0
            yield ip, (10 + i, asn)


def frame(attrs, prefix, hop, withdrawn=b'', *, table=False):
    # Only next hops are lab addresses. Rebuild RFC 6396 abbreviated MP_REACH
    # as well as the full MP_REACH used by RIS, restoring the enclosing NLRI.
    parts = []
    for code, value, raw in attributes(attrs):
        if code == 3:
            raw = b'\x40\x03\x04' + hop
        elif code == 14:
            nlri = prefix if table else value[5 + value[3]:]
            prefix = b''
            value = b'\0\2\1\x10' + hop + b'\0' + nlri
            raw = b'\x90\x0e' + struct.pack('!H', len(value)) + value
        parts.append(raw)
    block = b''.join(parts)
    body = struct.pack('!H', len(withdrawn)) + withdrawn + struct.pack('!H', len(block)) + block + prefix
    return b'\xff' * 16 + struct.pack('!HB', 19 + len(body), 2) + body


def prepare(data, ext, full, output):
    inputs = files(data, ext, full)
    table = records(next(inputs))
    epoch, kind, sub, body = next(table)
    if (kind, sub) != (13, 1):
        raise ValueError('missing peer index')
    index = dict(peers(body))
    sources = {address(i, len(ip) == 16): asn for ip, (i, asn) in index.items()}
    hops = {i: ip_address(address(i, len(ip) == 16)).packed for ip, (i, _) in index.items()}
    by_index = {i - 10: i for i, _ in index.values()}
    asns = dict(index.values())

    def source(peer, v6):
        if (len(hops[peer]) == 16) == v6:
            return peer
        # Seven RIS rows use the other AFI. Give that channel its own
        # directly connected next hop rather than merging two peers.
        extra = peer + 100
        ip = address(extra, v6)
        sources[ip] = asns[peer]
        hops[extra] = ip_address(ip).packed
        return extra
    with output.open('wb') as out:
        def emit(step, peer, msg):
            if len(msg) > 4096:
                raise ValueError('oversized UPDATE')
            out.write(HEADER.pack(step, peer, len(msg)) + msg)

        for row, (_, kind, sub, body) in enumerate(table):
            if not full and row == 2000:
                break
            if kind != 13 or sub not in (2, 4):
                raise ValueError((kind, sub))
            pos = 5 + (body[4] + 7) // 8
            prefix = body[4:pos]
            count = int.from_bytes(body[pos:pos + 2])
            pos += 2
            for _ in range(count):
                idx, length = struct.unpack_from('!H4xH', body, pos)
                pos += 8
                peer = source(by_index[idx], sub == 4)
                emit(0, peer, frame(body[pos:pos + length], prefix, hops[peer], table=True))
                pos += length
        step = 0
        for path in inputs:
            for row, (timestamp, kind, sub, body) in enumerate(records(path)):
                if not full and row == 500:
                    break
                if kind not in (16, 17) or sub not in (0, 1, 4, 5):
                    raise ValueError((kind, sub))
                if sub in (0, 5):  # collector state, not an UPDATE
                    continue
                pos = (4 if kind == 17 else 0) + (12 if sub == 4 else 8)
                width = 4 if body[pos - 1] == 1 else 16
                msg = body[pos + 2 * width:]
                if msg[18] != 2:
                    continue
                if sub != 4:
                    raise ValueError('legacy UPDATE')
                peer = index[body[pos:pos + width]][0]
                end = 21 + int.from_bytes(msg[19:21])
                tail = end + 2 + int.from_bytes(msg[end:end + 2])
                if end > 21 or tail < len(msg):
                    peer = source(peer, False)
                elif tail > end + 2:
                    peer = source(peer, True)
                step = max(step, 1 + (timestamp - epoch) // 300)
                emit(step, peer, frame(msg[end + 2:tail], msg[tail:], hops[peer], msg[21:end]))
    return sources
